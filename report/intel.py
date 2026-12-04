#!/usr/bin/env python3
"""Integrações opcionais do Raio-X (DeHashed, reputação, AbuseIPDB, e-mail).

A chave nunca entra em arquivo, stdout ou mensagem de erro. Senha de vazamento
não é gravada: só um marcador mascarado.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

DEHASHED_URL = "https://api.dehashed.com/v2/search"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
INTERNETNL_BASE = "https://batch.internet.nl"
INTELX_BASE = "https://2.intelx.io"
DEHASHED_SIZE = 25
ABUSE_MAX_IPS = 5
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "s2")
DNSBL_ZONES = ("zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org")
PASSWORD_MARK = "••••••••"


def _scrub(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "***")
    return text


def mask_email(value: str) -> str:
    raw = (value or "").strip()
    if "@" not in raw:
        return mask_token(raw)
    local, _, domain = raw.partition("@")
    if not local:
        return "***@" + domain
    return local[0] + "***@" + domain


def mask_token(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if len(raw) == 1:
        return "*"
    return raw[0] + "***"


def sanitize_dehashed_entry(entry: dict) -> dict:
    """Remove qualquer campo de senha/hash e mascara e-mail e usuário."""
    had_password = bool(str(entry.get("password") or "").strip())
    obtained = ""
    for key in ("obtained_at", "obtained", "breach_date", "date", "created_at"):
        if entry.get(key):
            obtained = str(entry[key])
            break
    return {
        "email_masked": mask_email(str(entry.get("email") or "")),
        "username_masked": mask_token(str(entry.get("username") or "")),
        "database_name": str(entry.get("database_name") or ""),
        "obtained_at": obtained,
        "password_masked": PASSWORD_MARK if had_password else "",
        "possible_vip": _possible_vip(str(entry.get("email") or ""), str(entry.get("username") or "")),
    }


def _possible_vip(email: str, username: str) -> bool:
    blob = f"{email} {username}".lower()
    roles = ("admin", "diretor", "director", "ceo", "cfo", "cto", "financeiro", "presiden", "board")
    return any(role in blob for role in roles)


def _dump(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _cache_path(cache_dir: Path, key: str) -> Path:
    safe = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in key.lower())[:180]
    return cache_dir / f"{safe}.json"


def _http_json(url: str, headers: dict, payload: dict | None, timeout: int) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if payload is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        exc.read(240)
        raise RuntimeError(f"http {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise RuntimeError("network") from None


def dehashed_lookup(domain: str, cache_dir: Path | None, api_url: str | None = None) -> dict:
    key = os.environ.get("DEHASHED_API_KEY", "").strip()
    url = api_url or os.environ.get("DEHASHED_API_URL", DEHASHED_URL)
    if not key:
        return {"status": "skipped", "detail": "DEHASHED_API_KEY ausente", "total": 0,
                "entries": [], "cached": False, "credits_used": 0}
    cache_file = _cache_path(cache_dir, domain) if cache_dir else None
    if cache_file and cache_file.is_file():
        cached = json.loads(cache_file.read_text())
        cached["cached"] = True
        cached["credits_used"] = 0
        total = int(cached.get("total") or 0)
        cached["status"] = "ok" if total else "empty"
        cached["detail"] = f"{total} credenciais (cache, 0 créditos)" if total else "nenhuma credencial (cache, 0 créditos)"
        return cached
    body = {"query": f"domain:{domain}", "page": 1, "size": DEHASHED_SIZE,
            "wildcard": False, "regex": False, "de_dupe": True}
    headers = {"Dehashed-Api-Key": key, "Content-Type": "application/json", "Accept": "application/json"}
    try:
        status, data = _http_json(url, headers, body, 25)
    except RuntimeError as exc:
        msg = str(exc)
        if msg.startswith("http 401") or msg.startswith("http 403"):
            detail = "DeHashed recusou a chave (401/403). Confira DEHASHED_API_KEY."
        elif msg.startswith("http 429"):
            detail = "DeHashed limitou a consulta (429). Tente de novo mais tarde."
        else:
            detail = "Falha ao consultar o DeHashed."
        return {"status": "failed", "detail": detail, "total": 0, "entries": [], "cached": False, "credits_used": 0}
    if status != 200:
        return {"status": "failed", "detail": f"DeHashed HTTP {status}", "total": 0, "entries": [],
                "cached": False, "credits_used": 0}
    entries = [sanitize_dehashed_entry(e) for e in (data.get("entries") or []) if isinstance(e, dict)]
    total = int(data.get("total") or len(entries))
    result = {
        "status": "ok" if total else "empty",
        "detail": f"{total} credenciais (1 crédito)" if total else "nenhuma credencial (1 crédito)",
        "total": total,
        "entries": entries,
        "cached": False,
        "credits_used": 1,
    }
    if cache_file:
        _dump(cache_file, result)
    return result


def _public_ips(dns_json: Path | None, limit: int = ABUSE_MAX_IPS) -> list[str]:
    found: list[str] = []
    if not dns_json or not dns_json.is_file():
        return found
    for line in dns_json.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        for key in ("a", "aaaa"):
            for ip in row.get(key) or []:
                if not isinstance(ip, str) or ip in found:
                    continue
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
                    continue
                if addr.version == 4 and addr in ipaddress.ip_network("198.18.0.0/15"):
                    continue
                found.append(ip)
                if len(found) >= limit:
                    return found
    return found


def _keep_public(ips: list[str]) -> list[str]:
    kept = []
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            continue
        if addr.version == 4 and addr in ipaddress.ip_network("198.18.0.0/15"):
            continue
        if ip not in kept:
            kept.append(ip)
    return kept


def abuseipdb_lookup(ips: list[str], cache_dir: Path | None, api_url: str | None = None) -> dict:
    ips = _keep_public(ips)
    key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not key:
        return {"status": "skipped", "detail": "ABUSEIPDB_API_KEY ausente", "checked": 0, "reported": 0, "results": []}
    if not ips:
        return {"status": "empty", "detail": "nenhum IP público para consultar", "checked": 0, "reported": 0, "results": []}
    url = api_url or os.environ.get("ABUSEIPDB_API_URL", ABUSE_URL)
    results = []
    for ip in ips[:ABUSE_MAX_IPS]:
        cached = _cache_path(cache_dir, ip) if cache_dir else None
        if cached and cached.is_file():
            results.append(json.loads(cached.read_text()))
            continue
        headers = {"Key": key, "Accept": "application/json"}
        try:
            status, data = _http_json(f"{url}?ipAddress={ip}", headers, None, 20)
        except RuntimeError as exc:
            msg = str(exc)
            if msg.startswith("http 401") or msg.startswith("http 403"):
                detail = "AbuseIPDB recusou a chave (401/403)."
            elif msg.startswith("http 429"):
                detail = "AbuseIPDB limitou a consulta (429)."
            else:
                detail = "Falha ao consultar o AbuseIPDB."
            return {"status": "failed", "detail": detail, "checked": len(results), "reported": 0, "results": results}
        if status != 200:
            return {"status": "failed", "detail": f"AbuseIPDB HTTP {status}", "checked": len(results),
                    "reported": 0, "results": results}
        info = data.get("data") or {}
        item = {
            "ip": ip,
            "abuse_confidence_score": int(info.get("abuseConfidenceScore") or 0),
            "total_reports": int(info.get("totalReports") or 0),
        }
        results.append(item)
        if cached:
            _dump(cached, item)
    reported = sum(1 for item in results if item["total_reports"] > 0)
    return {
        "status": "ok",
        "detail": f"{len(results)} IP(s), {reported} com relato",
        "checked": len(results),
        "reported": reported,
        "results": results,
    }


def _provider_skipped(name: str, detail: str) -> dict:
    return {"name": name, "status": "skipped", "detail": detail}


def internetnl_lookup(domain: str) -> dict:
    user = os.environ.get("INTERNETNL_API_USER", "").strip()
    password = os.environ.get("INTERNETNL_API_PASSWORD", "").strip()
    if not user or not password:
        return _provider_skipped("internetnl", "conta internet.nl ausente (INTERNETNL_API_USER/PASSWORD)")
    base = os.environ.get("INTERNETNL_API_BASE", INTERNETNL_BASE).rstrip("/")
    token = __import__("base64").b64encode(f"{user}:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json", "Accept": "application/json"}
    try:
        status, created = _http_json(f"{base}/api/batch/v2/requests", headers,
                                     {"type": "web", "domains": [domain]}, 20)
    except RuntimeError as exc:
        msg = str(exc)
        if msg.startswith("http 401") or msg.startswith("http 403"):
            return {"name": "internetnl", "status": "failed", "detail": "internet.nl recusou a conta (401/403)."}
        return {"name": "internetnl", "status": "failed", "detail": "falha ao abrir consulta no internet.nl"}
    if status != 200:
        return {"name": "internetnl", "status": "failed", "detail": f"internet.nl HTTP {status}"}
    request_id = str(created.get("request", {}).get("request_id") or created.get("request_id") or created.get("id") or "")
    if not request_id:
        return {"name": "internetnl", "status": "failed", "detail": "internet.nl não devolveu o id da consulta"}
    wait = int(os.environ.get("INTERNETNL_MAX_WAIT", "20") or "20")
    deadline = time.time() + max(1, wait)
    last = {}
    while time.time() < deadline:
        try:
            _, last = _http_json(f"{base}/api/batch/v2/requests/{request_id}", headers, None, 20)
        except RuntimeError:
            break
        state = str((last.get("request") or last).get("status") or "").lower()
        if state in {"done", "finished", "complete", "completed"}:
            score = (last.get("request") or last).get("score")
            return {"name": "internetnl", "status": "ok", "detail": "consulta internet.nl concluída",
                    "score": score, "request_id": request_id}
        time.sleep(1)
    return {"name": "internetnl", "status": "empty",
            "detail": "internet.nl ainda processando; o resultado não entrou neste raio-x",
            "request_id": request_id}


def intelx_lookup(domain: str) -> dict:
    key = os.environ.get("INTELX_API_KEY", "").strip()
    if not key:
        return _provider_skipped(
            "intelx",
            "intellix tratado como Intelligence X; INTELX_API_KEY ausente",
        )
    base = os.environ.get("INTELX_API_BASE", INTELX_BASE).rstrip("/")
    headers = {"x-key": key, "Content-Type": "application/json", "Accept": "application/json"}
    try:
        status, data = _http_json(f"{base}/phonebook/search", headers,
                                  {"term": domain, "maxresults": 10, "media": 0, "target": 1}, 20)
    except RuntimeError as exc:
        msg = str(exc)
        if msg.startswith("http 401") or msg.startswith("http 403"):
            return {"name": "intelx", "status": "failed", "detail": "Intelligence X recusou a chave (401/403)."}
        if msg.startswith("http 429"):
            return {"name": "intelx", "status": "failed", "detail": "Intelligence X limitou a consulta (429)."}
        return {"name": "intelx", "status": "failed", "detail": "falha ao consultar o Intelligence X"}
    if status != 200:
        return {"name": "intelx", "status": "failed", "detail": f"Intelligence X HTTP {status}"}
    records = data.get("records") or data.get("selectors") or []
    count = len(records) if isinstance(records, list) else int(data.get("count") or 0)
    return {"name": "intelx", "status": "ok" if count else "empty",
            "detail": f"{count} menções no Intelligence X (sem conteúdo bruto)", "count": count}


def _records_from_dnsx(path: Path | None) -> list[dict]:
    if not path or not path.is_file():
        return []
    out = []
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = str(row.get("host") or "")
        for kind in ("txt", "mx", "ns", "a"):
            for value in row.get(kind) or []:
                if isinstance(value, str):
                    out.append({"name": host, "type": kind.upper(), "value": value})
    return out


def _live_dns(domain: str) -> list[dict]:
    if os.environ.get("ECHO_DNS_MODE") != "live":
        return []
    names = [domain, f"_dmarc.{domain}"] + [f"{sel}._domainkey.{domain}" for sel in DKIM_SELECTORS]
    try:
        proc = subprocess.run(
            ["dnsx", "-silent", "-duc", "-txt", "-mx", "-json"],
            input="\n".join(names) + "\n", capture_output=True, text=True, timeout=40, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = []
    for line in (proc.stdout or "").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = str(row.get("host") or "")
        for kind in ("txt", "mx"):
            for value in row.get(kind) or []:
                if isinstance(value, str):
                    out.append({"name": host, "type": kind.upper(), "value": value})
    return out


def spf_lookup_count(record: str) -> int:
    """Contagem rasa dos mecanismos que geram lookup. Não segue include aninhado."""
    count = 0
    for token in record.lower().replace('"', " ").split():
        mech = token.split(":", 1)[0].lstrip("+-~?")
        if mech in {"include", "a", "mx", "ptr", "exists", "redirect"}:
            count += 1
    return count


def _dmarc_policy(record: str) -> str:
    for part in record.split(";"):
        item = part.strip()
        if item.lower().startswith("p="):
            return item.split("=", 1)[1].strip().lower()
    return ""


def analyze_email(domain: str, records: list[dict], dnsbl: dict[str, list[str]] | None = None,
                  rdap: dict | None = None, starttls: list | None = None) -> dict:
    domain = domain.lower().rstrip(".")
    spf = [r["value"] for r in records
           if r.get("type") == "TXT" and str(r.get("name", "")).rstrip(".").lower() == domain
           and str(r.get("value", "")).lower().startswith("v=spf1")]
    dmarc_name = f"_dmarc.{domain}"
    dmarc = [r["value"] for r in records if r.get("type") == "TXT"
             and r.get("name", "").rstrip(".").lower() == dmarc_name
             and "v=dmarc1" in str(r.get("value", "")).lower()]
    dkim = []
    for sel in DKIM_SELECTORS:
        name = f"{sel}._domainkey.{domain}"
        for rec in records:
            same = str(rec.get("name", "")).rstrip(".").lower() == name
            txt = rec.get("type") == "TXT" and "v=dkim1" in str(rec.get("value", "")).lower()
            if same and txt:
                dkim.append(sel)
    listed = []
    for ip, zones in (dnsbl or {}).items():
        if zones:
            listed.append({"ip": ip, "zones": zones})
    missing = []
    if not spf:
        missing.append("SPF")
    if not dkim:
        missing.append("DKIM")
    if not dmarc:
        missing.append("DMARC")
    lookups = spf_lookup_count(spf[0]) if spf else 0
    policy = _dmarc_policy(dmarc[0]) if dmarc else ""
    extra_names = {
        "mta_sts": f"_mta-sts.{domain}",
        "tls_rpt": f"_smtp._tls.{domain}",
        "bimi": f"default._bimi.{domain}",
    }
    extras = {}
    for key, name in extra_names.items():
        vals = [r["value"] for r in records if r.get("type") == "TXT" and str(r.get("name", "")).rstrip(".").lower() == name]
        extras[key] = {"present": bool(vals), "record": vals[0] if vals else ""}
    dnssec = any(str(r.get("type", "")).upper() in {"DS", "DNSKEY"} for r in records)
    caa = [r["value"] for r in records if str(r.get("type", "")).upper() == "CAA"]
    notes = []
    if lookups > 10:
        notes.append(f"SPF com {lookups} mecanismos de lookup (limite 10, contagem rasa)")
        missing.append("SPF>10")
    if policy == "none":
        notes.append("DMARC p=none")
    if not extras["mta_sts"]["present"]:
        notes.append("MTA-STS ausente")
    if not extras["tls_rpt"]["present"]:
        notes.append("TLS-RPT ausente")
    if not extras["bimi"]["present"]:
        notes.append("BIMI ausente")
    if not dnssec:
        notes.append("DNSSEC ausente")
    if not caa:
        notes.append("CAA ausente")
    if not records and not dnsbl and not rdap:
        status, detail = "empty", "sem registros de e-mail para analisar"
    elif missing:
        status, detail = "ok", "ausente: " + ", ".join(missing)
    else:
        status, detail = "ok", "SPF, DKIM e DMARC presentes"
    if policy == "none":
        detail += "; DMARC p=none"
    if listed:
        detail += f"; {len(listed)} IP(s) em DNSBL"
    return {
        "status": status,
        "detail": detail,
        "spf": {"present": bool(spf), "record": spf[0] if spf else "", "lookup_mechanisms": lookups,
                "lookup_count_is": "rasa_sem_include_aninhado", "too_many_lookups": lookups > 10},
        "dkim": {"present": bool(dkim), "selectors": dkim},
        "dmarc": {"present": bool(dmarc), "record": dmarc[0] if dmarc else "", "policy": policy},
        "mta_sts": extras["mta_sts"],
        "tls_rpt": extras["tls_rpt"],
        "bimi": extras["bimi"],
        "dnssec": {"present": dnssec},
        "caa": {"present": bool(caa), "records": caa},
        "starttls": starttls if starttls is not None else [],
        "rdap": rdap or {"status": "skipped", "detail": "RDAP não consultado"},
        "notes": notes,
        "dnsbl": listed,
    }


def _dnsbl_live(ips: list[str]) -> dict[str, list[str]]:
    if os.environ.get("ECHO_DNS_MODE") != "live":
        return {}
    found: dict[str, list[str]] = {}
    for ip in ips:
        if ":" in ip:
            continue
        rev = ".".join(reversed(ip.split(".")))
        hits = []
        for zone in DNSBL_ZONES:
            try:
                socket.getaddrinfo(f"{rev}.{zone}", None)
            except socket.gaierror:
                continue
            else:
                hits.append(zone)
        if hits:
            found[ip] = hits
    return found


def reputation_report(domain: str, records: list[dict]) -> dict:
    choice = os.environ.get("REPUTATION_PROVIDER", "auto").strip().lower() or "auto"
    has_a = any(r.get("type") == "A" and r.get("value") for r in records)
    has_mx = any(r.get("type") == "MX" for r in records)
    email = analyze_email(domain, records, None)
    builtin = {
        "has_a": has_a,
        "has_mx": has_mx,
        "has_spf": email["spf"]["present"],
        "has_dmarc": email["dmarc"]["present"],
    }
    providers = []
    want_nl = choice in {"auto", "internetnl"}
    want_x = choice in {"auto", "intelx"}
    if choice == "builtin":
        want_nl = want_x = False
    if want_nl:
        providers.append(internetnl_lookup(domain))
    else:
        providers.append(_provider_skipped("internetnl", "provedor não selecionado"))
    if want_x:
        providers.append(intelx_lookup(domain))
    else:
        providers.append(_provider_skipped("intelx", "provedor não selecionado"))
    providers.append(safebrowsing_lookup(domain))
    providers.append(urlhaus_lookup(domain))
    providers.append(virustotal_lookup(domain))
    skipped = [p["name"] for p in providers if p["status"] == "skipped"]
    detail = "saúde DNS básica"
    if skipped:
        detail += "; " + ", ".join(skipped) + " skipped"
    return {"status": "ok", "detail": detail, "builtin": builtin, "providers": providers}


def internetdb_lookup(ips: list[str], base_url: str | None = None) -> dict:
    ips = _keep_public(ips)[:5]
    if not ips:
        return {"status": "empty", "detail": "nenhum IP público para o InternetDB", "results": []}
    base = (base_url or os.environ.get("SHODAN_INTERNETDB_URL") or "https://internetdb.shodan.io").rstrip("/")
    results = []
    for ip in ips:
        try:
            status, data = _http_json(f"{base}/{ip}", {"Accept": "application/json"}, None, 8)
        except RuntimeError as exc:
            if str(exc) == "http 404":
                continue
            return {"status": "failed", "detail": "InternetDB indisponível", "results": results}
        if status != 200 or not isinstance(data, dict):
            continue
        results.append({
            "ip": ip,
            "ports": data.get("ports") or [],
            "vulns": data.get("vulns") or [],
            "hostnames": data.get("hostnames") or [],
            "cpes": data.get("cpes") or [],
        })
    if not results:
        return {"status": "empty", "detail": "InternetDB sem dados para estes IPs", "results": []}
    cves = sum(len(item["vulns"]) for item in results)
    return {"status": "ok", "detail": f"{len(results)} IP(s), {cves} CVE(s) no InternetDB", "results": results}


def typo_candidates(domain: str, limit: int = 40) -> list[str]:
    host, dot, rest = domain.partition(".")
    if not dot or not host or not rest:
        return []
    found = []

    def add(name: str) -> None:
        if not name or name == host:
            return
        fqdn = f"{name}.{rest}"
        if fqdn not in found and fqdn != domain:
            found.append(fqdn)

    for i in range(len(host)):
        add(host[:i] + host[i + 1:])
    for i in range(len(host) - 1):
        add(host[:i] + host[i + 1] + host[i] + host[i + 2:])
    if len(host) > 3:
        add(host[0] + "-" + host[1:])
    swaps = {"o": "0", "l": "1", "i": "1"}
    for i, ch in enumerate(host):
        if ch in swaps:
            add(host[:i] + swaps[ch] + host[i + 1:])
    return found[:limit]


def typosquat_lookup(domain: str, resolved: dict[str, list] | None = None) -> dict:
    """Só DNS. Sem HTTP. `resolved` é fqdn -> lista de IPs (vazio = não resolve)."""
    if resolved is None:
        if os.environ.get("ECHO_DNS_MODE") != "live":
            return {"status": "skipped", "detail": "typosquatting sem resolução ao vivo neste modo", "hits": []}
        resolved = {}
        for cand in typo_candidates(domain):
            try:
                infos = socket.getaddrinfo(cand, None)
            except socket.gaierror:
                resolved[cand] = []
            else:
                resolved[cand] = sorted({item[4][0] for item in infos})
    hits = [{"domain": name, "ips": ips} for name, ips in sorted(resolved.items()) if ips]
    if not hits:
        return {"status": "empty", "detail": "nenhum domínio parecido resolvendo", "hits": []}
    return {"status": "ok", "detail": f"{len(hits)} domínio(s) parecido(s) resolvendo (só DNS)", "hits": hits}


def assess_headers(headers: dict) -> dict:
    wanted = (
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    )
    lower = {str(k).lower(): v for k, v in (headers or {}).items()}
    present = [name for name in wanted if lower.get(name)]
    missing = [name for name in wanted if name not in present]
    if not headers:
        return {"status": "empty", "detail": "sem cabeçalhos para avaliar", "present": [], "missing": list(wanted)}
    detail = "ausentes: " + ", ".join(missing) if missing else "cabeçalhos de segurança presentes"
    return {"status": "ok", "detail": detail, "present": present, "missing": missing}


def safebrowsing_lookup(domain: str) -> dict:
    key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not key:
        return _provider_skipped("safebrowsing", "GOOGLE_SAFE_BROWSING_API_KEY ausente")
    base = os.environ.get("GOOGLE_SAFE_BROWSING_API_URL", "https://safebrowsing.googleapis.com/v4/threatMatches:find")
    body = {"client": {"clientId": "echo", "clientVersion": "2026.12"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": f"https://{domain}/"}]}}
    try:
        status, data = _http_json(f"{base}?key={key}", {"Content-Type": "application/json"}, body, 15)
    except RuntimeError:
        return {"name": "safebrowsing", "status": "failed", "detail": "Safe Browsing indisponível"}
    if status != 200:
        return {"name": "safebrowsing", "status": "failed", "detail": f"Safe Browsing HTTP {status}"}
    matches = data.get("matches") or []
    return {"name": "safebrowsing", "status": "ok" if matches else "empty",
            "detail": f"{len(matches)} correspondência(s)" if matches else "sem correspondência",
            "matches": len(matches)}


def urlhaus_lookup(domain: str) -> dict:
    key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
    if not key:
        return _provider_skipped("urlhaus", "URLHAUS_AUTH_KEY ausente")
    base = os.environ.get("URLHAUS_API_URL", "https://urlhaus-api.abuse.ch/v1/host/")
    try:
        status, data = _http_json(base, {"Auth-Key": key, "Content-Type": "application/json"}, {"host": domain}, 15)
    except RuntimeError:
        return {"name": "urlhaus", "status": "failed", "detail": "URLhaus indisponível"}
    if status != 200:
        return {"name": "urlhaus", "status": "failed", "detail": f"URLhaus HTTP {status}"}
    count = int(data.get("url_count") or len(data.get("urls") or []))
    return {"name": "urlhaus", "status": "ok" if count else "empty",
            "detail": f"{count} URL(s) no URLhaus" if count else "sem URL no URLhaus", "count": count}


def virustotal_lookup(domain: str) -> dict:
    key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not key:
        return _provider_skipped("virustotal", "VIRUSTOTAL_API_KEY ausente")
    base = os.environ.get("VIRUSTOTAL_API_URL", "https://www.virustotal.com/api/v3/domains")
    try:
        status, data = _http_json(f"{base}/{domain}", {"x-apikey": key, "Accept": "application/json"}, None, 15)
    except RuntimeError:
        return {"name": "virustotal", "status": "failed", "detail": "VirusTotal indisponível"}
    if status != 200:
        return {"name": "virustotal", "status": "failed", "detail": f"VirusTotal HTTP {status}"}
    stats = ((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    return {"name": "virustotal", "status": "ok", "detail": f"{malicious} motor(es) malicioso(s)", "malicious": malicious}


def fetch_headers(domain: str) -> dict:
    req = urllib.request.Request(f"https://{domain}/", method="GET", headers={"User-Agent": "ECHO-raiox"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return assess_headers(dict(resp.headers))
    except (urllib.error.URLError, TimeoutError, OSError):
        return {"status": "empty", "detail": "não foi possível ler os cabeçalhos", "present": [], "missing": []}


def ssllabs_lookup(domain: str) -> dict:
    base = os.environ.get("SSLLABS_API_URL", "https://api.ssllabs.com/api/v3/analyze")
    start = "on" if os.environ.get("SSLLABS_START_NEW") == "1" else "off"
    url = f"{base}?host={domain}&fromCache=on&startNew={start}&all=done"
    try:
        status, data = _http_json(url, {"Accept": "application/json"}, None, 20)
    except RuntimeError:
        return {"status": "failed", "detail": "SSL Labs indisponível"}
    if status != 200:
        return {"status": "failed", "detail": f"SSL Labs HTTP {status}"}
    state = str(data.get("status") or "")
    if state != "READY":
        return {"status": "empty", "detail": "SSL Labs sem resultado pronto em cache; uma análise nova leva minutos"}
    endpoints = data.get("endpoints") or []
    grades = [ep.get("grade") for ep in endpoints if isinstance(ep, dict) and ep.get("grade")]
    return {"status": "ok", "detail": "notas " + ", ".join(grades) if grades else "SSL Labs pronto",
            "grades": grades}


def rdap_lookup(domain: str) -> dict:
    if os.environ.get("ECHO_DNS_MODE") != "live" and not os.environ.get("RDAP_API_URL"):
        return {"status": "skipped", "detail": "RDAP não consultado"}
    base = os.environ.get("RDAP_API_URL", "https://rdap.org/domain")
    try:
        status, data = _http_json(f"{base.rstrip('/')}/{domain}", {"Accept": "application/rdap+json"}, None, 12)
    except RuntimeError:
        return {"status": "failed", "detail": "RDAP indisponível"}
    if status != 200:
        return {"status": "failed", "detail": f"RDAP HTTP {status}"}
    expires = ""
    for event in data.get("events") or []:
        if str(event.get("eventAction") or "").lower() in {"expiration", "registrar expiration"}:
            expires = str(event.get("eventDate") or "")
            break
    if not expires:
        return {"status": "empty", "detail": "RDAP sem data de expiração"}
    return {"status": "ok", "detail": f"expira em {expires[:10]}", "expires": expires}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Módulos de inteligência do Raio-X ECHO")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("dehashed")
    d.add_argument("--domain", required=True)
    d.add_argument("--out", required=True)
    d.add_argument("--cache", default="")

    a = sub.add_parser("abuseipdb")
    a.add_argument("--domain", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--dns-json", default="")
    a.add_argument("--cache", default="")
    a.add_argument("--ips", default="")

    r = sub.add_parser("reputation")
    r.add_argument("--domain", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--dns-json", default="")
    r.add_argument("--records", default="")

    e = sub.add_parser("email")
    e.add_argument("--domain", required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--dns-json", default="")
    e.add_argument("--records", default="")
    e.add_argument("--dnsbl", default="")

    for name in ("internetdb", "typosquat", "headers", "ssllabs"):
        parser = sub.add_parser(name)
        parser.add_argument("--domain", required=True)
        parser.add_argument("--out", required=True)
        parser.add_argument("--dns-json", default="")
        parser.add_argument("--ips", default="")
        parser.add_argument("--resolved", default="")
        parser.add_argument("--fixture", default="")

    args = ap.parse_args(argv)
    out = Path(args.out)
    if args.cmd == "dehashed":
        result = dehashed_lookup(args.domain, Path(args.cache) if args.cache else None)
    elif args.cmd == "abuseipdb":
        ips = [x for x in args.ips.split(",") if x] or _public_ips(Path(args.dns_json) if args.dns_json else None)
        result = abuseipdb_lookup(ips, Path(args.cache) if args.cache else None)
    elif args.cmd == "reputation":
        if args.records:
            recs = json.loads(Path(args.records).read_text())
        else:
            recs = _records_from_dnsx(Path(args.dns_json) if args.dns_json else None) + _live_dns(args.domain)
        result = reputation_report(args.domain, recs)
    elif args.cmd == "internetdb":
        ips = [x for x in args.ips.split(",") if x] or _public_ips(Path(args.dns_json) if args.dns_json else None)
        result = internetdb_lookup(ips)
    elif args.cmd == "typosquat":
        resolved = json.loads(Path(args.resolved).read_text()) if args.resolved else None
        result = typosquat_lookup(args.domain, resolved)
    elif args.cmd == "headers":
        if args.fixture:
            result = assess_headers(json.loads(Path(args.fixture).read_text()))
        elif os.environ.get("ECHO_DNS_MODE") == "live":
            result = fetch_headers(args.domain)
        else:
            result = {"status": "skipped", "detail": "cabeçalhos sem coleta ao vivo", "present": [], "missing": []}
    elif args.cmd == "ssllabs":
        result = ssllabs_lookup(args.domain)
    else:
        if args.records:
            recs = json.loads(Path(args.records).read_text())
            dnsbl = json.loads(Path(args.dnsbl).read_text()) if args.dnsbl else {}
            rdap = None
        else:
            recs = _records_from_dnsx(Path(args.dns_json) if args.dns_json else None) + _live_dns(args.domain)
            dnsbl = json.loads(Path(args.dnsbl).read_text()) if args.dnsbl else _dnsbl_live(
                _public_ips(Path(args.dns_json) if args.dns_json else None))
            rdap = rdap_lookup(args.domain)
        result = analyze_email(args.domain, recs, dnsbl, rdap=rdap)
    _dump(out, result)
    print(f"[{args.cmd}] {result.get('status')}: {result.get('detail')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
