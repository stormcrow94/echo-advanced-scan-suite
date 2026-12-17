"""Coletores plugáveis. Sem chave ou com erro, o módulo fica skipped ou failed."""
from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

from raiox.breaches import PUBLICATION_NOTE, BreachCatalog
from raiox.dehashed import MENTIONS_LABEL, DehashedClient, DehashedResult
from raiox.nemesiis import extract_http_signals
from raiox.pqc import CERT_NOTE, blank_host, indicator_for
from raiox.quick_intel import (
    analyze_apex_probe,
    analyze_email_spoofability,
    detect_dangling_cnames,
)

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "s2", "mandrill", "smtp", "dkim")
DNSBL_ZONES = ("zen.spamhaus.org", "bl.spamcop.net")
VIP_TOKENS = (
    "ceo",
    "cfo",
    "cio",
    "cto",
    "ciso",
    "diretor",
    "diretoria",
    "presidente",
    "presidencia",
    "financeiro",
)


def skip_ip(value: str) -> bool:
    """Pula loopback, link-local, RFC 1918 e o fake-IP 198.18.0.0/15.

    Não usa ipaddress.is_private: em algumas versões da stdlib o bloco de
    documentação 192.0.2.0/24 cai nessa marca, e o teste (e um IP público
    fora da RFC 1918) precisa seguir para o InternetDB.
    """
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return True
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return True
    if addr.version == 4:
        private = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("198.18.0.0/15"),
        )
        return any(addr in network for network in private)
    return addr in ipaddress.ip_network("fc00::/7")


def in_scope(host: str, domain: str) -> bool:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    if not cleaned or any(char in cleaned for char in " _/"):
        return False
    return cleaned == domain or cleaned.endswith("." + domain)


def _records(resolver, name: str, rdtype: str):
    try:
        got = resolver.resolve(name, rdtype)
    except Exception:
        return None
    return [str(item) for item in (got or []) if str(item).strip()]


def _txt(resolver, name: str) -> tuple[str, list[str]]:
    """Devolve ('ok'|'empty'|'failed', registros)."""
    rows = _records(resolver, name, "TXT")
    if rows is None:
        return "failed", []
    if not rows:
        return "empty", []
    return "ok", rows


def _fetch_crtsh(domain: str, transport) -> tuple[set[str], str]:
    names: set[str] = set()
    detail = ""
    try:
        url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
        resp = transport.request("GET", url, {"Accept": "application/json"}, None, 10)
        if resp.status == 200 and resp.body.strip():
            data = json.loads(resp.body.decode("utf-8", "replace"))
            rows = data if isinstance(data, list) else []
            for row in rows:
                raw = str((row or {}).get("name_value") or "")
                for part in raw.replace(",", "\n").splitlines():
                    host = part.strip().lower().rstrip(".").removeprefix("*.")
                    if in_scope(host, domain):
                        names.add(host)
        elif resp.status != 200:
            detail = f"Fonte de certificados respondeu {resp.status}. O domínio principal segue no DNS."
    except Exception:
        detail = "Fonte de certificados indisponível. O domínio principal segue no DNS."
    return names, detail


def _fetch_certspotter(domain: str, transport) -> set[str]:
    names: set[str] = set()
    try:
        url = f"https://api.certspotter.com/v1/issuances?domain={quote(domain)}&include_subdomains=true&expand=dns_names"
        resp = transport.request("GET", url, {"Accept": "application/json"}, None, 8)
        if resp.status == 200 and resp.body.strip():
            data = json.loads(resp.body.decode("utf-8", "replace"))
            for row in data if isinstance(data, list) else []:
                for raw in (row or {}).get("dns_names") or []:
                    host = str(raw).strip().lower().rstrip(".").removeprefix("*.")
                    if in_scope(host, domain):
                        names.add(host)
    except Exception:
        pass
    return names


def _fetch_chaos(domain: str, transport, chaos_key: str) -> set[str]:
    if not chaos_key:
        return set()
    names: set[str] = set()
    try:
        url = f"https://dns.projectdiscovery.io/dns/{quote(domain)}/subdomains"
        resp = transport.request("GET", url, {"Authorization": chaos_key, "Accept": "application/json"}, None, 6)
        if resp.status == 200 and resp.body.strip():
            data = json.loads(resp.body.decode("utf-8", "replace"))
            for sub in data.get("subdomains") or []:
                host = f"{str(sub).strip().lower()}.{domain}".strip(".")
                if in_scope(host, domain):
                    names.add(host)
    except Exception:
        pass
    return names


def collect_surface(domain, transport, resolver, cache, max_names=30, chaos_key: str = ""):
    hit = cache.get("surface")
    if hit:
        return hit["status"], {"attack_surface": hit["attack_surface"]}

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_crt = pool.submit(_fetch_crtsh, domain, transport)
        f_cs = pool.submit(_fetch_certspotter, domain, transport)
        f_ch = pool.submit(_fetch_chaos, domain, transport, chaos_key)
        crt_names, detail = f_crt.result()
        cs_names = f_cs.result()
        ch_names = f_ch.result()

    if cs_names or ch_names:
        detail = ""

    discovered = set(crt_names) | set(cs_names) | set(ch_names)
    names = [domain] + sorted(name for name in discovered if name != domain)
    names = names[:max_names]

    def resolve_host(host: str) -> tuple[str, list[str], list[str], list[str]]:
        addresses = []
        for kind in ("A", "AAAA"):
            found = _records(resolver, host, kind) or []
            addresses.extend(ip for ip in found if not skip_ip(ip))
        cnames = [c.rstrip(".").lower() for c in (_records(resolver, host, "CNAME") or []) if c.strip()]
        sources = []
        if host == domain:
            sources.append("apex")
        if host in crt_names or host in cs_names:
            sources.append("crt.sh" if host in crt_names else "ct")
        if host in ch_names:
            sources.append("passive")
        return host, addresses, cnames, sources

    resolved_rows = _map_ordered(resolve_host, names, max_workers=8)
    subs = []
    ip_hosts: dict[str, list[str]] = {}
    cname_map: dict[str, list[str]] = {}
    for host, addresses, cnames, sources in resolved_rows:
        row = {"host": host, "sources": sources, "ips": addresses}
        if cnames:
            row["cnames"] = cnames
            cname_map[host] = cnames
        subs.append(row)
        for ip in addresses:
            ip_hosts.setdefault(ip, []).append(host)

    dangling = detect_dangling_cnames(cname_map, resolver) if cname_map else []
    surface = {
        "subdomains": subs,
        "ips": [{"ip": ip, "hosts": hosts} for ip, hosts in sorted(ip_hosts.items())],
        "dangling_cnames": dangling,
        "detail": detail,
    }
    cache.put("surface", {"status": "ok", "attack_surface": surface})
    return "ok", {"attack_surface": surface}


def surface_from_scan(scan_dir):
    from echo_report import read_jsonl, read_lines

    subs = read_lines(scan_dir / "subdomains.txt")
    dns_rows = read_jsonl(scan_dir / "hosts" / "dns.json")
    ip_hosts: dict[str, list[str]] = {}
    listed = []
    seen = set()
    for row in dns_rows:
        host = str(row.get("host") or "").strip().lower()
        if not host:
            continue
        addresses = [ip for ip in (row.get("a") or []) + (row.get("aaaa") or []) if not skip_ip(str(ip))]
        listed.append({"host": host, "sources": ["scan"], "ips": addresses})
        seen.add(host)
        for ip in addresses:
            ip_hosts.setdefault(ip, []).append(host)
    for host in subs:
        if host not in seen:
            listed.append({"host": host, "sources": ["scan"], "ips": []})
    if not listed:
        return "empty", {"attack_surface": {"subdomains": [], "ips": [], "detail": "Scan sem superfície."}}
    surface = {
        "subdomains": listed,
        "ips": [{"ip": ip, "hosts": hosts} for ip, hosts in sorted(ip_hosts.items())],
        "detail": "Superfície lida dos artefatos do scan, sem nova consulta externa.",
    }
    return "ok", {"attack_surface": surface}


def _map_ordered(fn, items, max_workers: int = 6):
    seq = list(items)
    if len(seq) <= 1 or max_workers <= 1:
        return [fn(item) for item in seq]
    with ThreadPoolExecutor(max_workers=min(max_workers, len(seq))) as pool:
        return list(pool.map(fn, seq))


def collect_internetdb(ips, transport, cache, limit=15):
    usable = [ip for ip in ips if not skip_ip(ip)][:limit]
    if not usable:
        return "empty", {"internetdb": [], "internetdb_detail": "Nenhum IP público para consultar."}

    def fetch_ip(ip: str) -> dict:
        key = f"internetdb-{ip.replace(':', '_')}"
        hit = cache.get(key)
        if hit:
            return hit
        try:
            resp = transport.request(
                "GET", f"https://internetdb.shodan.io/{ip}", {"Accept": "application/json"}, None, 10
            )
        except Exception:
            return {
                "ip": ip, "status": "failed", "ports": [], "vulns": [], "hostnames": [], "tags": [],
                "http_status": None, "detail": "Falha de rede ao consultar inteligência passiva.",
            }
        if resp.status == 404:
            row = {
                "ip": ip, "status": "empty", "ports": [], "vulns": [], "hostnames": [], "tags": [],
                "http_status": 404, "detail": "HTTP 404: base passiva sem dados para este IP.",
            }
            cache.put(key, row)
            return row
        if resp.status != 200:
            return {
                "ip": ip, "status": "failed", "ports": [], "vulns": [], "hostnames": [], "tags": [],
                "http_status": resp.status, "detail": _http_detail(resp.status, resp.body),
            }
        try:
            data = json.loads(resp.body.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            return {
                "ip": ip, "status": "failed", "ports": [], "vulns": [], "hostnames": [], "tags": [],
                "http_status": resp.status, "detail": "HTTP 200: resposta não é JSON.",
            }
        ports = []
        for port in data.get("ports") or []:
            try:
                ports.append(int(port))
            except (TypeError, ValueError):
                continue
        row = {
            "ip": ip,
            "status": "ok",
            "ports": ports,
            "vulns": [str(item) for item in (data.get("vulns") or [])],
            "hostnames": [str(item) for item in (data.get("hostnames") or [])],
            "tags": [str(item) for item in (data.get("tags") or [])],
            "http_status": 200,
            "detail": "",
        }
        cache.put(key, row)
        return row

    rows = _map_ordered(fetch_ip, usable, max_workers=6)
    any_ok = any(row.get("status") == "ok" for row in rows)
    any_failed = any(row.get("status") == "failed" for row in rows)
    if any_ok or any(row["status"] == "empty" for row in rows):
        status = "ok" if any_ok else "empty"
    else:
        status = "failed" if any_failed else "empty"
    failed = [row.get("detail") or "" for row in rows if row.get("status") == "failed" and row.get("detail")]
    detail = " | ".join(dict.fromkeys(failed)) if failed else ""
    return status, {"internetdb": rows, "internetdb_detail": detail}


def _http_detail(status: int, body: bytes) -> str:
    text = (body or b"").decode("utf-8", "replace").strip().replace("\n", " ")[:180]
    if text:
        return f"HTTP {status}: {text}"
    return f"HTTP {status}"


def collect_probe(domain, http_get, probes=None):
    last = {"url": f"https://{domain}/", "status_code": None, "detail": "GET simples não respondeu."}
    for url in (f"https://{domain}/", f"http://{domain}/"):
        try:
            got = http_get(url) or {}
        except Exception:
            continue
        if got.get("status_code"):
            wk_fn = getattr(probes, "well_known", None) if probes is not None else None
            cert_fn = getattr(probes, "tls_cert_quick", None) if probes is not None else None
            wk = {}
            cert = {}
            if callable(wk_fn):
                try:
                    wk = wk_fn(domain) or {}
                except Exception:
                    wk = {}
            if callable(cert_fn) and url.startswith("https://"):
                try:
                    cert = cert_fn(domain, 443) or {}
                except Exception:
                    cert = {}
            analyzed = analyze_apex_probe(url, got, cert_info=cert, well_known=wk)
            analyzed["detail"] = "GET simples no apex, sem crawling."
            return "ok", {"target_probe": analyzed}
    return "failed", {"target_probe": last}


def _optional(name, key, call, skipped_detail):
    if not key:
        return {"status": "skipped", "detail": skipped_detail}
    try:
        return call()
    except Exception:
        return {"status": "failed", "detail": f"{name} falhou. O restante do Raio-X segue."}


def _dnsbl(ip: str, zone: str, resolver):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "zone": zone, "listed": False, "status": "failed"}
    if addr.version == 4:
        reversed_ip = ".".join(reversed(str(addr).split(".")))
    else:
        nibbles = addr.exploded.replace(":", "")
        reversed_ip = ".".join(reversed(nibbles))
    rows = _records(resolver, f"{reversed_ip}.{zone}", "A")
    if rows is None:
        return {"ip": ip, "zone": zone, "listed": False, "status": "failed"}
    listed = any(item.startswith("127.0.0.") for item in rows)
    return {"ip": ip, "zone": zone, "listed": listed, "status": "ok"}


def collect_reputation(domain, ips, resolver, transport, keys):
    spf_state, spf_rows = _txt(resolver, domain)
    dmarc_state, dmarc_rows = _txt(resolver, f"_dmarc.{domain}")
    ds = _records(resolver, domain, "DS") or []
    caa = _records(resolver, domain, "CAA") or []
    mx = _records(resolver, domain, "MX") or []
    email_and_saas = analyze_email_spoofability(spf_rows, dmarc_rows, mx, caa, ds)
    dnsbl_pairs = [(ip, zone) for ip in ips[:5] for zone in DNSBL_ZONES]
    dnsbl = _map_ordered(lambda pair: _dnsbl(pair[0], pair[1], resolver), dnsbl_pairs, max_workers=5)
    reputation = {
        "email_dns": email_and_saas["email_dns"],
        "saas_footprint": email_and_saas["saas_footprint"],
        "dnsbl": dnsbl,
        "safe_browsing": _safe_browsing(transport, domain, keys.get("safe_browsing", "")),
        "urlhaus": _urlhaus(transport, domain, keys.get("urlhaus", "")),
        "virustotal": _virustotal(transport, domain, keys.get("virustotal", "")),
        "abuseipdb": _abuseipdb(transport, ips[:2], keys.get("abuseipdb", "")),
        "detail": "",
    }
    if spf_state == "failed" and dmarc_state == "failed" and not dnsbl:
        return "failed", {"reputation": reputation}
    return "ok", {"reputation": reputation}


def _safe_browsing(transport, domain, key):
    def call():
        url = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + quote(key, safe="")
        body = json.dumps(
            {
                "client": {"clientId": "echo-raio-x", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": f"https://{domain}/"}],
                },
            }
        ).encode()
        resp = transport.request("POST", url, {"Content-Type": "application/json"}, body, 15)
        if resp.status != 200:
            return {"status": "failed", "detail": f"Reputação web respondeu {resp.status}."}
        data = json.loads(resp.body.decode("utf-8", "replace") or "{}")
        matches = data.get("matches") or []
        detail = "Nenhuma ameaça listada." if not matches else f"{len(matches)} correspondência(s)."
        return {"status": "ok", "matches": len(matches), "detail": detail}

    return _optional(
        "Reputação web",
        key,
        call,
        "Chave de API opcional ausente.",
    )


def _urlhaus(transport, domain, key):
    def call():
        body = f"host={quote(domain)}".encode()
        resp = transport.request(
            "POST",
            "https://urlhaus-api.abuse.ch/v1/host/",
            {"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"},
            body,
            15,
        )
        if resp.status != 200:
            return {"status": "failed", "detail": f"Feed de URLs respondeu {resp.status}."}
        data = json.loads(resp.body.decode("utf-8", "replace") or "{}")
        query_status = str(data.get("query_status") or "")
        return {"status": "ok", "query_status": query_status, "detail": query_status or "consulta concluída"}

    return _optional("Feed de URLs", key, call, "Chave de API opcional ausente.")


def _virustotal(transport, domain, key):
    def call():
        resp = transport.request(
            "GET",
            f"https://www.virustotal.com/api/v3/domains/{quote(domain)}",
            {"x-apikey": key, "Accept": "application/json"},
            None,
            15,
        )
        if resp.status != 200:
            return {"status": "failed", "detail": f"Análise multi-motor respondeu {resp.status}."}
        data = json.loads(resp.body.decode("utf-8", "replace") or "{}")
        stats = ((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious") or 0)
        return {"status": "ok", "malicious": malicious, "detail": f"{malicious} motor(es) marcaram o domínio."}

    return _optional("Análise multi-motor", key, call, "Chave de API opcional ausente.")


def _abuseipdb(transport, ips, key):
    def call():
        results = []
        for ip in ips:
            resp = transport.request(
                "GET",
                f"https://api.abuseipdb.com/api/v2/check?ipAddress={quote(ip)}&maxAgeInDays=90",
                {"Key": key, "Accept": "application/json"},
                None,
                15,
            )
            if resp.status != 200:
                results.append({"ip": ip, "status": "failed"})
                continue
            data = json.loads(resp.body.decode("utf-8", "replace") or "{}")
            block = data.get("data") or {}
            results.append(
                {
                    "ip": ip,
                    "status": "ok",
                    "abuse_confidence_score": block.get("abuseConfidenceScore"),
                    "total_reports": block.get("totalReports"),
                }
            )
        return {
            "status": "ok" if results else "empty",
            "role": "reinforcement",
            "results": results,
            "detail": "Reforço opcional. A reputação principal continua sendo o DNSBL.",
        }

    skipped = _optional(
        "Reputação de IP",
        key,
        call,
        "Chave de API opcional ausente. DNSBL cobre a reputação principal.",
    )
    skipped.setdefault("role", "reinforcement")
    return skipped


def credential_view(result: DehashedResult, phase: str, domain: str, extra_emails=(), extra_tokens=(), catalog=None) -> tuple[str, dict]:
    base = {
        "status": result.status,
        "total": result.total,
        "unique_emails": result.unique_emails,
        "balance": result.balance,
        "cached": result.cached,
        "requests": result.requests,
        "detail": result.detail,
        "summary": _credential_summary(result, domain, phase),
        "mentions": {
            "total": result.mentions_total,
            "label": MENTIONS_LABEL,
            "detail": result.mentions_detail,
        },
        "basis": result.basis,
    }
    entries = list(result.entries)
    if phase in ("b", "c"):
        entries = _with_dates(entries, catalog)
        base["date_note"] = (
            f"{PUBLICATION_NOTE} Sem correspondência no catálogo, a data fica desconhecida e vai para o fim da lista."
        )
    return result.status, _phase_credentials(phase, base, entries, result.observed_at, extra_emails, extra_tokens)


def _credential_summary(result: DehashedResult, domain: str, phase: str) -> str:
    if result.status == "skipped":
        return "Módulo de credenciais não consultado: chave de API ausente."
    if result.status == "failed":
        return result.detail
    unique = result.unique_emails or 0
    records = result.total or 0
    if records == 0:
        lead = f"Nenhum e-mail @{domain} na busca de e-mail."
    else:
        lead = f"{unique} e-mails únicos @{domain} ({records} registros na busca de e-mail)."
    if result.cached or result.requests == 0:
        credit = " Resultado em cache. Nenhum crédito novo."
    else:
        credit = " Até duas consultas neste scan, no máximo dois créditos."
    tail = " As senhas não saem neste documento." if phase == "a" else " Senhas mascaradas."
    return lead + credit + tail


def _with_dates(entries: list, catalog) -> list:
    dated = []
    for entry in entries:
        meta = {
            "breach_date": None,
            "date_kind": None,
            "date_source": "unknown",
            "description": "Data desconhecida.",
        }
        if catalog is not None:
            meta = catalog.lookup(entry.get("database_name") or "")
        row = dict(entry)
        row.update(meta)
        dated.append(row)
    dated.sort(key=lambda item: (bool(item.get("breach_date")), item.get("breach_date") or ""), reverse=True)
    return dated


def _phase_credentials(phase, base, entries, observed_at, extra_emails, extra_tokens):
    if phase == "a":
        return {"credentials": base}
    recent = [_public_leak(item) for item in entries[:3]]
    if phase == "b":
        base["recent"] = recent
        return {"credentials": base}
    vips, triage = _vip_triage(entries, extra_emails, extra_tokens)
    base["recent"] = recent
    base["lifecycle"] = [_lifecycle_row(item, observed_at) for item in entries]
    base["vips"] = vips
    base["triage"] = triage
    return {"credentials": base}


def _public_leak(entry: dict) -> dict:
    return {
        "id": entry.get("id") or "",
        "email": entry.get("email") or "",
        "database_name": entry.get("database_name") or "",
        "password_masked": entry.get("password_masked") or "",
        "has_password": bool(entry.get("has_password")),
        "breach_date": entry.get("breach_date"),
        "date_kind": entry.get("date_kind"),
        "date_source": entry.get("date_source") or "unknown",
        "description": entry.get("description") or "Data desconhecida.",
    }


def _lifecycle_row(entry: dict, observed_at: str) -> dict:
    exposed = bool(entry.get("has_password") or entry.get("has_hash"))
    return {
        "id": entry.get("id") or "",
        "email": entry.get("email") or "",
        "database_name": entry.get("database_name") or "",
        "password_masked": entry.get("password_masked") or "",
        "has_password": bool(entry.get("has_password")),
        "has_hash": bool(entry.get("has_hash")),
        "observed_at": observed_at,
        "status": "exposed" if exposed else "listed",
        "breach_date": entry.get("breach_date"),
        "date_kind": entry.get("date_kind"),
        "date_source": entry.get("date_source") or "unknown",
        "description": entry.get("description") or "Data desconhecida.",
    }


def _vip_triage(entries, extra_emails, extra_tokens):
    tokens = VIP_TOKENS + tuple(tok.strip().lower() for tok in extra_tokens if tok.strip())
    listed = {email.strip().lower() for email in extra_emails if email.strip()}
    vips = []
    triage = []
    for entry in entries:
        email = (entry.get("email") or "").lower()
        local = email.split("@", 1)[0]
        reason = ""
        if email and email in listed:
            reason = "lista VIVA_VIP_EMAILS"
        else:
            for token in tokens:
                if token and token in local:
                    reason = f"identificador de cargo ({token})"
                    break
        if reason:
            vips.append({"email": email, "reason": reason})
        has_password = bool(entry.get("has_password"))
        if reason and has_password:
            priority, why = "alta", "VIP com senha exposta"
        elif has_password:
            priority, why = "media", "senha exposta"
        elif reason:
            priority, why = "media", "VIP sem senha neste recorte"
        else:
            priority, why = "baixa", "credencial sem senha neste recorte"
        triage.append({"email": email, "priority": priority, "reason": why})
    return vips, triage


def collect_credentials(domain, transport, cache, api_key, phase, clock, extra_emails=(), extra_tokens=(), skip_dehashed=False):
    effective_key = "" if skip_dehashed else api_key
    client = DehashedClient(transport, cache, api_key=effective_key, clock=clock)
    result = client.search_domain(domain, skip=skip_dehashed)
    catalog = None
    if phase in ("b", "c"):
        catalog = BreachCatalog(
            Path(cache.dir).parent / "catalog",
            transport,
            api_key=effective_key or "",
            clock=clock,
        )
    return credential_view(result, phase, domain, extra_emails, extra_tokens, catalog)


def _spf(domain, resolver):
    lookups = 0
    record = ""
    seen: set[str] = set()

    def walk(name: str) -> None:
        nonlocal lookups, record
        name = name.rstrip(".").lower()
        if name in seen or lookups > 12:
            return
        seen.add(name)
        _state, rows = _txt(resolver, name)
        spf = next((row for row in rows if row.lower().startswith("v=spf1")), "")
        if name == domain:
            record = spf
        if not spf:
            return
        for term in spf.split()[1:]:
            if lookups > 12:
                return
            body = term[1:] if term[:1] in "+-~?" else term
            lower = body.lower()
            if lower.startswith("redirect="):
                lookups += 1
                walk(body.split("=", 1)[1])
                return
            if ":" in body:
                kind, arg = body.split(":", 1)
            elif "=" in body:
                continue
            else:
                kind, arg = body, ""
            kind = kind.lower()
            if kind not in {"include", "a", "mx", "ptr", "exists"}:
                continue
            lookups += 1
            if kind == "include" and arg:
                walk(arg)
            elif kind == "mx":
                hosts = _records(resolver, arg or name, "MX") or []
                lookups += len(hosts)

    walk(domain)
    if not record:
        return {"status": "empty", "record": "", "lookup_count": 0, "exceeds_ten": False, "detail": "Sem SPF."}
    exceeds = lookups > 10
    detail = ""
    if exceeds:
        detail = "Mais de 10 consultas DNS. O SPF pode falhar com permerror (RFC 7208)."
    return {"status": "ok", "record": record, "lookup_count": lookups, "exceeds_ten": exceeds, "detail": detail}


def collect_mail(domain, resolver, transport, probes, cache):
    hit = cache.get("mail")
    if hit:
        return hit["status"], {"email": hit["email"]}
    email = {
        "spf": _spf(domain, resolver),
        "dkim": _dkim(domain, resolver),
        "dmarc": _dmarc(domain, resolver),
        "mta_sts": _mta_sts(domain, resolver, transport),
        "tls_rpt": _tagged_txt(resolver, f"_smtp._tls.{domain}", "v=tlsrptv1", "TLS-RPT"),
        "bimi": _tagged_txt(resolver, f"default._bimi.{domain}", "v=bimi1", "BIMI"),
        "dnssec": _dnssec(domain, resolver),
        "caa": _caa(domain, resolver),
        "starttls": _starttls(domain, resolver, probes),
        "dnsbl": [],
        "rdap": _rdap(domain, transport, cache),
    }
    ips = []
    for kind in ("A", "AAAA"):
        ips.extend(ip for ip in (_records(resolver, domain, kind) or []) if not skip_ip(ip))
    dnsbl_pairs = [(ip, zone) for ip in ips[:5] for zone in DNSBL_ZONES]
    email["dnsbl"] = _map_ordered(lambda pair: _dnsbl(pair[0], pair[1], resolver), dnsbl_pairs, max_workers=5)
    status = "failed" if email["spf"]["status"] == "failed" and email["dmarc"]["status"] == "failed" else "ok"
    if status == "ok":
        cache.put("mail", {"status": status, "email": email})
    return status, {"email": email}


def _dkim(domain, resolver):
    def check_selector(selector: str):
        state, rows = _txt(resolver, f"{selector}._domainkey.{domain}")
        if state == "ok" and any("v=dkim1" in row.lower() or "p=" in row.lower() for row in rows):
            return {"selector": selector, "present": True}
        return None

    found = [item for item in _map_ordered(check_selector, DKIM_SELECTORS, max_workers=5) if item]
    if not found:
        return {"status": "empty", "selectors": [], "detail": "Nenhum seletor comum publicou DKIM."}
    return {"status": "ok", "selectors": found, "detail": ""}


def _dmarc(domain, resolver):
    state, rows = _txt(resolver, f"_dmarc.{domain}")
    record = next((row for row in rows if row.lower().startswith("v=dmarc1")), "")
    if not record:
        return {
            "status": "empty" if state != "failed" else "failed",
            "record": "",
            "policy": "",
            "rua": "",
            "policy_none": False,
            "has_rua": False,
            "detail": "Sem DMARC." if state != "failed" else "Falha ao ler o DMARC.",
        }
    policy = ""
    rua = ""
    for part in record.split(";"):
        item = part.strip()
        lower = item.lower()
        if lower.startswith("p="):
            policy = item.split("=", 1)[1].strip().lower()
        elif lower.startswith("rua="):
            rua = item.split("=", 1)[1].strip()
    return {
        "status": "ok",
        "record": record,
        "policy": policy,
        "rua": rua,
        "policy_none": policy == "none",
        "has_rua": bool(rua),
        "detail": "Política p=none só monitora." if policy == "none" else "",
    }


def _mta_sts(domain, resolver, transport):
    state, rows = _txt(resolver, f"_mta-sts.{domain}")
    record = next((row for row in rows if row.lower().startswith("v=stsv1")), "")
    mode = ""
    detail = ""
    if record:
        try:
            resp = transport.request(
                "GET", f"https://mta-sts.{domain}/.well-known/mta-sts.txt", {"Accept": "text/plain"}, None, 10
            )
            if resp.status == 200:
                for line in resp.body.decode("utf-8", "replace").splitlines():
                    if line.lower().startswith("mode:"):
                        mode = line.split(":", 1)[1].strip()
        except Exception:
            detail = "TXT presente; a política HTTP não respondeu."
    if not record:
        return {
            "status": "empty" if state != "failed" else "failed",
            "record": "",
            "policy_mode": "",
            "detail": "Sem MTA-STS." if state != "failed" else "Falha ao ler o MTA-STS.",
        }
    return {"status": "ok", "record": record, "policy_mode": mode, "detail": detail}


def _tagged_txt(resolver, name, prefix, label):
    state, rows = _txt(resolver, name)
    record = next((row for row in rows if row.lower().startswith(prefix)), "")
    if record:
        return {"status": "ok", "record": record[:300], "detail": ""}
    if state == "failed":
        return {"status": "failed", "record": "", "detail": f"Falha ao ler {label}."}
    return {"status": "empty", "record": "", "detail": f"Sem {label}."}


def _dnssec(domain, resolver):
    rows = _records(resolver, domain, "DS")
    if rows is None:
        return {"status": "failed", "ds_present": False, "detail": "Falha ao consultar DS."}
    if not rows:
        return {"status": "empty", "ds_present": False, "detail": "Sem DS no pai. Isso não valida a cadeia inteira."}
    return {"status": "ok", "ds_present": True, "detail": "Há DS publicado. A cadeia não foi validada de ponta a ponta."}


def _caa(domain, resolver):
    rows = _records(resolver, domain, "CAA")
    if rows is None:
        return {"status": "failed", "records": [], "detail": "Falha ao consultar CAA."}
    if not rows:
        return {"status": "empty", "records": [], "detail": "Sem CAA."}
    return {"status": "ok", "records": rows[:10], "detail": ""}


def _starttls(domain, resolver, probes):
    hosts = _records(resolver, domain, "MX") or []

    def probe_mx(host: str) -> dict:
        try:
            got = probes.starttls(host, 25) or {}
        except Exception:
            got = {"ok": False, "detail": "falha na sonda"}
        return {
            "host": host,
            "port": 25,
            "ok": bool(got.get("ok")),
            "cert_algorithm": got.get("cert_algorithm") or "",
            "cert_bits": got.get("cert_bits"),
            "not_after": got.get("not_after") or "",
            "detail": got.get("detail") or "",
        }

    return _map_ordered(probe_mx, hosts[:3], max_workers=3)


def _rdap(domain, transport, cache):
    hit = cache.get("rdap")
    if hit:
        return hit
    try:
        resp = transport.request("GET", f"https://rdap.org/domain/{quote(domain)}", {"Accept": "application/rdap+json"}, None, 15)
    except Exception:
        return {"status": "failed", "expiration": "", "registrar": "", "detail": "RDAP indisponível."}
    if resp.status != 200:
        return {"status": "failed", "expiration": "", "registrar": "", "detail": f"RDAP respondeu {resp.status}."}
    try:
        data = json.loads(resp.body.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return {"status": "failed", "expiration": "", "registrar": "", "detail": "RDAP não é JSON."}
    expiration = ""
    for event in data.get("events") or []:
        if str(event.get("eventAction") or "").lower() == "expiration":
            expiration = str(event.get("eventDate") or "")
            break
    registrar = _registrar_name(data)
    result = {"status": "ok" if expiration else "empty", "expiration": expiration, "registrar": registrar, "detail": ""}
    if result["status"] in ("ok", "empty"):
        cache.put("rdap", result)
    return result


def _registrar_name(data: dict) -> str:
    for entity in data.get("entities") or []:
        roles = [str(role).lower() for role in entity.get("roles") or []]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray") or []
        if len(vcard) < 2:
            continue
        for item in vcard[1]:
            if isinstance(item, list) and item and item[0] == "fn" and len(item) >= 4:
                return str(item[3])
    return ""


def collect_headers(urls, http_get, cache=None):
    if cache is not None:
        hit = cache.get("headers")
        if hit:
            return hit["status"], {"http_headers": hit["rows"]}
    rows = []
    for url in urls[:3]:
        try:
            got = http_get(url) or {}
        except Exception:
            got = {}
        headers = {str(key).lower(): str(value) for key, value in (got.get("headers") or {}).items()}
        present = {name: headers[name] for name in SECURITY_HEADERS if headers.get(name)}
        missing = [name for name in SECURITY_HEADERS if name not in present]
        tech_headers = extract_http_signals(headers, got.get("set_cookies"), got.get("body_signals"))
        rows.append(
            {
                "url": url,
                "final_url": str(got.get("final_url") or url),
                "status_code": got.get("status_code"),
                "present": present,
                "missing": missing,
                "tech_headers": tech_headers,
                "detail": "" if got.get("status_code") else "GET não respondeu.",
            }
        )
    if not urls:
        status = "empty"
    elif rows and all(row["status_code"] is None for row in rows):
        status = "failed"
    else:
        status = "ok"
    if cache is not None and status in ("ok", "empty"):
        cache.put("headers", {"status": status, "rows": rows})
    return status, {"http_headers": rows}


def dnstwist_argv(binary: str, domain: str) -> list[str]:
    return [binary, "--registered", "--format", "json", domain]


def dnstwist_runner(timeout: float):
    def run(domain: str):
        binary = shutil.which("dnstwist")
        if not binary:
            return "missing", None
        try:
            proc = subprocess.run(dnstwist_argv(binary, domain), capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return "timeout", None
        if not (proc.stdout or "").strip():
            return "failed", None
        try:
            return "ok", json.loads(proc.stdout)
        except json.JSONDecodeError:
            return "failed", None

    return run


def _permutations(domain: str, limit: int = 40) -> list[tuple[str, str]]:
    label, dot, rest = domain.partition(".")
    found: list[tuple[str, str]] = []
    seen = {domain}

    def add(new_label: str, fuzzer: str) -> None:
        if len(found) >= limit or len(new_label) < 2:
            return
        host = new_label + (dot + rest if dot else "")
        if host in seen:
            return
        seen.add(host)
        found.append((host, fuzzer))

    homoglyphs = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5"}
    for index in range(len(label)):
        add(label[:index] + label[index + 1 :], "omission")
    for index in range(len(label) - 1):
        swapped = label[:index] + label[index + 1] + label[index] + label[index + 2 :]
        add(swapped, "transposition")
    for index, char in enumerate(label):
        add(label[:index] + char + label[index:], "repetition")
        if char in homoglyphs:
            add(label[:index] + homoglyphs[char] + label[index + 1 :], "homoglyph")
    return found


def collect_lookalikes(domain, resolver, cache, runner=None, limit=30):
    hit = cache.get("lookalikes")
    if hit:
        return hit["status"], {"lookalikes": hit["lookalikes"]}
    if runner is None:
        runner = dnstwist_runner(90)
    state, rows = runner(domain)
    domains = []
    engine = "builtin"
    detail = ""
    if state == "ok":
        engine = "dnstwist"
        domains = _rows_to_domains(domain, rows)[:limit]
    elif state == "timeout":
        payload = {
            "status": "failed",
            "engine": "dnstwist",
            "domains": [],
            "detail": "Análise estendida de domínios parecidos excedeu o tempo. Nenhuma consulta HTTP foi feita.",
        }
        return "failed", {"lookalikes": payload}
    elif state == "failed":
        payload = {
            "status": "failed",
            "engine": "dnstwist",
            "domains": [],
            "detail": "Análise estendida de domínios parecidos não devolveu resposta válida.",
        }
        return "failed", {"lookalikes": payload}
    else:
        engine = "builtin"
        detail = "Gerador interno, só com resolução DNS, sem HTTP."
        for host, fuzzer in _permutations(domain, limit):
            addresses = [ip for ip in (_records(resolver, host, "A") or []) if not skip_ip(ip)]
            if addresses:
                domains.append({"domain": host, "dns_a": addresses, "fuzzer": fuzzer})
    status = "ok" if domains else "empty"
    payload = {"status": status, "engine": engine, "domains": domains[:limit], "detail": detail}
    if status in ("ok", "empty"):
        cache.put("lookalikes", {"status": status, "lookalikes": payload})
    return status, {"lookalikes": payload}


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _rows_to_domains(domain: str, rows) -> list[dict]:
    found = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        host = str(row.get("domain") or "")
        fuzzer = str(row.get("fuzzer") or "")
        if not host or host == domain or fuzzer in {"*original", "original"}:
            continue
        dns_a = row.get("dns_a") or []
        if isinstance(dns_a, str):
            dns_a = [dns_a]
        dns_a = [str(item).strip() for item in dns_a if item and not str(item).startswith("!") and _valid_ip(str(item).strip())]
        if not dns_a:
            continue
        found.append({"domain": host, "dns_a": dns_a, "fuzzer": fuzzer})
    return found


def collect_ssllabs(domain, transport, cache, timeout_sec=120, sleep=None, now=None):
    import time

    hit = cache.get("ssllabs")
    if hit:
        hit = dict(hit)
        hit["cached"] = True
        return hit.get("status") or "ok", hit
    sleeper = sleep or time.sleep
    clock = now or time.monotonic
    deadline = clock() + timeout_sec
    first = True
    result = {
        "status": "failed",
        "grade": "",
        "key_alg": "",
        "key_size": None,
        "cached": False,
        "detail": "Diagnóstico TLS externo não ficou pronto no tempo desta fase.",
    }
    while clock() < deadline:
        params = "fromCache=on&all=done"
        if first:
            params += "&startNew=on"
            first = False
        url = f"https://api.ssllabs.com/api/v3/analyze?host={quote(domain)}&{params}"
        try:
            resp = transport.request("GET", url, {"Accept": "application/json"}, None, 20)
        except Exception:
            result["detail"] = "Diagnóstico TLS externo indisponível."
            break
        if resp.status != 200:
            result["detail"] = f"Diagnóstico TLS externo respondeu {resp.status}."
            break
        try:
            data = json.loads(resp.body.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            result["detail"] = "Resposta do diagnóstico TLS externo não é JSON."
            break
        state = data.get("status")
        if state == "READY":
            endpoints = data.get("endpoints") or []
            grade = ""
            key = {}
            if endpoints:
                grade = str(endpoints[0].get("grade") or "")
                key = (endpoints[0].get("details") or {}).get("key") or {}
            result = {
                "status": "ok" if grade else "empty",
                "grade": grade,
                "key_alg": str(key.get("alg") or ""),
                "key_size": key.get("size"),
                "cached": False,
                "detail": "",
            }
            cache.put("ssllabs", result)
            return result["status"], result
        if state == "ERROR":
            result["detail"] = "Diagnóstico TLS externo retornou erro."
            break
        remaining = deadline - clock()
        if remaining <= 0:
            break
        sleeper(min(5, remaining))
    return "failed", result


def cached_ssllabs(cache):
    hit = cache.get("ssllabs")
    if not hit:
        return "skipped", {
            "status": "skipped",
            "grade": "",
            "key_alg": "",
            "key_size": None,
            "cached": False,
            "detail": "O diagnóstico TLS externo só é consultado na fase B. Não há cache deste domínio.",
        }
    hit = dict(hit)
    hit["cached"] = True
    return hit.get("status") or "ok", hit


def collect_pqc(targets, probes, catalog_pq, cache):
    def probe_target(target: dict) -> dict:
        key = f"pqc-{target['kind']}-{target['host']}-{target['port']}"
        hit = cache.get(key)
        if hit and not (target["kind"] == "tls" and hit.get("probed") and not hit.get("cert_algorithm")):
            return hit
        row = blank_host(target["host"], target["port"], target["kind"])
        try:
            if target["kind"] == "tls":
                got = probes.tls(target["host"], target["port"]) or {}
            else:
                got = probes.ssh(target["host"], target["port"]) or {}
        except Exception:
            got = {"probed": False, "detail": "falha na sonda"}
        for field in (
            "probed",
            "skipped",
            "tls13",
            "hybrid",
            "group",
            "cert_algorithm",
            "cert_bits",
            "kex",
            "post_quantum_kex",
            "detail",
        ):
            if field in got:
                row[field] = got[field]
        if row["kind"] == "tls":
            row["cert_note"] = CERT_NOTE
        if row.get("probed"):
            cache.put(key, row)
        return row

    hosts = _map_ordered(probe_target, targets, max_workers=6)
    probed = [host for host in hosts if host.get("probed")]
    if hosts and all(host.get("skipped") for host in hosts) and not probed:
        status = "skipped"
        indicator = None
    elif not probed:
        status = "empty"
        indicator = "not_ready" if hosts else None
    else:
        status = "ok"
        indicator = indicator_for(hosts)
    doc = {
        "indicator": indicator,
        "explanation": catalog_pq["explanation"],
        "recommendations": list(catalog_pq["recommendations"]),
        "reference": catalog_pq["reference"],
        "reference_url": catalog_pq["reference_url"],
        "hosts": hosts,
        "detail": "",
    }
    return status, {"post_quantum": doc}


def pqc_targets_for_apex(domain: str) -> list[dict]:
    return [{"host": domain, "port": 443, "kind": "tls"}, {"host": domain, "port": 22, "kind": "ssh"}]


def pqc_targets_from_scan(scan_dir, domain: str, limit: int) -> list[dict]:
    from echo_report import read_lines

    targets = [{"host": domain, "port": 443, "kind": "tls"}]
    seen = {(domain, 443, "tls")}
    for url in read_lines(scan_dir / "hosts" / "alive.txt"):
        if not url.lower().startswith("https://"):
            continue
        host = url.split("://", 1)[-1].split("/", 1)[0]
        if host.startswith("["):
            continue
        name, _, port = host.rpartition(":")
        if port.isdigit():
            host_name, host_port = name, int(port)
        else:
            host_name, host_port = host, 443
        if not host_name or (host_name, host_port, "tls") in seen:
            continue
        if len([item for item in targets if item["kind"] == "tls"]) >= limit:
            break
        seen.add((host_name, host_port, "tls"))
        targets.append({"host": host_name, "port": host_port, "kind": "tls"})
    for line in read_lines(scan_dir / "hosts" / "ports.txt"):
        host, sep, port = line.rpartition(":")
        if sep and port == "22" and host and (host, 22, "ssh") not in seen:
            seen.add((host, 22, "ssh"))
            targets.append({"host": host, "port": 22, "kind": "ssh"})
            break
    return targets


def rsa_from_hosts(hosts: list[dict]) -> list[dict]:
    rows = []
    for host in hosts:
        if host.get("kind") != "tls" or not host.get("cert_algorithm"):
            continue
        rows.append(
            {
                "host": host["host"],
                "port": host["port"],
                "algorithm": host["cert_algorithm"],
                "bits": host.get("cert_bits"),
                "note": CERT_NOTE,
            }
        )
    return rows

