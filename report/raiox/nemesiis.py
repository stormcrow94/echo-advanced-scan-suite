"""Detector de sinais externos de exposição à CVE-2026-142748 (NemesIIS)."""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

NEMESIIS_CVE = "CVE-2026-142748"
NEMESIIS_NAME = "NemesIIS"
NEMESIIS_PATCH_DATE = "2026-12-08"
NEMESIIS_REFERENCES = [
    "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
]

_IIS_VER_RE = re.compile(r"\b(?:microsoft-)?iis(?:/|:|\s+)(\d+(?:\.\d+)?)", re.I)
_IIS_TOKEN_RE = re.compile(r"\b(?:microsoft-)?iis\b", re.I)
_ASPNET_VER_RE = re.compile(r"\b(\d+\.\d+\.\d+(?:\.\d+)?)\b")
_ASPX_PATH_RE = re.compile(r"(?:\.aspx|\.ashx|\.asmx|webresource\.axd|scriptresource\.axd)$", re.I)

_WAF_HDR_TOKENS = (
    ("cf-ray", "Cloudflare"),
    ("x-amz-cf-id", "AWS CloudFront"),
    ("x-azure-ref", "Azure Front Door"),
    ("x-akamai-transformed", "Akamai"),
    ("x-iinfo", "Imperva / Incapsula"),
    ("x-sucuri-id", "Sucuri WAF"),
    ("x-vercel-id", "Vercel"),
    ("x-nf-request-id", "Netlify"),
)


def _host_of(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        return (urlsplit(raw).netloc or "").lower()
    return raw.split("/", 1)[0].lower()


def _detect_waf_name(headers: dict[str, str]) -> str:
    server = headers.get("server", "").lower()
    via = headers.get("via", "").lower()
    for hdr, label in _WAF_HDR_TOKENS:
        if hdr in headers:
            return label
    if "cloudflare" in server:
        return "Cloudflare"
    if "cloudfront" in server or "cloudfront" in via:
        return "AWS CloudFront"
    if "akamai" in server:
        return "Akamai"
    if "fastly" in via:
        return "Fastly"
    if "bigip" in server or "x-wa-info" in headers:
        return "F5 BIG-IP"
    if "sucuri" in server:
        return "Sucuri WAF"
    return ""


def _is_classic_aspnet(text: str) -> bool:
    low = str(text or "").lower()
    return "asp.net" in low and "asp.net core" not in low


def extract_http_signals(
    headers: dict[str, str] | None,
    set_cookies: list[str] | None = None,
    body_signals: list[str] | None = None,
) -> dict:
    """Extrai sinais não intrusivos de IIS e ASP.NET clássico a partir de resposta HTTP."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    server = h.get("server", "").strip()
    x_aspnet = h.get("x-aspnet-version", "").strip()
    x_powered = h.get("x-powered-by", "").strip()
    cookies = [str(c) for c in (set_cookies or []) if str(c).strip()]
    if not cookies and h.get("set-cookie"):
        cookies = [h["set-cookie"]]

    iis_ver = ""
    has_iis = False
    if server:
        m = _IIS_VER_RE.search(server)
        if m:
            has_iis = True
            iis_ver = m.group(1)
        elif _IIS_TOKEN_RE.search(server):
            has_iis = True

    aspnet_ver = ""
    signals: list[str] = []
    if has_iis:
        signals.append(f"Server: Microsoft-IIS/{iis_ver}" if iis_ver else f"Server: {server[:60]}")
    if x_aspnet:
        m_asp = _ASPNET_VER_RE.search(x_aspnet)
        aspnet_ver = m_asp.group(1) if m_asp else x_aspnet[:40]
        signals.append(f"X-AspNet-Version: {aspnet_ver}")
    if _is_classic_aspnet(x_powered):
        signals.append(f"X-Powered-By: {x_powered[:60]}")
    if any("asp.net_sessionid" in c.lower() for c in cookies):
        signals.append("Cookie ASP.NET_SessionId")
    for marker in body_signals or ():
        tok = str(marker).strip()
        if tok and tok not in signals:
            signals.append(tok)

    return {
        "has_iis": has_iis,
        "iis_version": iis_ver,
        "aspnet_version": aspnet_ver,
        "has_classic_aspnet": bool(
            aspnet_ver
            or _is_classic_aspnet(x_powered)
            or any("asp.net_sessionid" in c.lower() for c in cookies)
            or bool(body_signals)
        ),
        "waf_cdn": _detect_waf_name(h),
        "signals": signals,
    }


def scan_body_markers(snippet: str) -> list[str]:
    """Identifica marcadores passivos de ASP.NET WebForms/ASPX em trecho HTML."""
    low = (snippet or "").lower()
    if not low:
        return []
    markers: list[str] = []
    if "__viewstate" in low or "__eventvalidation" in low:
        markers.append("ASP.NET __VIEWSTATE")
    if ".aspx" in low or "webresource.axd" in low or "scriptresource.axd" in low:
        markers.append("Referência .aspx/.axd")
    return markers


def _new_target_bucket(target_url: str, host: str) -> dict:
    return {
        "target": target_url,
        "host": host,
        "has_iis": False,
        "iis_version": "",
        "has_classic_aspnet": False,
        "aspnet_version": "",
        "waf_cdn": "",
        "cve_confirmed": False,
        "signals": [],
        "sample_endpoints": [],
    }


def _add_signal(bucket: dict, signal: str) -> None:
    if signal and signal not in bucket["signals"]:
        bucket["signals"].append(signal)


def _add_endpoint(bucket: dict, url: str) -> None:
    if url and url not in bucket["sample_endpoints"] and len(bucket["sample_endpoints"]) < 5:
        bucket["sample_endpoints"].append(url)


def _classify_bucket(bucket: dict) -> tuple[str, str]:
    if bucket["cve_confirmed"]:
        return "confirmed", "high"
    if bucket["has_iis"] and bucket["has_classic_aspnet"]:
        return "potential", "medium"
    if bucket["has_classic_aspnet"]:
        return "potential", "medium"
    if bucket["has_iis"]:
        return "potential", "low"
    if bucket["waf_cdn"]:
        return "inconclusive_waf", "low"
    return "not_detected", "none"


def _finalize_assessment(
    buckets: dict[str, dict],
    cve_hosts: set[str] | None = None,
    lang: str = "pt-BR",
) -> dict:
    confirmed_hosts = {h.lower() for h in (cve_hosts or set()) if h}
    classified_targets: list[dict] = []
    waf_hosts: list[str] = []

    for key, bucket in buckets.items():
        if bucket["host"] in confirmed_hosts or key in confirmed_hosts:
            bucket["cve_confirmed"] = True
            _add_signal(bucket, f"{NEMESIIS_CVE} reportada em verificação de vulnerabilidade")
        status, confidence = _classify_bucket(bucket)
        if status in ("confirmed", "potential"):
            classified_targets.append({
                "target": bucket["target"] or f"https://{bucket['host']}",
                "host": bucket["host"],
                "status": status,
                "confidence": confidence,
                "iis_version": bucket["iis_version"],
                "aspnet_version": bucket["aspnet_version"],
                "waf_cdn": bucket["waf_cdn"],
                "signals": bucket["signals"][:10],
                "sample_endpoints": bucket["sample_endpoints"][:5],
            })
        elif status == "inconclusive_waf" and bucket["host"] and bucket["host"] not in waf_hosts:
            waf_hosts.append(bucket["host"])

    # Se a CVE veio apenas de IP/host sem ativo web correspondente, cria entrada mínima.
    known_hosts = {row["host"] for row in classified_targets}
    for host in sorted(confirmed_hosts - known_hosts):
        classified_targets.append({
            "target": host,
            "host": host,
            "status": "confirmed",
            "confidence": "high",
            "iis_version": "",
            "aspnet_version": "",
            "waf_cdn": "",
            "signals": [f"{NEMESIIS_CVE} associada ao ativo"],
            "sample_endpoints": [],
        })

    rank = {"confirmed": 0, "potential": 1}
    conf_rank = {"high": 0, "medium": 1, "low": 2, "none": 3}
    classified_targets.sort(key=lambda r: (rank.get(r["status"], 9), conf_rank.get(r["confidence"], 9), r["host"]))

    if any(r["status"] == "confirmed" for r in classified_targets):
        overall_status = "confirmed"
        overall_conf = "high"
    elif classified_targets:
        overall_status = "potential"
        overall_conf = "medium" if any(r["confidence"] == "medium" for r in classified_targets) else "low"
    elif waf_hosts:
        overall_status = "inconclusive_waf"
        overall_conf = "low"
    else:
        overall_status = "not_detected"
        overall_conf = "none"

    all_signals: list[str] = []
    for row in classified_targets:
        for sig in row["signals"]:
            if sig not in all_signals:
                all_signals.append(sig)

    n_targets = len(classified_targets)
    is_en = str(lang).lower().startswith("en")
    if overall_status == "confirmed":
        summary = (
            f"{NEMESIIS_CVE} ({NEMESIIS_NAME}) confirmed across {n_targets} exposed asset(s)."
            if is_en
            else f"Exposição confirmada à {NEMESIIS_NAME} ({NEMESIIS_CVE}) em {n_targets} ativo(s)."
        )
    elif overall_status == "potential" and overall_conf == "medium":
        summary = (
            f"External IIS and classic ASP.NET exposure signals detected on {n_targets} asset(s) (applicable surface for {NEMESIIS_NAME})."
            if is_en
            else (
                f"Indícios fortes de exposição à {NEMESIIS_NAME} ({NEMESIIS_CVE}) em "
                f"{n_targets} ativo(s): IIS + ASP.NET clássico detectados."
            )
        )
    elif overall_status == "potential":
        summary = (
            f"Microsoft IIS detected on {n_targets} asset(s) without external classic ASP.NET confirmation."
            if is_en
            else f"Superfície Microsoft IIS detectada em {n_targets} ativo(s), sem confirmação externa de ASP.NET clássico."
        )
    elif overall_status == "inconclusive_waf":
        summary = (
            f"WAF/CDN hides origin server headers on {len(waf_hosts)} host(s); external stack confirmation is inconclusive."
            if is_en
            else f"WAF/CDN oculta os cabeçalhos de origem em {len(waf_hosts)} host(s); análise externa inconclusiva para {NEMESIIS_NAME}."
        )
    else:
        summary = (
            f"No external Microsoft IIS or classic ASP.NET indicators detected for {NEMESIIS_NAME}."
            if is_en
            else f"Nenhum indício externo de Microsoft IIS ou ASP.NET clássico detectado para {NEMESIIS_NAME}."
        )

    limitation_note = (
        "External reconnaissance identifies exposed IIS and classic ASP.NET indicators, but cannot verify the "
        f".NET Framework patch level (System.Web.dll from {NEMESIIS_PATCH_DATE}) or web.config targetFramework "
        "without host access or firing an intrusive exploitation payload."
        if is_en
        else "A análise externa identifica indícios de IIS e ASP.NET clássico, mas não confirma se o patch do "
        f".NET Framework ({NEMESIIS_PATCH_DATE}) ou a mitigação targetFramework no web.config já foram aplicados "
        "sem acesso interno ao servidor ou disparo de payload intrusivo."
    )
    recommendation = (
        f"Validate exposed IIS hosts internally (System.Web.dll >= {NEMESIIS_PATCH_DATE} update or "
        "<httpRuntime targetFramework=\"4.6.2\" />+ on CLR 4.0; .NET 3.5 requires the security update)."
        if is_en
        else f"Validar internamente os servidores IIS expostos (atualização .NET Framework de {NEMESIIS_PATCH_DATE} "
        "ou <httpRuntime targetFramework=\"4.6.2\" />+ em CLR 4.0; .NET 3.5 exige aplicação do patch)."
    )

    return {
        "cve": NEMESIIS_CVE,
        "name": NEMESIIS_NAME,
        "kev": True,
        "status": overall_status,
        "vulnerable_indication": overall_status in ("confirmed", "potential"),
        "confidence": overall_conf,
        "requires_host_validation": overall_status == "potential",
        "summary": summary,
        "limitation_note": limitation_note,
        "recommendation": recommendation,
        "signals": all_signals[:15],
        "waf_shielded_hosts": sorted(waf_hosts)[:25],
        "targets": classified_targets[:25],
    }


def _apply_disclosure_items(bucket: dict, items: list[str]) -> None:
    for item in items or []:
        raw = str(item or "").strip()
        if not raw:
            continue
        low = raw.lower()
        if low.startswith("server:"):
            val = raw.split(":", 1)[1].strip()
            m = _IIS_VER_RE.search(val)
            if m:
                bucket["has_iis"] = True
                bucket["iis_version"] = bucket["iis_version"] or m.group(1)
                _add_signal(bucket, f"Server: Microsoft-IIS/{m.group(1)}")
            elif _IIS_TOKEN_RE.search(val):
                bucket["has_iis"] = True
                _add_signal(bucket, f"Server: {val[:60]}")
        elif low.startswith("x-aspnet-version:"):
            val = raw.split(":", 1)[1].strip()
            m_asp = _ASPNET_VER_RE.search(val)
            bucket["has_classic_aspnet"] = True
            bucket["aspnet_version"] = bucket["aspnet_version"] or (m_asp.group(1) if m_asp else val[:40])
            _add_signal(bucket, f"X-AspNet-Version: {bucket['aspnet_version']}")
        elif low.startswith("x-powered-by:") and _is_classic_aspnet(raw):
            bucket["has_classic_aspnet"] = True
            _add_signal(bucket, raw[:80])


def assess_nemesiis_from_phase_a(doc: dict, lang: str = "pt-BR") -> dict:
    """Avalia sinais de exposição à NemesIIS a partir do documento da Fase A."""
    buckets: dict[str, dict] = {}
    probe = doc.get("target_probe") or {}
    probe_url = str(probe.get("final_url") or probe.get("url") or "")
    host = _host_of(probe_url) or str(doc.get("domain") or "").lower()
    if host:
        b = _new_target_bucket(probe_url or f"https://{host}/", host)
        b["waf_cdn"] = str(probe.get("waf_cdn") or "")
        _apply_disclosure_items(b, probe.get("tech_disclosure") or [])
        for sig in probe.get("aspnet_signals") or []:
            bucket_sig = str(sig).strip()
            if not bucket_sig:
                continue
            if "iis" in bucket_sig.lower():
                b["has_iis"] = True
            if any(tok in bucket_sig.lower() for tok in ("asp.net", "viewstate", ".aspx", ".axd", "x-aspnet")):
                b["has_classic_aspnet"] = True
            _add_signal(b, bucket_sig)
        buckets[host] = b

    cve_hosts: set[str] = set()
    for row in doc.get("internetdb") or []:
        vulns = [str(v).upper() for v in (row.get("vulns") or [])]
        if NEMESIIS_CVE in vulns:
            for h in row.get("hostnames") or [row.get("ip") or ""]:
                if h:
                    cve_hosts.add(str(h).lower())

    return _finalize_assessment(buckets, cve_hosts=cve_hosts, lang=lang)


def _collect_aspx_endpoints(scan_dir: Path) -> dict[str, list[str]]:
    by_host: dict[str, list[str]] = {}
    for rel in (Path("urls.txt"), Path("urls") / "crawl.txt"):
        path = scan_dir / rel
        if not path.is_file():
            continue
        try:
            with path.open(encoding="utf-8", errors="replace") as fh:
                for idx, line in enumerate(fh):
                    if idx >= 20000:
                        break
                    raw = line.strip()
                    if not raw or "://" not in raw:
                        continue
                    parsed = urlsplit(raw)
                    if not _ASPX_PATH_RE.search(parsed.path or ""):
                        continue
                    host = (parsed.netloc or "").lower()
                    if not host:
                        continue
                    clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                    lst = by_host.setdefault(host, [])
                    if clean not in lst and len(lst) < 5:
                        lst.append(clean)
        except OSError:
            continue
    return by_host


def _merge_http_header_rows(buckets: dict[str, dict], http_headers: list[dict] | None) -> None:
    for row in http_headers or []:
        url = str(row.get("final_url") or row.get("url") or "")
        host = _host_of(url)
        if not host:
            continue
        b = buckets.setdefault(host, _new_target_bucket(url, host))
        sig = row.get("tech_headers") or {}
        if isinstance(sig, dict) and sig:
            if sig.get("has_iis"):
                b["has_iis"] = True
                if sig.get("iis_version") and not b["iis_version"]:
                    b["iis_version"] = str(sig["iis_version"])
            if sig.get("has_classic_aspnet"):
                b["has_classic_aspnet"] = True
            if sig.get("aspnet_version") and not b["aspnet_version"]:
                b["aspnet_version"] = str(sig["aspnet_version"])
            if sig.get("waf_cdn") and not b["waf_cdn"]:
                b["waf_cdn"] = str(sig["waf_cdn"])
            for s in sig.get("signals") or []:
                _add_signal(b, str(s))


def assess_nemesiis_from_scan(
    scan_dir: Path,
    web_assets: list[dict] | None = None,
    http_headers: list[dict] | None = None,
    findings: list[dict] | None = None,
    lang: str = "pt-BR",
) -> dict:
    """Avalia sinais de exposição à NemesIIS a partir dos artefatos de scan (Fases B/C e relatório)."""
    buckets: dict[str, dict] = {}
    for asset in web_assets or []:
        url = str(asset.get("url") or "")
        host = _host_of(url)
        if not host:
            continue
        b = buckets.setdefault(host, _new_target_bucket(url, host))
        ws = str(asset.get("webserver") or "").strip()
        if ws:
            m = _IIS_VER_RE.search(ws)
            if m:
                b["has_iis"] = True
                b["iis_version"] = b["iis_version"] or m.group(1)
                _add_signal(b, f"Server: Microsoft-IIS/{m.group(1)}")
            elif _IIS_TOKEN_RE.search(ws):
                b["has_iis"] = True
                _add_signal(b, f"Server: {ws[:60]}")
        for tech in asset.get("technologies") or []:
            t_str = str(tech or "").strip()
            if not t_str:
                continue
            m = _IIS_VER_RE.search(t_str)
            if m:
                b["has_iis"] = True
                b["iis_version"] = b["iis_version"] or m.group(1)
                _add_signal(b, f"Tecnologia IIS/{m.group(1)}")
            elif _IIS_TOKEN_RE.search(t_str):
                b["has_iis"] = True
                _add_signal(b, "Tecnologia Microsoft IIS")
            elif _is_classic_aspnet(t_str):
                b["has_classic_aspnet"] = True
                _add_signal(b, f"Tecnologia {t_str[:60]}")
        cdn = str(asset.get("cdn") or "").strip()
        if cdn and cdn.lower() != "yes" and not b["waf_cdn"]:
            b["waf_cdn"] = cdn
        elif cdn and not b["waf_cdn"]:
            b["waf_cdn"] = "WAF/CDN"

    _merge_http_header_rows(buckets, http_headers)

    for host, endpoints in _collect_aspx_endpoints(Path(scan_dir)).items():
        b = buckets.setdefault(host, _new_target_bucket(endpoints[0], host))
        b["has_classic_aspnet"] = True
        _add_signal(b, "Endpoints ASP.NET (.aspx/.ashx/.asmx/.axd)")
        for ep in endpoints:
            _add_endpoint(b, ep)

    cve_hosts: set[str] = set()
    for f in findings or []:
        if str(f.get("id") or "").startswith("echo-nemesiis"):
            continue
        blob = " ".join([
            str(f.get("id") or ""),
            str(f.get("name") or ""),
            " ".join(str(r) for r in (f.get("references") or [])),
            " ".join(str(t) for t in (f.get("tags") or [])),
        ]).upper()
        if NEMESIIS_CVE in blob or "NEMESIIS" in blob:
            h = _host_of(str(f.get("target") or ""))
            if h:
                cve_hosts.add(h)

    return _finalize_assessment(buckets, cve_hosts=cve_hosts, lang=lang)


def detect_nemesiis_findings(assessment: dict, lang: str = "pt-BR") -> list[dict]:
    """Converte a avaliação de superfície NemesIIS em achado estruturado para relatório e Raio-X."""
    status = str((assessment or {}).get("status") or "not_detected")
    if status not in ("confirmed", "potential"):
        return []
    confidence = str(assessment.get("confidence") or "low")
    targets = assessment.get("targets") or []
    is_en = str(lang).lower().startswith("en")

    if status == "confirmed":
        severity = "critical"
        fid = "echo-nemesiis-cve-2026-142748"
        name = (
            f"{NEMESIIS_CVE} ({NEMESIIS_NAME}): Remote Code Execution exposure confirmed"
            if is_en
            else f"{NEMESIIS_CVE} ({NEMESIIS_NAME}): exposição confirmada a RCE em ASP.NET/IIS"
        )
    elif confidence == "medium":
        severity = "high"
        fid = "echo-nemesiis-exposure"
        name = (
            f"Potential exposure to {NEMESIIS_CVE} ({NEMESIIS_NAME}): Microsoft IIS & classic ASP.NET detected"
            if is_en
            else f"Indícios de exposição à {NEMESIIS_CVE} ({NEMESIIS_NAME}): IIS e ASP.NET clássico"
        )
    else:
        severity = "info"
        fid = "echo-nemesiis-iis-surface"
        name = (
            f"Microsoft IIS surface detected — validate {NEMESIIS_CVE} ({NEMESIIS_NAME}) internally"
            if is_en
            else f"Superfície Microsoft IIS detectada — validar exposição à {NEMESIIS_CVE} ({NEMESIIS_NAME})"
        )

    evidence: list[str] = []
    for row in targets[:6]:
        sigs = ", ".join(row.get("signals") or [])
        item = f"{row.get('target') or row.get('host')} ({sigs})" if sigs else str(row.get("target") or row.get("host"))
        evidence.append(item)
        for ep in (row.get("sample_endpoints") or [])[:2]:
            if ep not in evidence and len(evidence) < 10:
                evidence.append(ep)

    target_label = str(targets[0].get("target") or targets[0].get("host")) if targets else ""
    if len(targets) > 1 and target_label:
        target_label = f"{target_label} (+{len(targets) - 1})"

    return [{
        "id": fid,
        "source": "nemesiis",
        "severity": severity,
        "name": name,
        "target": target_label,
        "description": f"{assessment.get('summary', '')} {assessment.get('limitation_note', '')}".strip(),
        "remediation": str(assessment.get("recommendation") or ""),
        "references": list(NEMESIIS_REFERENCES),
        "tags": ["cve", "iis", "aspnet", "nemesiis"],
        "evidence": evidence[:10],
        "timestamp": None,
    }]
