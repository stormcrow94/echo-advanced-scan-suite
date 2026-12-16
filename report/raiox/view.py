"""Extração e formatação compartilhada dos dados do Raio-X para HTML e PDF."""
from __future__ import annotations

import re

PHASE_LABELS = {
    "a": "Fase A · Pré-vendas (Quick)",
    "b": "Fase B · Relatório Inicial",
    "c": "Fase C · Export Completo",
}

PQ_LABELS = {
    "ready": "Pronto",
    "partial": "Parcial",
    "not_ready": "Não pronto",
}

SEV_LABELS = {
    "critical": "Crítica",
    "high": "Alta",
    "medium": "Média",
    "low": "Baixa",
    "info": "Info",
    "unknown": "Indef.",
}


def pq_label(indicator: str | None) -> str:
    if not indicator:
        return "Sem leitura"
    return PQ_LABELS.get(str(indicator), str(indicator))


def phase_label(phase: str | None) -> str:
    key = str(phase or "").lower()
    return PHASE_LABELS.get(key, f"Fase {key.upper()}" if key else "Raio-X")


def sev_label(sev: str | None) -> str:
    key = str(sev or "").lower()
    return SEV_LABELS.get(key, key or "-")


SOURCE_LABELS = {
    "nuclei": "Configuração / Web",
    "nikto": "Servidor Web",
    "zap": "Aplicação Web",
    "tlsx": "TLS / Certificado",
    "nemesiis": "Superfície / CVE",
}

HOST_SOURCE_LABELS = {
    "crt.sh": "Certificate Transparency",
    "apex": "Domínio principal",
    "scan": "Enumeração",
}

_SCRUB_PATTERNS = (
    (re.compile(r"\bShodan InternetDB\b", re.I), "inteligência passiva"),
    (re.compile(r"\bInternetDB\b", re.I), "base passiva"),
    (re.compile(r"\bDeHashed\b", re.I), "base de credenciais"),
    (re.compile(r"\bSSL Labs\b", re.I), "diagnóstico TLS externo"),
    (re.compile(r"\bHave I Been Pwned\b", re.I), "base histórica"),
    (re.compile(r"\bcrt\.sh\b", re.I), "Certificate Transparency"),
    (re.compile(r"\bdnstwist\b", re.I), "análise estendida"),
    (re.compile(r"\bdata-wells\b", re.I), "catálogo histórico"),
    (
        re.compile(
            r"\b(?:CertSpotter|Team Cymru|Cymru|ransomware\.live|"
            r"Hudson Rock|Cavalier|CISA KEV|FIRST EPSS|EPSS|endoflife\.date)\b",
            re.I,
        ),
        "inteligência externa",
    ),
    (
        re.compile(
            r"\b(?:Nuclei|Nikto|ZAP|Safe Browsing|URLhaus|VirusTotal|AbuseIPDB|"
            r"gitleaks|subzy|alterx|ssh-audit|cloud_enum|wafw00f|trufflehog|gowitness|chaos)\b",
            re.I,
        ),
        "verificação automatizada",
    ),
)


def clean_report_text(text: str | None) -> str:
    out = str(text or "")
    for pat, repl in _SCRUB_PATTERNS:
        out = pat.sub(repl, out)
    return out


def host_sources_label(sources: list[str] | None) -> str:
    labels = [HOST_SOURCE_LABELS.get(str(src).lower(), str(src)) for src in (sources or []) if src]
    return ", ".join(dict.fromkeys(labels)) or "-"


MODULE_LABELS = {
    "surface": "Superfície",
    "probe": "Disponibilidade Web",
    "internetdb": "Portas & CVEs (passivo)",
    "credentials": "Credenciais",
    "reputation": "Reputação & DNS",
    "infra": "Infraestrutura & Domínio",
    "threat_intel": "Inteligência de Ameaças",
    "pqc": "Pós-quântico",
    "summary": "Sumário",
    "certificates": "Diagnóstico TLS",
    "email": "Autenticação de E-mail",
    "headers": "Cabeçalhos HTTP",
    "lookalikes": "Domínios parecidos",
    "findings": "Achados",
    "zap": "Aplicação Web",
    "nemesiis": "Exposição NemesIIS",
    "conclusion": "Conclusão",
}


def module_label(name: str | None) -> str:
    key = str(name or "").lower()
    return MODULE_LABELS.get(key, str(name or "-"))


def source_label(source: str | None) -> str:
    key = str(source or "").lower()
    return SOURCE_LABELS.get(key, "Verificação automatizada")


def build_kpis(doc: dict) -> list[tuple[str, str]]:
    phase = str(doc.get("phase") or "").lower()
    pq = doc.get("post_quantum") or {}
    cred = doc.get("credentials") or {}
    unique_emails = cred.get("unique_emails")
    cred_val = str(unique_emails) if unique_emails is not None else ("-" if cred.get("status") == "skipped" else "0")

    if phase == "a":
        surf = doc.get("attack_surface") or {}
        idb = doc.get("internetdb") or []
        ports = sum(len(row.get("ports") or []) for row in idb)
        cves = len({cve for row in idb for cve in (row.get("vulns") or [])})
        return [
            ("Subdomínios", str(len(surf.get("subdomains") or []))),
            ("IPs públicos", str(len(surf.get("ips") or []))),
            ("Portas (passivo)", str(ports)),
            ("CVEs (passivo)", str(cves)),
            ("E-mails expostos", cred_val),
            ("Pós-quântico", pq_label(pq.get("indicator"))),
        ]

    summ = doc.get("summary") or {}
    lookalikes = (doc.get("lookalikes") or {}).get("domains") or []
    return [
        ("Subdomínios", str(summ.get("subdomains", len((doc.get("attack_surface") or {}).get("subdomains") or [])))),
        ("Hosts resolvidos", str(summ.get("resolved_hosts", 0))),
        ("Portas abertas", str(summ.get("open_ports", 0))),
        ("Serviços web", str(summ.get("web_services", len(doc.get("applications") or [])))),
        ("Achados", str(summ.get("findings_total", 0))),
        ("E-mails expostos", cred_val),
        ("Domínios parecidos", str(len(lookalikes))),
        ("Pós-quântico", pq_label(pq.get("indicator"))),
    ]


def email_posture_rows(doc: dict) -> list[tuple[str, str, str]]:
    """Devolve linhas (controle, estado, detalhe) para a postura de e-mail/DNS."""
    phase = str(doc.get("phase") or "").lower()
    if phase == "a":
        rep = doc.get("reputation") or {}
        dns = rep.get("email_dns") or {}
        dnsbl = rep.get("dnsbl") or []
        listed = [row for row in dnsbl if row.get("listed")]
        dnsbl_state = "ALERTA" if listed else ("Limpo" if dnsbl else "-")
        dnsbl_detail = f"{len(listed)} listagem(ns)" if listed else f"{len(dnsbl)} checagem(ns) DNSBL limpas"
        spf_det = f"Política: {dns.get('spf_policy') or '-'}" if dns.get("spf") == "present" else ""
        dmarc_det = f"p={dns.get('dmarc_policy') or '-'}" if dns.get("dmarc") == "present" else ""
        verdict = str(dns.get("spoof_verdict") or ("Vulnerável" if dns.get("spoofable") else "Protegido"))
        rows = [
            ("SPF", "Presente" if dns.get("spf") == "present" else "Ausente", spf_det),
            ("DMARC", "Presente" if dns.get("dmarc") == "present" else "Ausente", dmarc_det),
            ("Anti-Spoofing", verdict, ""),
            ("DNSSEC (DS)", "Presente" if dns.get("dnssec") else "Ausente", ""),
            ("CAA", "Presente" if dns.get("caa_present") else "Ausente", ""),
            ("DNSBL", dnsbl_state, dnsbl_detail),
        ]
        for key, label in (
            ("safe_browsing", "Reputação Web"),
            ("urlhaus", "Lista de URLs maliciosas"),
            ("virustotal", "Análise multi-motor"),
            ("abuseipdb", "Reputação de IP"),
        ):
            item = rep.get(key) or {}
            if item:
                st = str(item.get("status") or "-")
                det = "Chave opcional não configurada." if st == "skipped" else clean_report_text(item.get("detail") or "")
                rows.append((label, st, det))
        return rows

    em = doc.get("email") or {}
    if not em:
        return []
    spf = em.get("spf") or {}
    spf_detail = f"{spf.get('lookup_count', 0)} lookup(s)"
    if spf.get("exceeds_ten"):
        spf_detail += " (>10 RFC 7208)"
    dkim = em.get("dkim") or {}
    sels = [s.get("selector") for s in (dkim.get("selectors") or []) if s.get("selector")]
    dmarc = em.get("dmarc") or {}
    dmarc_detail = f"p={dmarc.get('policy') or '-'}" + (f", rua={dmarc.get('rua')}" if dmarc.get("rua") else ", sem rua")
    mta = em.get("mta_sts") or {}
    tls_rpt = em.get("tls_rpt") or {}
    bimi = em.get("bimi") or {}
    dnssec = em.get("dnssec") or {}
    caa = em.get("caa") or {}
    starttls = em.get("starttls") or []
    st_ok = sum(1 for row in starttls if row.get("ok"))
    dnsbl = em.get("dnsbl") or []
    listed = sum(1 for row in dnsbl if row.get("listed"))
    rdap = em.get("rdap") or {}

    return [
        ("SPF", str(spf.get("status") or "-"), spf_detail if spf.get("status") == "ok" else str(spf.get("detail") or "")),
        ("DKIM", str(dkim.get("status") or "-"), ", ".join(sels) if sels else str(dkim.get("detail") or "")),
        ("DMARC", str(dmarc.get("status") or "-"), dmarc_detail if dmarc.get("status") == "ok" else str(dmarc.get("detail") or "")),
        ("MTA-STS", str(mta.get("status") or "-"), str(mta.get("policy_mode") or mta.get("detail") or "")),
        ("TLS-RPT", str(tls_rpt.get("status") or "-"), str(tls_rpt.get("detail") or "")),
        ("BIMI", str(bimi.get("status") or "-"), str(bimi.get("detail") or "")),
        ("DNSSEC (DS)", str(dnssec.get("status") or "-"), "DS publicado" if dnssec.get("ds_present") else str(dnssec.get("detail") or "")),
        (
            "CAA",
            str(caa.get("status") or "-"),
            f"{len(caa.get('records') or [])} registro(s)" if caa.get("status") == "ok" else str(caa.get("detail") or ""),
        ),
        ("STARTTLS (MX)", "ok" if st_ok else ("empty" if not starttls else "failed"), f"{st_ok}/{len(starttls)} MX com STARTTLS"),
        ("DNSBL", "alerta" if listed else "limpo", f"{listed} listagem(ns) em {len(dnsbl)} checagens"),
        (
            "RDAP",
            str(rdap.get("status") or "-"),
            f"Expira: {(rdap.get('expiration') or '-')[:10]}" if rdap.get("expiration") else str(rdap.get("detail") or ""),
        ),
    ]


def pqc_rows(doc: dict) -> list[tuple[str, str, str, str, str, str]]:
    """Devolve linhas (host:porta, proto, tls13, grupo, cert, pq_status)."""
    pq = doc.get("post_quantum") or {}
    out = []
    for h in pq.get("hosts") or []:
        kind = str(h.get("kind") or "").upper()
        target = f"{h.get('host', '')}:{h.get('port', '')}"
        if kind == "TLS":
            tls13 = "Sim" if h.get("tls13") else ("Não" if h.get("probed") else "-")
            group = str(h.get("group") or ("-" if h.get("probed") else "Sem resposta"))
            alg = str(h.get("cert_algorithm") or "")
            bits = h.get("cert_bits")
            cert = f"{alg} {bits}".strip() if alg else "-"
            ready = "Pronto" if h.get("hybrid") else ("Não" if h.get("probed") else str(h.get("detail") or "Não sondado"))
        else:
            tls13 = "-"
            kex = h.get("kex") or []
            group = ", ".join(kex[:2]) if kex else str(h.get("detail") or "Não respondeu")
            cert = "-"
            ready = "Pronto" if h.get("post_quantum_kex") else ("Não" if h.get("probed") else "-")
        out.append((target, kind, tls13, group, cert, ready))
    return out


def triage_counts(cred: dict) -> dict[str, int]:
    counts = {"alta": 0, "media": 0, "baixa": 0}
    for row in cred.get("triage") or []:
        prio = str(row.get("priority") or "").lower()
        if prio in counts:
            counts[prio] += 1
    return counts


_GENERIC_REDIRECT_TITLES = {
    "301 moved permanently",
    "302 found",
    "303 see other",
    "307 temporary redirect",
    "308 permanent redirect",
    "moved permanently",
    "found",
}


def app_title_label(app: dict) -> str:
    """Resume título da aplicação ou destino de redirect sem tokens de query longos."""
    title = str(app.get("title") or "").strip()
    location = str(app.get("location") or "").strip()
    code = app.get("status_code")
    if code in (301, 302, 303, 307, 308) and location and (not title or title.lower() in _GENERIC_REDIRECT_TITLES):
        from urllib.parse import urlsplit

        parsed = urlsplit(location)
        host = parsed.netloc
        path = parsed.path or "/"
        if host:
            lower = location.lower()
            is_sso = any(tok in lower for tok in ("login.microsoftonline", "cloudflareaccess", "/saml", "/oauth", "/sso", "/login"))
            target = f"{host}{'' if path == '/' else path}"
            if len(target) > 60:
                target = target[:57] + "..."
            return clean_report_text(f"→ SSO ({target})" if is_sso else f"→ {target}")
        short = location.split("?", 1)[0]
        if len(short) > 60:
            short = short[:57] + "..."
        return clean_report_text(f"→ {short}")
    return clean_report_text(title) or "-"


def apex_posture_rows(doc: dict) -> list[tuple[str, str]]:
    """Resumo da inspeção rápida do domínio principal (Fase A)."""
    probe = doc.get("target_probe") or {}
    if not probe or "headers_grade" not in probe:
        return []
    cookies = probe.get("cookies") or {}
    cors = probe.get("cors") or {}
    cookie_txt = (
        f"{cookies.get('count', 0)} cookie(s) "
        f"(sem Secure: {cookies.get('missing_secure', 0)}, sem HttpOnly: {cookies.get('missing_httponly', 0)})"
        if cookies.get("count")
        else "Nenhum cookie definido na página inicial"
    )
    cors_txt = "Permissivo (*)" if cors.get("permissive") else (cors.get("allow_origin") or "Restrito / não exposto")
    cert_days = probe.get("cert_days_remaining")
    cert_txt = f"{cert_days} dia(s) restantes" if isinstance(cert_days, int) else "-"
    missing_h = probe.get("headers_missing") or []
    hdr_val = f"Nota {probe.get('headers_grade', '-')}" + (f" (ausentes: {', '.join(missing_h)})" if missing_h else "")
    return [
        ("Cabeçalhos HTTP", hdr_val),
        ("WAF / CDN", str(probe.get("waf_cdn") or "Não detectado nos cabeçalhos")),
        ("Cookies", cookie_txt),
        ("CORS", cors_txt),
        ("Validade Certificado", cert_txt),
        ("security.txt (RFC 9116)", "Presente" if probe.get("security_txt") else "Ausente"),
    ]


def scan_diff_rows(doc: dict) -> list[tuple[str, str]]:
    """Resumo das mudanças em relação ao scan anterior para HTML/PDF."""
    diff = doc.get("scan_diff") or {}
    if not diff:
        return []
    rows = [
        ("Scan anterior", str(diff.get("previous_scan_id") or "-")),
        ("Novos subdomínios", str(len(diff.get("new_subdomains") or []))),
        ("Subdomínios removidos", str(len(diff.get("removed_subdomains") or []))),
        ("Novas portas abertas", str(len(diff.get("new_ports") or []))),
        ("Novos serviços web", str(len(diff.get("new_web") or []))),
        ("Novos achados", str(len(diff.get("new_findings") or []))),
        ("Achados resolvidos", str(len(diff.get("resolved_findings") or []))),
    ]
    return rows


def threat_intel_rows(doc: dict) -> list[tuple[str, str, str]]:
    """Linhas (sinal, estado, detalhe) para ameaças externas (ransomware/stealers/ativos)."""
    ti = doc.get("threat_intel") or {}
    if not ti:
        return []
    ransom = ti.get("ransomware") or {}
    stealers = ti.get("stealers") or {}
    asset = ti.get("asset_intel") or {}
    rows = []
    if ransom:
        r_state = f"{ransom.get('mentions', 0)} menção(ões)" if ransom.get("status") == "ok" else str(ransom.get("status") or "-")
        rows.append(("Monitoramento de Ransomware", r_state, clean_report_text(ransom.get("detail") or "")))
    if stealers:
        emp = int(stealers.get("employees") or 0)
        usr = int(stealers.get("users") or 0)
        s_state = f"{emp} colab. / {usr} usuários" if stealers.get("status") == "ok" else str(stealers.get("status") or "-")
        rows.append(("Logs de Infostealers", s_state, clean_report_text(stealers.get("detail") or "")))
    if asset and asset.get("status") != "skipped":
        a_state = f"{asset.get('total', 0)} registro(s)" if asset.get("status") == "ok" else str(asset.get("status") or "-")
        rows.append(("Inteligência de Ativos Expostos", a_state, clean_report_text(asset.get("detail") or "")))
    return rows


_NEMESIIS_STATUS_META = {
    "confirmed": ("Confirmada", "critical"),
    "potential": ("Indícios de Exposição", "high"),
    "inconclusive_waf": ("Inconclusiva (WAF/CDN)", "info"),
    "not_detected": ("Não detectada", "info"),
}
_CONF_LABELS = {"high": "Alta", "medium": "Média", "low": "Baixa", "none": "-"}


def nemesiis_view(doc: dict) -> dict | None:
    """Formata o bloco de exposição à CVE-2026-142748 (NemesIIS) para HTML e PDF."""
    nem = doc.get("nemesiis")
    if not isinstance(nem, dict) or not nem:
        return None
    status = str(nem.get("status") or "not_detected")
    conf = str(nem.get("confidence") or "none")
    label, sev = _NEMESIIS_STATUS_META.get(status, ("Indefinido", "unknown"))
    if status == "potential" and conf == "low":
        label = "Superfície IIS (Baixa)"
        sev = "info"
    targets = []
    for row in (nem.get("targets") or [])[:12]:
        targets.append((
            str(row.get("target") or row.get("host") or "-"),
            _CONF_LABELS.get(str(row.get("confidence") or "none"), "-"),
            ", ".join(str(s) for s in (row.get("signals") or [])) or "-",
        ))
    return {
        "cve": str(nem.get("cve") or "CVE-2026-142748"),
        "name": str(nem.get("name") or "NemesIIS"),
        "status": status,
        "status_label": label,
        "severity": sev,
        "confidence": _CONF_LABELS.get(conf, conf),
        "summary": clean_report_text(nem.get("summary") or ""),
        "limitation_note": clean_report_text(nem.get("limitation_note") or ""),
        "recommendation": clean_report_text(nem.get("recommendation") or ""),
        "targets": targets,
        "waf_hosts": [str(h) for h in (nem.get("waf_shielded_hosts") or [])[:10]],
    }
