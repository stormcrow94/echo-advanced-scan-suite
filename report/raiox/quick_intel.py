"""Coletores rápidos (Fase A / Quick Mode) sem tráfego invasivo ao alvo."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from urllib.parse import quote

from raiox.nemesiis import extract_http_signals

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

# Sufixos de provedores de nuvem/SaaS com risco conhecido de Subdomain Takeover quando o CNAME fica órfão (NXDOMAIN).
TAKEOVER_CNAME_FINGERPRINTS: tuple[tuple[str, str], ...] = (
    (".s3.amazonaws.com", "AWS S3"),
    (".s3-website", "AWS S3 Website"),
    (".cloudfront.net", "AWS CloudFront"),
    (".elasticbeanstalk.com", "AWS Elastic Beanstalk"),
    (".azurewebsites.net", "Azure App Service"),
    (".cloudapp.azure.com", "Azure CloudApp"),
    (".blob.core.windows.net", "Azure Blob Storage"),
    (".trafficmanager.net", "Azure Traffic Manager"),
    (".azureedge.net", "Azure CDN"),
    (".github.io", "GitHub Pages"),
    (".herokuapp.com", "Heroku"),
    (".herokudns.com", "Heroku"),
    (".myshopify.com", "Shopify"),
    (".fastly.net", "Fastly"),
    (".zendesk.com", "Zendesk"),
    (".pantheonsite.io", "Pantheon"),
    (".ghost.io", "Ghost"),
    (".surge.sh", "Surge.sh"),
    (".bitbucket.io", "Bitbucket"),
    (".readthedocs.io", "Read the Docs"),
    (".wpengine.com", "WP Engine"),
    (".webflow.io", "Webflow"),
    (".netlify.app", "Netlify"),
    (".vercel.app", "Vercel"),
    (".unbouncepages.com", "Unbounce"),
    (".strikinglydns.com", "Strikingly"),
    (".statuspage.io", "Atlassian Statuspage"),
    (".desk.com", "Salesforce Desk"),
)

# Assinaturas passivas de SaaS e terceiros em registros TXT, MX e includes SPF.
SAAS_TXT_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("ms=", "Microsoft 365", "Produtividade / Identidade"),
    ("google-site-verification=", "Google Workspace / Search", "Produtividade / Cloud"),
    ("atlassian-domain-verification=", "Atlassian Cloud", "DevOps / Colaboração"),
    ("docusign=", "DocuSign", "Assinatura Eletrônica"),
    ("hubspot-domain-verification=", "HubSpot", "CRM / Marketing"),
    ("stripe-verification=", "Stripe", "Pagamentos"),
    ("facebook-domain-verification=", "Meta Business", "Marketing"),
    ("apple-domain-verification=", "Apple Business", "Identidade / MDM"),
    ("adobe-idp-site-verification=", "Adobe Enterprise", "Identidade / Design"),
    ("slack-domain-verification=", "Slack", "Mensageria"),
    ("zoom_verify", "Zoom", "Videoconferência"),
    ("miro-verification=", "Miro", "Colaboração"),
    ("notion-domain-verification=", "Notion", "Documentação"),
    ("dropbox-domain-verification=", "Dropbox", "Armazenamento"),
    ("cisco-ci-domain-verification=", "Cisco Webex / Security", "Rede / Colaboração"),
    ("onetrust-domain-verification=", "OneTrust", "Privacidade / LGPD"),
    ("pardot", "Salesforce Pardot", "CRM / Marketing"),
    ("salesforce", "Salesforce", "CRM"),
    ("zendesk", "Zendesk", "Atendimento"),
    ("sendgrid", "SendGrid", "E-mail Transacional"),
    ("mailgun", "Mailgun", "E-mail Transacional"),
    ("amazonses", "Amazon SES", "Cloud / E-mail"),
    ("spf.protection.outlook.com", "Microsoft 365 (Exchange Online)", "E-mail Corporativo"),
    ("_spf.google.com", "Google Workspace", "E-mail Corporativo"),
    ("spf.mandrillapp.com", "Mailchimp Transactional", "E-mail Transacional"),
    ("servers.mcsv.net", "Mailchimp", "Marketing"),
    ("cloudflare", "Cloudflare", "CDN / WAF"),
    ("fastly", "Fastly", "CDN"),
    ("have-i-been-pwned-verification=", "HIBP Domain Monitoring", "Segurança"),
    ("openai-domain-verification=", "OpenAI Enterprise", "IA Corporativa"),
    ("anthropic-domain-verification=", "Anthropic / Claude Enterprise", "IA Corporativa"),
    ("cursor-domain-verification=", "Cursor", "Desenvolvimento"),
)

SAAS_MX_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("protection.outlook.com", "Microsoft 365 (Exchange Online)", "E-mail Corporativo"),
    ("google.com", "Google Workspace", "E-mail Corporativo"),
    ("googlemail.com", "Google Workspace", "E-mail Corporativo"),
    ("pphosted.com", "Proofpoint", "Segurança de E-mail"),
    ("mimecast.com", "Mimecast", "Segurança de E-mail"),
    ("iphmx.com", "Cisco Secure Email", "Segurança de E-mail"),
    ("barracudanetworks.com", "Barracuda", "Segurança de E-mail"),
    ("zoho.com", "Zoho Mail", "E-mail Corporativo"),
    ("amazonses.com", "Amazon SES", "E-mail Transacional"),
    ("locaweb.com.br", "Locaweb", "Hospedagem / E-mail"),
    ("uol.com.br", "UOL Host", "Hospedagem / E-mail"),
)

_SENSITIVE_ROBOTS_TOKENS = (
    "/admin", "/wp-admin", "/administrator", "/api", "/graphql", "/swagger",
    "/openapi", "/backup", "/backups", "/.env", "/.git", "/staging", "/dev",
    "/internal", "/private", "/phpinfo", "/phpmyadmin", "/console", "/metrics",
)


def detect_waf_cdn(headers: dict[str, str]) -> str:
    """Identifica WAF ou CDN pelos cabeçalhos HTTP da resposta no apex."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    server = h.get("server", "").lower()
    if "cf-ray" in h or "cloudflare" in server:
        return "Cloudflare"
    if "x-amz-cf-id" in h or "cloudfront" in h.get("via", "").lower() or "cloudfront" in server:
        return "AWS CloudFront"
    if "x-azure-ref" in h or "azure" in h.get("x-ms-ref", "").lower():
        return "Azure Front Door"
    if "akamai" in server or "x-akamai-transformed" in h or "akamaighost" in server:
        return "Akamai"
    if "x-served-by" in h and "cache-" in h.get("x-served-by", "").lower() or "fastly" in h.get("via", "").lower():
        return "Fastly"
    if "x-iinfo" in h or "incapsula" in h.get("x-cdn", "").lower():
        return "Imperva / Incapsula"
    if "x-sucuri-id" in h or "sucuri" in server:
        return "Sucuri WAF"
    if "vercel" in server or "x-vercel-id" in h:
        return "Vercel"
    if "netlify" in server or "x-nf-request-id" in h:
        return "Netlify"
    if "bigip" in server or "x-wa-info" in h:
        return "F5 BIG-IP"
    if "gws" in server or "ghs" in server or "google frontend" in server:
        return "Google Cloud / GFE"
    return ""


def _analyze_cookies(set_cookies: list[str]) -> dict:
    total = len(set_cookies)
    missing_secure = 0
    missing_httponly = 0
    missing_samesite = 0
    for raw in set_cookies:
        low = raw.lower()
        if "secure" not in low:
            missing_secure += 1
        if "httponly" not in low:
            missing_httponly += 1
        if "samesite=" not in low:
            missing_samesite += 1
    return {
        "count": total,
        "missing_secure": missing_secure,
        "missing_httponly": missing_httponly,
        "missing_samesite": missing_samesite,
    }


def _headers_grade(present: dict[str, str], is_https: bool) -> str:
    score = 0
    if is_https and "strict-transport-security" in present:
        score += 2
    if "content-security-policy" in present:
        score += 2
    if "x-frame-options" in present:
        score += 1
    if "x-content-type-options" in present:
        score += 1
    if "referrer-policy" in present:
        score += 1
    if "permissions-policy" in present:
        score += 1
    if score >= 7:
        return "A"
    if score >= 5:
        return "B"
    if score >= 3:
        return "C"
    if score >= 1:
        return "D"
    return "F"


def _parse_robots_sensitive(body: str) -> list[str]:
    found: list[str] = []
    for line in (body or "").splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean.lower().startswith("disallow:"):
            continue
        path = clean.split(":", 1)[1].strip()
        if not path or path == "/":
            continue
        low = path.lower()
        if any(tok in low for tok in _SENSITIVE_ROBOTS_TOKENS) and path not in found:
            found.append(path[:100])
    return found[:10]


def analyze_apex_probe(
    url: str,
    got: dict,
    cert_info: dict | None = None,
    well_known: dict | None = None,
) -> dict:
    """Extrai postura de segurança HTTP, cookies, CORS, WAF/CDN, cert e security.txt do apex."""
    headers = {str(k).lower(): str(v) for k, v in (got.get("headers") or {}).items()}
    present = {name: headers[name] for name in SECURITY_HEADERS if headers.get(name)}
    missing = [name for name in SECURITY_HEADERS if name not in present]
    final_url = str(got.get("final_url") or url)
    is_https = final_url.lower().startswith("https://")
    set_cookies = list(got.get("set_cookies") or [])
    if not set_cookies and headers.get("set-cookie"):
        set_cookies = [headers["set-cookie"]]

    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").lower() == "true"
    cors_permissive = acao.strip() == "*" or (bool(acao) and acac and acao.strip() == "*")

    tech_hints: list[str] = []
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        val = headers.get(key, "").strip()
        if val:
            tech_hints.append(f"{key}: {val[:80]}")

    http_sig = extract_http_signals(headers, set_cookies, got.get("body_signals"))
    wk = well_known or {}
    sec_txt = bool(wk.get("security_txt_present"))
    robots_paths = _parse_robots_sensitive(str(wk.get("robots_body") or ""))

    cert = cert_info or {}
    return {
        "url": url,
        "final_url": final_url,
        "status_code": int(got["status_code"]) if got.get("status_code") else None,
        "title": str(got.get("title") or "")[:140],
        "headers_grade": _headers_grade(present, is_https),
        "headers_present": list(present.keys()),
        "headers_missing": missing,
        "cookies": _analyze_cookies(set_cookies),
        "cors": {
            "allow_origin": acao,
            "allow_credentials": acac,
            "permissive": cors_permissive,
        },
        "waf_cdn": detect_waf_cdn(headers),
        "tech_disclosure": tech_hints,
        "aspnet_signals": http_sig["signals"],
        "security_txt": sec_txt,
        "robots_sensitive_paths": robots_paths,
        "cert_not_after": str(cert.get("not_after") or ""),
        "cert_days_remaining": cert.get("days_remaining"),
        "cert_issuer": str(cert.get("issuer") or ""),
    }


def _spf_policy_info(txt_rows: list[str]) -> tuple[str, str, int, bool]:
    record = next((r for r in txt_rows if r.lower().startswith("v=spf1")), "")
    if not record:
        return "missing", "", 0, False
    tokens = record.lower().split()
    all_qual = "none"
    for tok in reversed(tokens):
        if tok in ("-all", "~all", "?all", "+all", "all"):
            all_qual = "+all" if tok == "all" else tok
            break
    lookups = sum(
        1 for tok in tokens[1:]
        if tok.lstrip("+-~?").split(":", 1)[0].split("=", 1)[0] in {"include", "a", "mx", "ptr", "exists", "redirect"}
    )
    return all_qual, record, lookups, lookups > 10


def _dmarc_policy_info(txt_rows: list[str]) -> tuple[str, str, bool]:
    record = next((r for r in txt_rows if r.lower().startswith("v=dmarc1")), "")
    if not record:
        return "missing", "", False
    policy = "none"
    has_rua = False
    for part in record.split(";"):
        item = part.strip().lower()
        if item.startswith("p="):
            policy = item.split("=", 1)[1].strip() or "none"
        elif item.startswith("rua=") and item.split("=", 1)[1].strip():
            has_rua = True
    return policy, record, has_rua


def detect_saas_footprint(txt_rows: list[str], mx_rows: list[str], spf_record: str = "") -> list[dict]:
    """Identifica SaaS e provedores terceiros a partir de TXT de verificação, MX e includes SPF."""
    found: dict[str, dict] = {}

    def add(name: str, category: str, evidence: str) -> None:
        if name not in found:
            found[name] = {"name": name, "category": category, "evidence": evidence}

    combined_txt = list(txt_rows) + ([spf_record] if spf_record else [])
    for row in combined_txt:
        low = row.lower()
        for sig, name, cat in SAAS_TXT_SIGNATURES:
            if sig in low:
                add(name, cat, "DNS TXT")
    for mx in mx_rows:
        low = mx.lower()
        for sig, name, cat in SAAS_MX_SIGNATURES:
            if sig in low:
                add(name, cat, "DNS MX")
    return sorted(found.values(), key=lambda x: (x["category"], x["name"]))


def analyze_email_spoofability(
    txt_rows: list[str],
    dmarc_rows: list[str],
    mx_rows: list[str],
    caa_rows: list[str],
    ds_rows: list[str],
) -> dict:
    """Avalia risco real de spoofing de e-mail e consolida postura DNS rápida."""
    spf_qual, spf_record, spf_lookups, spf_exceeds = _spf_policy_info(txt_rows)
    dmarc_policy, _dmarc_record, has_rua = _dmarc_policy_info(dmarc_rows)

    spf_strong = spf_qual in ("-all", "~all") and not spf_exceeds
    if dmarc_policy in ("reject", "quarantine") and spf_strong:
        spoofable = False
        verdict = "Protegido"
    elif dmarc_policy in ("reject", "quarantine") or spf_strong:
        spoofable = dmarc_policy in ("none", "missing")
        verdict = "Parcial (DMARC apenas monitora)" if dmarc_policy == "none" else "Parcial"
    else:
        spoofable = True
        verdict = "Vulnerável a spoofing"

    return {
        "email_dns": {
            "spf": "present" if spf_record else "absent",
            "spf_policy": spf_qual,
            "spf_exceeds_ten": spf_exceeds,
            "spf_lookups": spf_lookups,
            "dmarc": "present" if dmarc_policy != "missing" else "absent",
            "dmarc_policy": dmarc_policy,
            "dmarc_has_rua": has_rua,
            "dnssec": bool(ds_rows),
            "caa_present": bool(caa_rows),
            "mx_count": len(mx_rows),
            "spoofable": spoofable,
            "spoof_verdict": verdict,
        },
        "saas_footprint": detect_saas_footprint(txt_rows, mx_rows, spf_record),
    }


def detect_dangling_cnames(cname_map: dict[str, list[str]], resolver) -> list[dict]:
    """Identifica CNAMEs apontando para provedores terceiros sem resolução A/AAAA (possível takeover)."""
    candidates: list[dict] = []
    for host, cnames in sorted(cname_map.items()):
        for target in cnames:
            low = target.lower().rstrip(".")
            matched_provider = ""
            for suffix, provider in TAKEOVER_CNAME_FINGERPRINTS:
                if low.endswith(suffix):
                    matched_provider = provider
                    break
            if not matched_provider:
                continue
            try:
                has_a = bool(resolver.resolve(low, "A"))
            except Exception:
                has_a = False
            try:
                has_aaaa = bool(resolver.resolve(low, "AAAA"))
            except Exception:
                has_aaaa = False
            if not has_a and not has_aaaa:
                candidates.append({
                    "host": host,
                    "cname": low,
                    "provider": matched_provider,
                    "reason": "CNAME órfão sem registro A/AAAA",
                })
    return candidates


def _cymru_origin_name(ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version == 4:
        rev = ".".join(reversed(str(addr).split(".")))
        return f"{rev}.origin.asn.cymru.com"
    nibbles = addr.exploded.replace(":", "")
    return f"{'.'.join(reversed(nibbles))}.origin6.asn.cymru.com"


def collect_infra_context(domain: str, ips: list[str], resolver, transport, cache, rdap_fn) -> tuple[str, dict]:
    """Coleta ASN/provedor via Team Cymru DNS (puro DNS) e validade/trava de domínio via RDAP."""
    hit = cache.get("infra") if cache is not None else None
    if hit:
        return hit["status"], {"infra": hit["infra"]}

    asns: list[dict] = []
    seen_asn: set[str] = set()
    for ip in ips[:6]:
        qname = _cymru_origin_name(ip)
        if not qname:
            continue
        try:
            rows = resolver.resolve(qname, "TXT") or []
        except Exception:
            rows = []
        for row in rows:
            parts = [p.strip() for p in str(row).split("|")]
            if len(parts) < 3:
                continue
            asn = parts[0].split()[0]
            prefix = parts[1]
            country = parts[2]
            if not asn or asn in seen_asn:
                continue
            seen_asn.add(asn)
            org = ""
            try:
                as_rows = resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT") or []
                if as_rows:
                    as_parts = [p.strip() for p in str(as_rows[0]).split("|")]
                    org = as_parts[-1] if as_parts else ""
            except Exception:
                org = ""
            asns.append({"asn": f"AS{asn}", "prefix": prefix, "country": country, "org": org, "ip": ip})

    rdap = rdap_fn(domain, transport, cache) if rdap_fn else {"status": "skipped"}
    days_left = None
    exp = str(rdap.get("expiration") or "")
    if exp:
        try:
            exp_dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
            days_left = (exp_dt - datetime.now(timezone.utc)).days
        except ValueError:
            days_left = None
    rdap_out = dict(rdap)
    rdap_out["days_until_expiry"] = days_left
    rdap_out["expiring_soon"] = days_left is not None and days_left < 60

    infra = {"asns": asns, "rdap": rdap_out}
    status = "ok" if (asns or rdap_out.get("status") == "ok") else "empty"
    if cache is not None and status == "ok":
        cache.put("infra", {"status": status, "infra": infra})
    return status, {"infra": infra}


def collect_threat_intel(domain: str, ips: list[str], transport, cache, keys: dict | None = None) -> tuple[str, dict]:
    """Consulta ransomware.live (aberto), Hudson Rock OSINT (se disponível) e Shodan Full (se houver chave)."""
    hit = cache.get("threat_intel") if cache is not None else None
    if hit:
        return hit["status"], {"threat_intel": hit["threat_intel"]}

    keys = keys or {}
    sld = domain.split(".", 1)[0] if "." in domain else domain

    # 1) ransomware.live (API comunitária gratuita, sem chave)
    ransom_info = {"status": "empty", "mentions": 0, "groups": [], "detail": "Nenhuma menção em vazamentos públicos."}
    try:
        resp = transport.request(
            "GET",
            f"https://api.ransomware.live/v2/searchvictims/{quote(domain)}",
            {"Accept": "application/json"},
            None,
            8,
        )
        if resp.status == 200 and resp.body:
            rows = json.loads(resp.body.decode("utf-8", "replace"))
            if isinstance(rows, list):
                matched = [
                    r for r in rows
                    if domain in str((r or {}).get("website") or "").lower()
                    or domain in str((r or {}).get("post_title") or "").lower()
                    or (len(sld) >= 5 and sld == str((r or {}).get("post_title") or "").lower().strip())
                ]
                groups = sorted({str(r.get("group_name") or "") for r in matched if r.get("group_name")})
                if matched:
                    ransom_info = {
                        "status": "ok",
                        "mentions": len(matched),
                        "groups": groups[:10],
                        "detail": f"{len(matched)} menção(ões) associada(s) em monitoramento público.",
                    }
                else:
                    ransom_info["status"] = "ok"
    except Exception:
        ransom_info = {"status": "failed", "mentions": 0, "groups": [], "detail": "Fonte de monitoramento indisponível."}

    # 2) Infostealers OSINT (Hudson Rock Cavalier gratuito ou com chave)
    stealer_info = {"status": "skipped", "employees": 0, "users": 0, "detail": "Consulta opcional indisponível."}
    try:
        headers = {"Accept": "application/json"}
        if keys.get("hudsonrock"):
            headers["api-key"] = str(keys["hudsonrock"])
        resp = transport.request(
            "GET",
            f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={quote(domain)}",
            headers,
            None,
            8,
        )
        if resp.status == 200 and resp.body:
            data = json.loads(resp.body.decode("utf-8", "replace"))
            emp = int(data.get("employees") or data.get("stealers_employees") or 0)
            usr = int(data.get("users") or data.get("stealers_users") or 0)
            stealer_detail = (
                f"{emp} colaborador(es) e {usr} usuário(s) com indício de infostealer."
                if (emp or usr)
                else "Nenhum indício de infostealer."
            )
            stealer_info = {
                "status": "ok",
                "employees": emp,
                "users": usr,
                "detail": stealer_detail,
            }
        elif resp.status in (401, 403, 429):
            stealer_info = {"status": "skipped", "employees": 0, "users": 0, "detail": f"Consulta limitada (HTTP {resp.status})."}
    except Exception:
        stealer_info = {"status": "skipped", "employees": 0, "users": 0, "detail": "Consulta opcional indisponível."}

    # 3) Shodan Full API (opcional, somente se SHODAN_API_KEY configurada)
    shodan_key = str(keys.get("shodan") or "").strip()
    shodan_full = {"status": "skipped", "total": 0, "ports": [], "detail": "Chave de API opcional ausente."}
    if shodan_key:
        try:
            url = (
                f"https://api.shodan.io/shodan/host/search?key={quote(shodan_key, safe='')}"
                f"&query={quote(f'hostname:{domain}', safe='')}&minify=true"
            )
            resp = transport.request("GET", url, {"Accept": "application/json"}, None, 10)
            if resp.status == 200 and resp.body:
                data = json.loads(resp.body.decode("utf-8", "replace"))
                matches = data.get("matches") or []
                ports = sorted({int(m.get("port")) for m in matches if m.get("port")})
                shodan_full = {
                    "status": "ok",
                    "total": int(data.get("total") or len(matches)),
                    "ports": ports[:30],
                    "detail": f"{int(data.get('total') or len(matches))} registro(s) externos indexados.",
                }
            else:
                shodan_full = {"status": "failed", "total": 0, "ports": [], "detail": f"Consulta retornou HTTP {resp.status}."}
        except Exception:
            shodan_full = {"status": "failed", "total": 0, "ports": [], "detail": "Falha ao consultar inteligência de ativos."}

    intel = {
        "ransomware": ransom_info,
        "stealers": stealer_info,
        "asset_intel": shodan_full,
    }
    any_ok = any(block.get("status") == "ok" for block in intel.values())
    status = "ok" if any_ok else "empty"
    if cache is not None and any_ok:
        cache.put("threat_intel", {"status": status, "threat_intel": intel})
    return status, {"threat_intel": intel}


def _score_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _risk_level(score: int) -> str:
    if score >= 85:
        return "baixo"
    if score >= 65:
        return "moderado"
    if score >= 40:
        return "alto"
    return "critico"


def compute_exposure_score(doc: dict) -> dict:
    """Calcula nota executiva de exposição (0–100, maior = melhor postura) e top 3 riscos."""
    phase = str(doc.get("phase") or "a").lower()
    top_risks: list[dict] = []

    # 1. E-mail e DNS (0–100)
    email_score = 100
    if phase == "a":
        edns = (doc.get("reputation") or {}).get("email_dns") or {}
        if edns.get("spf") != "present":
            email_score -= 30
            top_risks.append({"severity": "high", "title": "Domínio sem registro SPF", "pillar": "email"})
        elif edns.get("spf_policy") in ("+all", "?all"):
            email_score -= 25
            top_risks.append({"severity": "high", "title": f"Política SPF permissiva ({edns.get('spf_policy')})", "pillar": "email"})
        if edns.get("dmarc") != "present":
            email_score -= 35
            top_risks.append({"severity": "high", "title": "Domínio sem política DMARC (risco de spoofing)", "pillar": "email"})
        elif edns.get("dmarc_policy") == "none":
            email_score -= 20
            top_risks.append({"severity": "medium", "title": "DMARC em modo monitoramento (p=none)", "pillar": "email"})
        if not edns.get("dnssec"):
            email_score -= 10
        if not edns.get("caa_present"):
            email_score -= 5
    else:
        em = doc.get("email") or {}
        if (em.get("spf") or {}).get("status") != "ok":
            email_score -= 30
            top_risks.append({"severity": "high", "title": "Domínio sem registro SPF", "pillar": "email"})
        elif (em.get("spf") or {}).get("exceeds_ten"):
            email_score -= 20
            top_risks.append({"severity": "medium", "title": "SPF excede limite de 10 consultas DNS", "pillar": "email"})
        dmarc = em.get("dmarc") or {}
        if dmarc.get("status") != "ok":
            email_score -= 35
            top_risks.append({"severity": "high", "title": "Domínio sem política DMARC", "pillar": "email"})
        elif dmarc.get("policy_none"):
            email_score -= 20
            top_risks.append({"severity": "medium", "title": "DMARC em modo monitoramento (p=none)", "pillar": "email"})
        if not (em.get("dnssec") or {}).get("ds_present"):
            email_score -= 10

    # 2. Web & TLS (0–100)
    web_score = 100
    probe = doc.get("target_probe") or {}
    hgrade = str(probe.get("headers_grade") or "").upper()
    if not hgrade and doc.get("http_headers"):
        hdr_rows = doc.get("http_headers") or []
        best_row = next(
            (r for r in hdr_rows if str(r.get("final_url") or r.get("url") or "").startswith("https://")),
            hdr_rows[0],
        )
        present_map = {str(k).lower(): str(v) for k, v in (best_row.get("present") or {}).items()}
        is_https = str(best_row.get("final_url") or best_row.get("url") or "").startswith("https://")
        hgrade = _headers_grade(present_map, is_https)
    if hgrade == "F":
        web_score -= 35
        top_risks.append({
            "severity": "medium",
            "title": "Cabeçalhos HTTP de segurança ausentes no domínio principal",
            "pillar": "web_tls",
        })
    elif hgrade == "D":
        web_score -= 25
        top_risks.append({
            "severity": "medium",
            "title": "Cabeçalhos HTTP de segurança insuficientes no domínio principal",
            "pillar": "web_tls",
        })
    elif hgrade == "C":
        web_score -= 15
    elif hgrade == "B":
        web_score -= 5
    if (probe.get("cors") or {}).get("permissive"):
        web_score -= 15
        top_risks.append({"severity": "medium", "title": "CORS permissivo detectado no domínio principal", "pillar": "web_tls"})
    days = probe.get("cert_days_remaining")
    if isinstance(days, int) and days < 0:
        web_score -= 40
        top_risks.append({"severity": "critical", "title": "Certificado TLS principal expirado", "pillar": "web_tls"})
    elif isinstance(days, int) and days < 30:
        web_score -= 15
        top_risks.append({"severity": "medium", "title": f"Certificado TLS expira em {days} dias", "pillar": "web_tls"})

    ssl_grade = str(((doc.get("ssl_diagnosis") or {}).get("assessment") or {}).get("grade") or "").upper()
    if ssl_grade.startswith(("C", "D", "F", "T")):
        web_score -= 30
        top_risks.append({"severity": "high", "title": f"Diagnóstico TLS com nota baixa ({ssl_grade})", "pillar": "web_tls"})

    # 3. CVEs & Superfície (0–100)
    cve_score = 100
    cve_intel = doc.get("cve_intel") or {}
    kev_count = int(cve_intel.get("kev_count") or 0)
    if kev_count > 0:
        cve_score -= min(60, kev_count * 25)
        top_risks.append({"severity": "critical", "title": f"{kev_count} CVE(s) com exploração ativa conhecida", "pillar": "cve_exposure"})
    idb_cves = len({c for row in (doc.get("internetdb") or []) for c in (row.get("vulns") or [])})
    if idb_cves > 0:
        cve_score -= min(30, idb_cves * 5)
        if kev_count == 0:
            top_risks.append({"severity": "high", "title": f"{idb_cves} CVE(s) associados a IPs expostos", "pillar": "cve_exposure"})
    sev = (doc.get("summary") or {}).get("severity") or {}
    crit = int(sev.get("critical") or 0)
    high = int(sev.get("high") or 0)
    med = int(sev.get("medium") or 0)
    if crit > 0:
        cve_score -= min(60, crit * 20)
        top_risks.append({"severity": "critical", "title": f"{crit} achado(s) de severidade crítica", "pillar": "cve_exposure"})
    elif high > 0:
        cve_score -= min(35, high * 10)
    elif med > 0:
        cve_score -= min(20, med * 5)
        top_risks.append({
            "severity": "medium",
            "title": f"{med} achado(s) de severidade média",
            "pillar": "cve_exposure",
        })
    nem = doc.get("nemesiis") or {}
    if nem.get("status") == "confirmed":
        cve_score -= 35
        top_risks.append({
            "severity": "critical",
            "title": "Exposição confirmada à CVE-2026-142748 (NemesIIS)",
            "pillar": "cve_exposure",
        })
    elif nem.get("status") == "potential" and nem.get("confidence") == "medium":
        cve_score -= 15
        top_risks.append({
            "severity": "high",
            "title": "Indícios de exposição à CVE-2026-142748 (NemesIIS): IIS + ASP.NET",
            "pillar": "cve_exposure",
        })

    # 4. Superfície & Takeovers (0–100)
    surface_score = 100
    takeovers = (doc.get("attack_surface") or {}).get("dangling_cnames") or []
    if takeovers:
        surface_score -= min(50, len(takeovers) * 25)
        top_risks.append({
            "severity": "high",
            "title": f"{len(takeovers)} subdomínio(s) com CNAME órfão (risco de takeover)",
            "pillar": "surface",
        })
    rdap = (doc.get("infra") or {}).get("rdap") or (doc.get("email") or {}).get("rdap") or {}
    if rdap.get("expiring_soon"):
        surface_score -= 15
        top_risks.append({"severity": "medium", "title": "Domínio próximo da data de expiração", "pillar": "surface"})

    # 5. Credenciais & Ameaças (0–100)
    cred_score = 100
    creds = doc.get("credentials") or {}
    u_emails = int(creds.get("unique_emails") or 0)
    if u_emails > 0:
        cred_score -= min(45, 10 + u_emails * 3)
        top_risks.append({
            "severity": "high" if u_emails >= 5 else "medium",
            "title": f"{u_emails} e-mail(s) corporativo(s) em vazamentos",
            "pillar": "credentials",
        })
    ti = doc.get("threat_intel") or {}
    ransom_mentions = int(((ti.get("ransomware") or {}).get("mentions")) or 0)
    if ransom_mentions > 0:
        cred_score -= 45
        top_risks.append({
            "severity": "critical",
            "title": f"{ransom_mentions} menção(ões) em monitoramento de ransomware",
            "pillar": "credentials",
        })
    stealer_emp = int(((ti.get("stealers") or {}).get("employees")) or 0)
    if stealer_emp > 0:
        cred_score -= min(40, stealer_emp * 10)
        top_risks.append({
            "severity": "critical",
            "title": f"{stealer_emp} credencial(is) corporativa(s) em logs de infostealer",
            "pillar": "credentials",
        })

    # 6. Pós-Quântico (0–100)
    pq_ind = str(((doc.get("post_quantum") or {}).get("indicator")) or "not_ready")
    pq_score = 100 if pq_ind == "ready" else (65 if pq_ind == "partial" else 35)
    if pq_ind == "not_ready":
        top_risks.append({
            "severity": "low",
            "title": "Troca de chaves TLS/SSH ainda não pronta para pós-quântico",
            "pillar": "post_quantum",
        })

    pillars = {
        "email": max(0, email_score),
        "web_tls": max(0, web_score),
        "cve_exposure": max(0, cve_score),
        "surface": max(0, surface_score),
        "credentials": max(0, cred_score),
        "post_quantum": pq_score,
    }
    weights = {
        "email": 0.20,
        "web_tls": 0.20,
        "cve_exposure": 0.22,
        "surface": 0.13,
        "credentials": 0.17,
        "post_quantum": 0.08,
    }
    overall = round(sum(pillars[k] * weights[k] for k in pillars))
    overall = max(0, min(100, overall))

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    top_risks.sort(key=lambda r: sev_order.get(r["severity"], 9))

    return {
        "score": overall,
        "grade": _score_grade(overall),
        "risk_level": _risk_level(overall),
        "pillars": pillars,
        "top_risks": top_risks[:5],
    }
