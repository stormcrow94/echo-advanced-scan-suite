"""Avaliação TLS local a partir do tlsx (-ve -ce), Nuclei SSL, cabeçalhos HTTP e PQC."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

_PROTO_MAP = {
    "ssl20": "SSL 2.0",
    "sslv2": "SSL 2.0",
    "ssl 2.0": "SSL 2.0",
    "ssl30": "SSL 3.0",
    "sslv3": "SSL 3.0",
    "ssl 3.0": "SSL 3.0",
    "tls10": "TLS 1.0",
    "tls1.0": "TLS 1.0",
    "tlsv1": "TLS 1.0",
    "tlsv1.0": "TLS 1.0",
    "tls 1.0": "TLS 1.0",
    "tls11": "TLS 1.1",
    "tls1.1": "TLS 1.1",
    "tlsv1.1": "TLS 1.1",
    "tls 1.1": "TLS 1.1",
    "tls12": "TLS 1.2",
    "tls1.2": "TLS 1.2",
    "tlsv1.2": "TLS 1.2",
    "tls 1.2": "TLS 1.2",
    "tls13": "TLS 1.3",
    "tls1.3": "TLS 1.3",
    "tlsv1.3": "TLS 1.3",
    "tls 1.3": "TLS 1.3",
}
_PROTO_ORDER = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")
_INSECURE_CIPHER_RE = re.compile(r"(?:^|[_-])(NULL|EXP|EXPORT|RC4|ADH|AECDH|MD5|DES(?!-CBC3)|ANON)(?:$|[_-])", re.I)
_3DES_RE = re.compile(r"(?:3DES|DES-CBC3)", re.I)
_CBC_RE = re.compile(r"(?:_CBC_|_CBC$|-CBC-|-CBC$|(?:AES|CAMELLIA)\d+-SHA(?:256|384)?$)", re.I)
_STATIC_RSA_RE = re.compile(r"^(?:TLS_RSA_|RSA_|SSL_RSA_)", re.I)


def _norm_proto(raw: str) -> str:
    key = re.sub(r"\s+", " ", str(raw or "").strip().lower())
    return _PROTO_MAP.get(key, "")


def _read_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def tlsx_apex_runner(timeout_sec: float = 120):
    """Executa tlsx com -ve -ce (-ct weak,insecure) no apex:443 quando o tlsx.json não tiver enumeração."""
    def run(domain: str):
        if os.environ.get("ECHO_RAIOX_OFFLINE") == "1":
            return "skipped", None
        binary = shutil.which("tlsx")
        if not binary:
            return "missing", None
        cmd = [
            binary, "-u", f"{domain}:443", "-silent", "-duc", "-json",
            "-tv", "-cipher", "-ve", "-ce", "-ct", "weak,insecure", "-ex", "-ss", "-mm", "-un",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
        except subprocess.TimeoutExpired:
            return "timeout", None
        except OSError:
            return "failed", None
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                return "ok", row
        return ("empty" if proc.returncode == 0 else "failed"), None

    return run


def _extract_row_protocols(row: dict) -> list[str]:
    found: set[str] = set()
    for field in ("version-enum", "version_enum"):
        for item in row.get(field) or []:
            p = _norm_proto(str(item))
            if p:
                found.add(p)
    for vc in row.get("version_ciphers") or []:
        if isinstance(vc, dict):
            p = _norm_proto(str(vc.get("version") or ""))
            if p:
                found.add(p)
    primary = _norm_proto(str(row.get("tls_version") or row.get("version") or ""))
    if primary:
        found.add(primary)
    return [p for p in _PROTO_ORDER if p in found]


def _add_cipher_name(ciphers: list[str], seen: set[str], value) -> None:
    name = str(value or "").strip()
    if name and name not in seen:
        seen.add(name)
        ciphers.append(name)


def _extract_row_ciphers(row: dict) -> list[str]:
    ciphers: list[str] = []
    seen: set[str] = set()
    for field in ("cipher-enum", "cipher_enum", "version_ciphers"):
        for item in row.get(field) or []:
            if isinstance(item, str):
                _add_cipher_name(ciphers, seen, item)
            elif isinstance(item, dict):
                nested = item.get("ciphers")
                if isinstance(nested, list):
                    for c in nested:
                        _add_cipher_name(ciphers, seen, c)
                elif isinstance(nested, dict):
                    for cat in ("insecure", "weak", "secure"):
                        for c in nested.get(cat) or []:
                            _add_cipher_name(ciphers, seen, c)
    _add_cipher_name(ciphers, seen, row.get("cipher"))
    return ciphers


def _classify_ciphers(ciphers: list[str]) -> tuple[list[str], list[str], list[str], list[str]]:
    insecure: list[str] = []
    triple_des: list[str] = []
    cbc_or_weak: list[str] = []
    static_rsa: list[str] = []
    for c in ciphers:
        if _INSECURE_CIPHER_RE.search(c):
            insecure.append(c)
        elif _3DES_RE.search(c):
            triple_des.append(c)
        else:
            if _CBC_RE.search(c):
                cbc_or_weak.append(c)
            if _STATIC_RSA_RE.match(c) and "ECDHE" not in c.upper() and "DHE" not in c.upper():
                static_rsa.append(c)
    return insecure, triple_des, cbc_or_weak, static_rsa


def _ssl_nuclei_findings(scan_dir: Path) -> list[dict]:
    found: list[dict] = []
    for row in _read_jsonl(scan_dir / "vulns" / "nuclei.json"):
        tid = str(row.get("template-id") or "").lower()
        info = row.get("info") or {}
        sev = str(info.get("severity") or "info").lower()
        tags = info.get("tags") or ""
        tag_list = [t.strip().lower() for t in (tags.split(",") if isinstance(tags, str) else tags) if str(t).strip()]
        if "ssl" in tag_list or "tls" in tag_list or tid.startswith(("ssl-", "tls-", "weak-cipher", "expired-ssl")):
            if sev in ("low", "medium", "high", "critical"):
                found.append({
                    "id": tid,
                    "severity": sev,
                    "name": str(info.get("name") or tid),
                    "target": str(row.get("matched-at") or row.get("host") or ""),
                })
    return found


def compute_tls_grade(
    *,
    protocols: list[str],
    insecure_ciphers: list[str],
    triple_des_ciphers: list[str],
    weak_ciphers: list[str],
    static_rsa_ciphers: list[str],
    expired: bool,
    self_signed: bool,
    mismatched: bool,
    untrusted: bool,
    ssl_findings: list[dict],
    has_hsts: bool | None = None,
) -> tuple[str, list[str]]:
    """Calcula a nota TLS (A+..F, T) e razões em português sem citar ferramentas."""
    reasons: list[str] = []
    if self_signed or mismatched or untrusted:
        if self_signed:
            reasons.append("Certificado autoassinado detectado.")
        if mismatched:
            reasons.append("Nome do certificado diverge do domínio.")
        if untrusted:
            reasons.append("Cadeia de certificação não confiável.")
        return "T", reasons

    if expired:
        reasons.append("Certificado expirado.")
        return "F", reasons

    if "SSL 2.0" in protocols or "SSL 3.0" in protocols:
        reasons.append("Protocolo legado SSLv2/SSLv3 habilitado.")
        return "F", reasons

    if insecure_ciphers:
        reasons.append(f"Cifras inseguras aceitas ({', '.join(insecure_ciphers[:3])}).")
        return "F", reasons

    crit_high = [f for f in ssl_findings if f.get("severity") in ("critical", "high")]
    if crit_high:
        reasons.append(f"Falha TLS crítica/alta detectada ({crit_high[0]['name']}).")
        return "F", reasons

    grade = "A+" if has_hsts else "A"
    if has_hsts is False:
        reasons.append("Cabeçalho HSTS ausente em HTTPS.")

    if "TLS 1.3" not in protocols:
        reasons.append("TLS 1.3 não negociado.")
        if grade == "A+":
            grade = "A-"
        elif grade == "A":
            grade = "A-"

    if weak_ciphers or static_rsa_ciphers or any(f.get("severity") == "medium" for f in ssl_findings):
        if weak_ciphers:
            reasons.append("Cifras CBC legadas ainda aceitas.")
        if static_rsa_ciphers:
            reasons.append("Troca de chaves RSA estática sem Forward Secrecy em parte das cifras.")
        if any(f.get("severity") == "medium" for f in ssl_findings):
            reasons.append("Achados TLS de severidade média presentes.")
        grade = "B"

    if "TLS 1.0" in protocols or "TLS 1.1" in protocols or triple_des_ciphers:
        if "TLS 1.0" in protocols or "TLS 1.1" in protocols:
            reasons.append("Protocolo depreciado TLS 1.0/1.1 habilitado.")
        if triple_des_ciphers:
            reasons.append("Cifra 3DES (SWEET32) habilitada.")
        grade = "C"

    return grade, reasons


def collect_tls_local(domain: str, scan_dir: Path, cache, runner=None) -> tuple[str, dict]:
    """Consolida inventário TLS local e calcula nota sem API externa."""
    hit = cache.get("tls_assessment")
    if hit:
        hit = dict(hit)
        hit["cached"] = True
        return hit.get("status") or "ok", hit

    rows = _read_jsonl(Path(scan_dir) / "tls" / "tlsx.json")
    apex_rows = [r for r in rows if str(r.get("host") or "").lower() == domain.lower()]
    needs_probe = not apex_rows or not any(
        r.get("version-enum") or r.get("version_enum") or r.get("cipher-enum") or r.get("cipher_enum")
        for r in apex_rows
    )
    if needs_probe:
        probe_fn = runner if runner is not None else tlsx_apex_runner()
        state, apex_extra = probe_fn(domain)
        if state == "ok" and isinstance(apex_extra, dict):
            if apex_rows:
                merged = dict(apex_rows[0])
                merged.update({k: v for k, v in apex_extra.items() if v is not None})
                rows = [merged if r is apex_rows[0] else r for r in rows]
            else:
                rows = [apex_extra, *rows]
            apex_rows = [r for r in rows if str(r.get("host") or "").lower() == domain.lower()]

    ssl_findings = _ssl_nuclei_findings(Path(scan_dir))
    if not rows and not ssl_findings:
        result = {
            "engine": "local-tlsx",
            "status": "empty",
            "grade": "",
            "key_alg": "",
            "key_size": None,
            "protocols": [],
            "weak_ciphers": [],
            "vulnerabilities": [],
            "grade_reasons": ["Nenhum serviço HTTPS disponível para avaliação TLS."],
            "hosts_evaluated": 0,
            "cached": False,
            "detail": "Nenhum serviço HTTPS disponível para avaliação TLS.",
        }
        cache.put("tls_assessment", result)
        return "empty", result

    primary = apex_rows[0] if apex_rows else (rows[0] if rows else {})
    all_protos: set[str] = set()
    all_ciphers: list[str] = []
    seen_c: set[str] = set()
    for r in (apex_rows or rows):
        all_protos.update(_extract_row_protocols(r))
        for c in _extract_row_ciphers(r):
            if c not in seen_c:
                seen_c.add(c)
                all_ciphers.append(c)

    protocols = [p for p in _PROTO_ORDER if p in all_protos]
    insecure, triple_des, weak_cbc, static_rsa = _classify_ciphers(all_ciphers)

    # Flags do certificado do domínio principal (ou de qualquer host se o apex não respondeu)
    flag_scope = apex_rows or rows
    expired = any(bool(r.get("expired")) for r in flag_scope)
    self_signed = any(bool(r.get("self_signed")) for r in flag_scope)
    mismatched = any(bool(r.get("mismatched")) for r in flag_scope)
    untrusted = any(bool(r.get("untrusted")) for r in flag_scope)

    grade, reasons = compute_tls_grade(
        protocols=protocols,
        insecure_ciphers=insecure,
        triple_des_ciphers=triple_des,
        weak_ciphers=weak_cbc,
        static_rsa_ciphers=static_rsa,
        expired=expired,
        self_signed=self_signed,
        mismatched=mismatched,
        untrusted=untrusted,
        ssl_findings=ssl_findings,
        has_hsts=None,
    )

    weak_listed = list(dict.fromkeys([*insecure, *triple_des, *weak_cbc, *static_rsa]))[:15]
    vulns = [f"{f['severity'].upper()}: {f['name']}" for f in ssl_findings[:15]]
    result = {
        "engine": "local-tlsx",
        "status": "ok",
        "grade": grade,
        "key_alg": str(primary.get("key_alg") or ""),
        "key_size": primary.get("key_size"),
        "protocols": protocols,
        "weak_ciphers": weak_listed,
        "vulnerabilities": vulns,
        "grade_reasons": reasons,
        "hosts_evaluated": len(rows),
        "cached": False,
        "detail": "" if reasons == [] else reasons[0],
        "_eval": {
            "insecure": insecure,
            "triple_des": triple_des,
            "weak_cbc": weak_cbc,
            "static_rsa": static_rsa,
            "expired": expired,
            "self_signed": self_signed,
            "mismatched": mismatched,
            "untrusted": untrusted,
            "ssl_findings": ssl_findings,
        },
    }
    cache.put("tls_assessment", result)
    public = {k: v for k, v in result.items() if not k.startswith("_")}
    return "ok", public


def cached_tls_local(cache) -> tuple[str, dict]:
    hit = cache.get("tls_assessment")
    if not hit:
        return "skipped", {
            "engine": "local-tlsx",
            "status": "skipped",
            "grade": "",
            "key_alg": "",
            "key_size": None,
            "protocols": [],
            "weak_ciphers": [],
            "vulnerabilities": [],
            "grade_reasons": [],
            "hosts_evaluated": 0,
            "cached": False,
            "detail": "Diagnóstico TLS não executado anteriormente; sem cache deste domínio.",
        }
    out = {k: v for k, v in dict(hit).items() if not k.startswith("_")}
    out["cached"] = True
    return out.get("status") or "ok", out


def refine_assessment_with_context(doc: dict, domain: str, cache=None) -> None:
    """Enriquece assessment com HSTS (http_headers) e algoritmo/tamanho da chave (post_quantum)."""
    sd = doc.get("ssl_diagnosis") or {}
    assess = sd.get("assessment")
    if not isinstance(assess, dict) or assess.get("status") != "ok":
        return

    # Algoritmo e tamanho da chave a partir das sondas PQC locais
    pq_hosts = (doc.get("post_quantum") or {}).get("hosts") or []
    apex_pq = next(
        (h for h in pq_hosts if h.get("kind") == "tls" and str(h.get("host") or "").lower() == domain.lower()),
        next((h for h in pq_hosts if h.get("kind") == "tls" and h.get("cert_algorithm")), None),
    )
    if apex_pq:
        if not assess.get("key_alg") and apex_pq.get("cert_algorithm"):
            assess["key_alg"] = apex_pq["cert_algorithm"]
        if assess.get("key_size") is None and apex_pq.get("cert_bits") is not None:
            assess["key_size"] = apex_pq["cert_bits"]
        if apex_pq.get("tls13") and "TLS 1.3" not in (assess.get("protocols") or []):
            protos = set(assess.get("protocols") or [])
            protos.add("TLS 1.3")
            assess["protocols"] = [p for p in _PROTO_ORDER if p in protos]

    # HSTS a partir dos cabeçalhos HTTP coletados (somente se a resposta veio do próprio domínio em HTTPS)
    from urllib.parse import urlsplit

    headers = doc.get("http_headers") or []
    https_hdr = next((h for h in headers if str(h.get("url") or "").startswith("https://")), None)
    has_hsts = None
    if https_hdr and https_hdr.get("status_code") is not None:
        effective_url = str(https_hdr.get("final_url") or https_hdr.get("url") or "")
        effective_host = (urlsplit(effective_url).hostname or "").lower()
        if effective_url.startswith("https://") and effective_host == domain.lower():
            present = https_hdr.get("present") or {}
            has_hsts = "strict-transport-security" in {str(k).lower() for k in present}

    cached_raw = cache.get("tls_assessment") if cache is not None else None
    ev = (cached_raw or {}).get("_eval") if isinstance(cached_raw, dict) else None
    if ev is not None:
        grade, reasons = compute_tls_grade(
            protocols=assess.get("protocols") or [],
            insecure_ciphers=ev.get("insecure") or [],
            triple_des_ciphers=ev.get("triple_des") or [],
            weak_ciphers=ev.get("weak_cbc") or [],
            static_rsa_ciphers=ev.get("static_rsa") or [],
            expired=bool(ev.get("expired")),
            self_signed=bool(ev.get("self_signed")),
            mismatched=bool(ev.get("mismatched")),
            untrusted=bool(ev.get("untrusted")),
            ssl_findings=ev.get("ssl_findings") or [],
            has_hsts=has_hsts,
        )
        assess["grade"] = grade
        assess["grade_reasons"] = reasons
        assess["detail"] = reasons[0] if reasons else ""
