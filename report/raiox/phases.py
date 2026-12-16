"""Montagem das fases A, B e C. A fase A republica o JSON a cada módulo."""
from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from raiox.collect import (
    _rdap,
    _records,
    _txt,
    collect_credentials,
    collect_headers,
    collect_internetdb,
    collect_lookalikes,
    collect_mail,
    collect_pqc,
    collect_probe,
    collect_reputation,
    collect_surface,
    pqc_targets_for_apex,
    pqc_targets_from_scan,
    rsa_from_hosts,
    surface_from_scan,
)
from raiox.cve_intel import enrich_cves
from raiox.io import PRODUCT, SCHEMA_NAME, SCHEMA_VERSION, Publisher
from raiox.nemesiis import assess_nemesiis_from_phase_a, assess_nemesiis_from_scan
from raiox.pqc import CERT_NOTE
from raiox.quick_intel import (
    collect_infra_context,
    collect_threat_intel,
    compute_exposure_score,
    detect_saas_footprint,
)
from raiox.tls_assessment import (
    cached_tls_local,
    collect_tls_local,
    refine_assessment_with_context,
)

MODULE_OK = {"ok", "empty", "skipped", "failed"}


@dataclass
class Ctx:
    domain: str
    scan_dir: Path
    cache: object
    transport: object
    resolver: object
    probes: object
    catalog: dict
    publisher: Publisher
    keys: dict = field(default_factory=dict)
    profile: str = ""
    clock: object = None
    limits: dict = field(default_factory=dict)
    lookalike_runner: object = None
    tls_runner: object = None


def load_catalog(path: Path | None = None) -> dict:
    catalog_path = path or Path(__file__).resolve().parents[1] / "viva_catalog.json"
    return json.loads(Path(catalog_path).read_text(encoding="utf-8"))


def publisher_for(scan_dir: Path, phase: str, clock=None) -> Publisher:
    report = Path(scan_dir) / "report"
    paths = [
        Path(scan_dir) / "raio-x.json",
        Path(scan_dir) / f"raio-x-{phase}.json",
        report / "raio-x.json",
        report / f"raio-x-{phase}.json",
    ]
    return Publisher(paths, clock=clock)


def _base(phase: str, domain: str, profile: str) -> dict:
    return {
        "schema": SCHEMA_NAME,
        "schema_version": SCHEMA_VERSION,
        "phase": phase,
        "domain": domain,
        "generated_at": "",
        "status": "running",
        "profile": profile,
        "product": PRODUCT,
        "modules": {},
    }


def _step(doc: dict, name: str, publisher: Publisher, fn, lock: threading.Lock | None = None) -> None:
    try:
        status, extra = fn()
    except Exception:
        status, extra = "failed", {}
    resolved_status = status if status in MODULE_OK else "failed"
    if lock is not None:
        with lock:
            doc["modules"][name] = resolved_status
            for key, value in (extra or {}).items():
                doc[key] = value
            publisher.publish(doc)
    else:
        doc["modules"][name] = resolved_status
        for key, value in (extra or {}).items():
            doc[key] = value
        publisher.publish(doc)


def _run_parallel(doc: dict, publisher: Publisher, lock: threading.Lock, tasks: list[tuple[str, object]]) -> None:
    if len(tasks) <= 1:
        for name, fn in tasks:
            _step(doc, name, publisher, fn, lock)
        return
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futures = [pool.submit(_step, doc, name, publisher, fn, lock) for name, fn in tasks]
        for fut in as_completed(futures):
            fut.result()


def _finish(doc: dict, publisher: Publisher) -> dict:
    doc["status"] = "complete"
    publisher.publish(doc)
    return doc


def _conclusion(catalog: dict, phase: str) -> tuple[str, dict]:
    contacts = catalog.get("contacts") or {}
    block = {
        "methodology": (catalog.get("methodology") or {}).get(phase, ""),
        "next_steps": list(catalog.get("next_steps") or []),
        "services": list(catalog.get("services") or []),
        "contacts": {
            "email": contacts.get("email", ""),
            "phone": contacts.get("phone", ""),
            "site": catalog.get("site", ""),
            "contact_url": contacts.get("contact_url", ""),
        },
    }
    return "ok" if block["methodology"] else "failed", {"conclusion": block}


def _limit(ctx: Ctx, name: str, default: int) -> int:
    try:
        return int(ctx.limits.get(name, default))
    except (TypeError, ValueError):
        return default


def _emails(ctx: Ctx):
    return list(ctx.keys.get("vip_emails") or [])


def _tokens(ctx: Ctx):
    return list(ctx.keys.get("vip_tokens") or [])


def run_phase_a(ctx: Ctx) -> dict:
    doc = _base("a", ctx.domain, ctx.profile or "quick")
    lock = threading.Lock()
    ctx.publisher.publish(doc)
    _step(doc, "surface", ctx.publisher, lambda: collect_surface(
        ctx.domain, ctx.transport, ctx.resolver, ctx.cache, _limit(ctx, "crt_max", 30),
        chaos_key=ctx.keys.get("chaos", ""),
    ), lock)
    ips = [item["ip"] for item in doc.get("attack_surface", {}).get("ips", [])]
    _run_parallel(doc, ctx.publisher, lock, [
        ("probe", lambda: collect_probe(ctx.domain, ctx.probes.http_get, probes=ctx.probes)),
        ("internetdb", lambda: collect_internetdb(
            ips, ctx.transport, ctx.cache, _limit(ctx, "internetdb_max", 15)
        )),
        ("credentials", lambda: collect_credentials(
            ctx.domain, ctx.transport, ctx.cache, ctx.keys.get("dehashed", ""), "a", ctx.clock, _emails(ctx), _tokens(ctx)
        )),
        ("reputation", lambda: collect_reputation(
            ctx.domain, ips, ctx.resolver, ctx.transport, ctx.keys
        )),
        ("infra", lambda: collect_infra_context(
            ctx.domain, ips, ctx.resolver, ctx.transport, ctx.cache, _rdap
        )),
        ("threat_intel", lambda: collect_threat_intel(
            ctx.domain, ips, ctx.transport, ctx.cache, ctx.keys
        )),
        ("pqc", lambda: collect_pqc(
            pqc_targets_for_apex(ctx.domain), ctx.probes, ctx.catalog["post_quantum"], ctx.cache
        )),
    ])
    cves = [cve for row in (doc.get("internetdb") or []) for cve in (row.get("vulns") or [])]
    if cves:
        doc["cve_intel"] = enrich_cves(cves, ctx.transport, cache=ctx.cache, clock=ctx.clock)
    else:
        doc["cve_intel"] = {"status": "empty", "items": [], "kev_count": 0, "ransomware_kev_count": 0, "max_epss": None}
    nem = assess_nemesiis_from_phase_a(doc)
    doc["nemesiis"] = nem
    doc["modules"]["nemesiis"] = "ok" if nem["status"] in ("confirmed", "potential") else "empty"
    doc["exposure_score"] = compute_exposure_score(doc)
    _step(doc, "conclusion", ctx.publisher, lambda: _conclusion(ctx.catalog, "a"), lock)
    return _finish(doc, ctx.publisher)


def _summary_parts(scan_dir: Path):
    from echo_report import build_model
    from i18n import t

    model = build_model(scan_dir, "pt-BR", None, None, None)
    summary = model["summary"]
    table = [
        {"label": t("pt-BR", key), "value": summary[field]}
        for key, field in (
            ("kpi_subdomains", "subdomains"),
            ("kpi_resolved", "resolved_hosts"),
            ("kpi_ports", "open_ports"),
            ("kpi_web", "web_services"),
            ("kpi_urls", "urls_historical"),
            ("kpi_findings", "findings_total"),
            ("kpi_tls", "tls_certificates"),
        )
    ]
    return model, summary, table


def _project_finding(finding: dict, strict: bool) -> dict | None:
    evidence = [str(item) for item in (finding.get("evidence") or []) if str(item).strip()]
    description = (finding.get("description") or "").strip()
    remediation = (finding.get("remediation") or "").strip()
    if strict and not (description and remediation and evidence):
        return None
    return {
        "id": str(finding.get("id") or ""),
        "source": str(finding.get("source") or ""),
        "severity": str(finding.get("severity") or ""),
        "name": str(finding.get("name") or ""),
        "target": str(finding.get("target") or ""),
        "description": description,
        "remediation": remediation,
        "evidence": evidence[:10],
    }


def _preview_fallback(finding: dict) -> dict | None:
    projected = _project_finding(finding, strict=False)
    if not projected:
        return None
    target = projected["target"] or projected["id"] or "alvo"
    if not projected["description"]:
        projected["description"] = f"Achado {projected['name'] or projected['id']} detectado em {target}."
    if not projected["remediation"]:
        projected["remediation"] = "Validar exposição e aplicar endurecimento recomendado."
    if not projected["evidence"]:
        projected["evidence"] = [target]
    return projected


def _preview(findings: list[dict]) -> dict:
    visible = []
    used: set[int] = set()
    for idx, finding in enumerate(findings):
        projected = _project_finding(finding, strict=True)
        if projected:
            visible.append(projected)
            used.add(idx)
        if len(visible) == 3:
            break
    if len(visible) < 3:
        for idx, finding in enumerate(findings):
            if idx in used:
                continue
            projected = _preview_fallback(finding)
            if projected:
                visible.append(projected)
            if len(visible) == 3:
                break
    hidden = max(0, len(findings) - len(visible))
    return {
        "visible": visible,
        "hidden_count": hidden,
        "hidden_label": f"+{hidden} achados ocultos" if hidden else "",
    }


def _applications(model: dict) -> list[dict]:
    rows = []
    for item in model["assets"]["web"]:
        rows.append({
            "url": item.get("url") or "",
            "status_code": item.get("status_code"),
            "title": item.get("title") or "",
            "location": item.get("location") or "",
            "technologies": [str(tech) for tech in (item.get("technologies") or [])],
        })
    return rows


def _certificates(model: dict) -> list[dict]:
    rows = []
    for item in model["assets"]["tls"]:
        issuer = item.get("issuer") or []
        if isinstance(issuer, str):
            issuer = [issuer]
        rows.append({
            "host": item.get("host") or "",
            "port": str(item.get("port") or ""),
            "tls_version": item.get("tls_version") or "",
            "subject_cn": item.get("subject_cn") or "",
            "issuer": [str(value) for value in issuer],
            "not_after": item.get("not_after") or "",
            "expired": bool(item.get("expired")),
            "self_signed": bool(item.get("self_signed")),
            "mismatched": bool(item.get("mismatched")),
            "untrusted": bool(item.get("untrusted")),
        })
    return rows


def _surface(ctx: Ctx):
    status, extra = surface_from_scan(ctx.scan_dir)
    if status == "empty":
        return collect_surface(ctx.domain, ctx.transport, ctx.resolver, ctx.cache, _limit(ctx, "crt_max", 30))
    return status, extra


def _ssl_note() -> str:
    return (
        "O diagnóstico SSL/TLS consolida versões de protocolo, suítes de cifras, validade de certificados e "
        "cabeçalhos de segurança. O algoritmo e o tamanho da chave são informativos: o risco pós-quântico está na troca de chaves."
    )


def _merge_ssl_rsa(doc: dict, domain: str, cache=None) -> None:
    if "ssl_diagnosis" not in doc:
        return
    refine_assessment_with_context(doc, domain, cache=cache)
    hosts = (doc.get("post_quantum") or {}).get("hosts") or []
    rsa = rsa_from_hosts(hosts)
    ssl = doc["ssl_diagnosis"].get("assessment") or doc["ssl_diagnosis"].get("ssllabs") or {}
    if not rsa and ssl.get("key_alg"):
        rsa = [{
            "host": domain,
            "port": 443,
            "algorithm": ssl.get("key_alg") or "",
            "bits": ssl.get("key_size"),
            "note": CERT_NOTE,
        }]
    doc["ssl_diagnosis"]["rsa"] = rsa


def _enrich_bc_extras(doc: dict, ctx: Ctx) -> None:
    import re

    model = ctx.limits.get("_model") or {}
    findings = model.get("findings") or doc.get("findings") or []
    cves: list[str] = []
    cve_re = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
    for f in findings:
        blob = " ".join([
            str(f.get("id") or ""),
            str(f.get("name") or ""),
            " ".join(str(r) for r in (f.get("references") or [])),
        ])
        cves.extend(m.upper() for m in cve_re.findall(blob))
    if cves:
        doc["cve_intel"] = enrich_cves(cves, ctx.transport, cache=ctx.cache, clock=ctx.clock)
    _st, txt_rows = _txt(ctx.resolver, ctx.domain)
    mx_rows = _records(ctx.resolver, ctx.domain, "MX") or []
    spf_rec = (doc.get("email") or {}).get("spf", {}).get("record", "")
    doc["saas_footprint"] = detect_saas_footprint(txt_rows, mx_rows, spf_rec)
    try:
        from diff import compute_scan_diff

        diff = compute_scan_diff(ctx.scan_dir)
        if diff:
            doc["scan_diff"] = diff
    except Exception:
        pass
    nem = assess_nemesiis_from_scan(
        ctx.scan_dir,
        web_assets=(model.get("assets") or {}).get("web"),
        http_headers=doc.get("http_headers"),
        findings=findings,
    )
    doc["nemesiis"] = nem
    doc["modules"]["nemesiis"] = "ok" if nem["status"] in ("confirmed", "potential") else "empty"
    doc["exposure_score"] = compute_exposure_score(doc)


def run_phase_b(ctx: Ctx) -> dict:
    doc = _base("b", ctx.domain, ctx.profile or "standard")
    lock = threading.Lock()
    ctx.publisher.publish(doc)
    _step(doc, "surface", ctx.publisher, lambda: _surface(ctx), lock)

    def summary():
        model, summary_obj, table = _summary_parts(ctx.scan_dir)
        ctx.limits["_model"] = model
        return "ok", {
            "summary": summary_obj,
            "summary_table": table,
            "applications": _applications(model),
            "findings_preview": _preview(model["findings"]),
            "certificates": _certificates(model),
        }

    _step(doc, "summary", ctx.publisher, summary, lock)

    def certificates():
        status, ssl = collect_tls_local(
            ctx.domain,
            ctx.scan_dir,
            ctx.cache,
            runner=ctx.tls_runner,
        )
        return status, {"ssl_diagnosis": {"assessment": ssl, "rsa": [], "note": _ssl_note()}}

    def pqc():
        targets = pqc_targets_from_scan(ctx.scan_dir, ctx.domain, _limit(ctx, "pqc_max_hosts", 5))
        return collect_pqc(targets, ctx.probes, ctx.catalog["post_quantum"], ctx.cache)

    _run_parallel(doc, ctx.publisher, lock, [
        ("certificates", certificates),
        ("credentials", lambda: collect_credentials(
            ctx.domain, ctx.transport, ctx.cache, ctx.keys.get("dehashed", ""), "b", ctx.clock, _emails(ctx), _tokens(ctx)
        )),
        ("email", lambda: collect_mail(
            ctx.domain, ctx.resolver, ctx.transport, ctx.probes, ctx.cache
        )),
        ("headers", lambda: collect_headers(
            [f"https://{ctx.domain}/", f"http://{ctx.domain}/"], ctx.probes.http_get, ctx.cache
        )),
        ("lookalikes", lambda: collect_lookalikes(
            ctx.domain, ctx.resolver, ctx.cache, runner=ctx.lookalike_runner
        )),
        ("pqc", pqc),
    ])
    _merge_ssl_rsa(doc, ctx.domain, cache=ctx.cache)
    _enrich_bc_extras(doc, ctx)
    _step(doc, "conclusion", ctx.publisher, lambda: _conclusion(ctx.catalog, "b"), lock)
    return _finish(doc, ctx.publisher)


def run_phase_c(ctx: Ctx) -> dict:
    doc = _base("c", ctx.domain, ctx.profile or "deep")
    lock = threading.Lock()
    doc["lucid"] = {
        "export": True,
        "integrated": False,
        "note": "Export documentado para importação no LUCID. O ECHO não envia dados ao LUCID.",
    }
    ctx.publisher.publish(doc)
    _step(doc, "surface", ctx.publisher, lambda: _surface(ctx), lock)

    def findings():
        model, summary_obj, table = _summary_parts(ctx.scan_dir)
        ctx.limits["_model"] = model
        exported = [item for item in (_project_finding(finding, strict=False) for finding in model["findings"]) if item]
        zap = [item for item in exported if item["source"] == "zap"]
        return "ok" if exported else "empty", {
            "summary": summary_obj,
            "summary_table": table,
            "findings": exported,
            "zap": zap,
        }

    _step(doc, "findings", ctx.publisher, findings, lock)
    zap_status = "ok" if doc.get("zap") else "empty"
    doc["modules"]["zap"] = zap_status
    ctx.publisher.publish(doc)

    def certificates_cached():
        status, ssl = cached_tls_local(ctx.cache)
        if status == "skipped":
            status, ssl = collect_tls_local(ctx.domain, ctx.scan_dir, ctx.cache, runner=ctx.tls_runner)
        model = ctx.limits["_model"]
        return status, {
            "certificates": _certificates(model),
            "ssl_diagnosis": {"assessment": ssl, "rsa": [], "note": _ssl_note()},
        }

    def pqc():
        targets = pqc_targets_from_scan(ctx.scan_dir, ctx.domain, _limit(ctx, "pqc_max_hosts", 5))
        return collect_pqc(targets, ctx.probes, ctx.catalog["post_quantum"], ctx.cache)

    _run_parallel(doc, ctx.publisher, lock, [
        ("credentials", lambda: collect_credentials(
            ctx.domain, ctx.transport, ctx.cache, ctx.keys.get("dehashed", ""), "c", ctx.clock, _emails(ctx), _tokens(ctx)
        )),
        ("email", lambda: collect_mail(
            ctx.domain, ctx.resolver, ctx.transport, ctx.probes, ctx.cache
        )),
        ("headers", lambda: collect_headers(
            [f"https://{ctx.domain}/", f"http://{ctx.domain}/"], ctx.probes.http_get, ctx.cache
        )),
        ("lookalikes", lambda: collect_lookalikes(
            ctx.domain, ctx.resolver, ctx.cache, runner=ctx.lookalike_runner
        )),
        ("certificates", certificates_cached),
        ("pqc", pqc),
    ])
    _merge_ssl_rsa(doc, ctx.domain, cache=ctx.cache)
    _enrich_bc_extras(doc, ctx)
    _step(doc, "conclusion", ctx.publisher, lambda: _conclusion(ctx.catalog, "c"), lock)
    return _finish(doc, ctx.publisher)


def run_phase(phase: str, ctx: Ctx) -> dict:
    letter = {"a": "a", "quick": "a", "b": "b", "initial": "b", "c": "c", "full": "c"}.get(phase)
    if letter == "a":
        return run_phase_a(ctx)
    if letter == "b":
        return run_phase_b(ctx)
    if letter == "c":
        return run_phase_c(ctx)
    raise ValueError(f"fase inválida: {phase}")
