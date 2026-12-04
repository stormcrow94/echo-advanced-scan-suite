#!/usr/bin/env python3
"""Raio-X de Exposição: números parciais, escolha dos achados e texto de pré-venda.

Critério dos 3 achados (relatório inicial): maior severidade e, no empate,
maior impacto do tipo (takeover, painel exposto, TLS expirado, CVE, exposição,
misconfiguração). O restante entra só como contagem.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

CATALOG = Path(__file__).resolve().parent / "viva_catalog.json"
SEV_SCORE = {"critical": 100, "high": 80, "medium": 50, "low": 20, "info": 5, "unknown": 0}
IMPACT = (
    ("takeover", 50),
    ("exposed-panel", 40),
    ("default-login", 35),
    ("tls_expired", 45),
    ("expired", 30),
    ("cve", 35),
    ("exposure", 25),
    ("misconfig", 20),
)


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None


def _lines(path: Path) -> list[str]:
    try:
        return [ln.strip() for ln in path.read_text(errors="replace").splitlines() if ln.strip()]
    except OSError:
        return []


def _jsonl(path: Path) -> list[dict]:
    out = []
    for ln in _lines(path):
        try:
            row = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def load_catalog() -> dict:
    data = _read_json(CATALOG) or {}
    data.setdefault("services", [])
    data.setdefault("contacts", [])
    return data


def rank_key(finding: dict) -> tuple[int, int, str]:
    blob = " ".join([
        str(finding.get("id") or ""),
        " ".join(finding.get("tags") or []),
        str(finding.get("name") or ""),
    ]).lower()
    bonus = 0
    for needle, pts in IMPACT:
        if needle in blob:
            bonus = max(bonus, pts)
    sev = SEV_SCORE.get(str(finding.get("severity") or "unknown"), 0)
    return (sev + bonus, sev, str(finding.get("name") or ""))


def rank_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=rank_key, reverse=True)


def choose_visible(findings: list[dict], tier: str) -> tuple[list[dict], int]:
    ranked = rank_findings(findings)
    if tier == "demo":
        return [], len(ranked)
    if tier == "initial":
        return ranked[:3], max(0, len(ranked) - 3)
    return ranked, 0


def _techs(scan: Path) -> list[str]:
    found: list[str] = []
    for row in _jsonl(scan / "hosts" / "httpx.json"):
        tech = row.get("tech") or row.get("technologies") or []
        if isinstance(tech, str):
            tech = [tech]
        for item in tech:
            name = item if isinstance(item, str) else str((item or {}).get("name") or "")
            if name and name not in found:
                found.append(name)
    return found[:12]


def _ips(scan: Path) -> list[str]:
    found: list[str] = []
    for row in _jsonl(scan / "hosts" / "dns.json"):
        for key in ("a", "aaaa"):
            for ip in row.get(key) or []:
                if isinstance(ip, str) and ip not in found:
                    found.append(ip)
    return found


def signals_from(scan: Path, summary: dict, intel: dict) -> set[str]:
    sigs = set()
    if summary.get("open_ports"):
        sigs.add("open_ports")
    if summary.get("web_services"):
        sigs.add("web")
    if summary.get("findings_total"):
        sigs.add("findings")
    if summary.get("tls_certificates"):
        sigs.add("tls")
    sev = summary.get("severity") or {}
    if sev.get("critical") or sev.get("high"):
        sigs.add("findings_high")
    leaks = (intel.get("dehashed") or {}).get("total") or 0
    if leaks:
        sigs.add("leaks")
    abuse = intel.get("abuseipdb") or {}
    if abuse.get("reported"):
        sigs.add("abuse")
    email = intel.get("email") or {}
    if email and not (email.get("spf", {}).get("present") and email.get("dmarc", {}).get("present")):
        sigs.add("email")
    if not sigs:
        sigs.add("web")
    return sigs


def next_steps(scan: Path, summary: dict, intel: dict) -> list[dict]:
    catalog = load_catalog()
    sigs = signals_from(scan, summary, intel)
    steps = []
    for svc in catalog["services"]:
        if sigs.intersection(svc.get("when") or []):
            steps.append({"id": svc["id"], "name": svc["name"], "url": svc["url"], "summary": svc["summary"]})
    return steps


def conclusion(domain: str, summary: dict, intel: dict) -> str:
    subs = summary.get("subdomains") or 0
    hosts = summary.get("resolved_hosts") or 0
    ports = summary.get("open_ports") or 0
    web = summary.get("web_services") or 0
    leaks = (intel.get("dehashed") or {}).get("total")
    parts = [
        f"O domínio {domain} mostra {subs} subdomínio(s), {hosts} host(s) resolvido(s), "
        f"{ports} porta(s) aberta(s) e {web} serviço(s) web nesta coleta.",
    ]
    if leaks is None:
        parts.append("A consulta de credenciais vazadas não rodou nesta execução.")
    elif leaks:
        parts.append(
            f"Há {leaks} credencial(is) associada(s) ao domínio em bases vazadas. "
            "As senhas não são exibidas."
        )
    else:
        parts.append("Nesta consulta não apareceram credenciais vazadas para o domínio.")
    findings = summary.get("findings_total") or 0
    if findings:
        parts.append(f"Os módulos de verificação registraram {findings} achado(s).")
    parts.append(
        "Este raio-x é uma leitura de pré-venda: combina coleta leve com fontes opcionais "
        "e não substitui um teste de invasão autorizado."
    )
    return " ".join(parts)


def load_intel(scan: Path) -> dict:
    intel_dir = scan / "intel"
    out = {}
    for name in ("dehashed", "reputation", "abuseipdb", "email", "internetdb", "typosquat", "headers", "ssllabs"):
        data = _read_json(intel_dir / f"{name}.json")
        if isinstance(data, dict):
            out[name] = data
    return out


def recent_leaks(entries: list[dict], limit: int = 3) -> tuple[list[dict], str]:
    dated = [e for e in entries if e.get("obtained_at")]
    if dated:
        dated.sort(key=lambda e: str(e.get("obtained_at")), reverse=True)
        return dated[:limit], "obtained_at"
    return entries[:limit], "ordem_da_fonte"


def build_highlights(scan: Path) -> dict:
    subs = _lines(scan / "subdomains.txt")
    resolved = _lines(scan / "hosts" / "resolved.txt")
    ports = _lines(scan / "hosts" / "ports.txt")
    alive = _lines(scan / "hosts" / "alive.txt")
    intel = load_intel(scan)
    dehashed = intel.get("dehashed") or {}
    leaks = dehashed.get("entries") or []
    samples, basis = recent_leaks(leaks, 3)
    summary = {
        "subdomains": len(subs),
        "resolved_hosts": len(resolved),
        "open_ports": len(ports),
        "web_services": len(alive),
        "tls_certificates": len(_jsonl(scan / "tls" / "tlsx.json")),
        "findings_total": 0,
        "severity": {},
    }
    domain = ""
    status = _read_json(scan / "status.json") or {}
    domain = str(status.get("domain") or "")
    if not domain:
        name = scan.name
        if name.startswith("recon-"):
            domain = name.split("-20", 1)[0].removeprefix("recon-")
    payload = {
        "updated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "domain": domain,
        "subdomains": len(subs),
        "resolved_hosts": len(resolved),
        "ips": _ips(scan),
        "open_ports": len(ports),
        "web_services": len(alive),
        "technologies": _techs(scan),
        "certificates": summary["tls_certificates"],
        "findings_total": summary["findings_total"],
        "leaked_credentials": dehashed.get("total") if dehashed else None,
        "leaked_samples": samples,
        "leaks_basis": basis if dehashed else "",
        "reputation": intel.get("reputation"),
        "abuseipdb": intel.get("abuseipdb"),
        "email": intel.get("email"),
        "conclusion": conclusion(domain or "o domínio", summary, intel),
        "next_steps": next_steps(scan, summary, intel),
        "contacts": load_catalog().get("contacts") or [],
    }
    return payload


def apply_tier(model: dict, tier: str, scan: Path) -> dict:
    intel = load_intel(scan)
    findings = list(model.get("findings") or [])
    visible, hidden = choose_visible(findings, tier)
    summary = dict(model.get("summary") or {})
    summary["findings_total"] = len(findings)
    domain = (model.get("scan") or {}).get("target") or ""
    leaks = (intel.get("dehashed") or {}).get("entries") or []
    recent, basis = recent_leaks(leaks, 3)
    catalog = load_catalog()
    model = dict(model)
    model["schema"] = "echo-raiox"
    model["schema_version"] = "1.1"
    model["tier"] = tier
    model["product"] = "RAIO-X DE EXPOSIÇÃO — ECHO"
    model["language"] = "pt-BR"
    model["summary"] = summary
    model["findings"] = visible
    model["findings_hidden"] = hidden
    model["credentials"] = {
        "total": (intel.get("dehashed") or {}).get("total") if intel.get("dehashed") else None,
        "status": (intel.get("dehashed") or {}).get("status"),
        "samples": recent,
        "recent_basis": basis,
        "lifecycle": "nao_disponivel_nesta_coleta",
        "vips": [e for e in leaks if e.get("possible_vip")],
        "triage": "pendente_reuniao_prevenda" if tier != "full" else "exportado_para_lucid",
        "note": "Senhas não fazem parte deste arquivo. Ciclo de vida e triagem fina entram na reunião (LUCID).",
    }
    model["email_auth"] = intel.get("email")
    model["reputation"] = intel.get("reputation")
    model["abuseipdb"] = intel.get("abuseipdb")
    model["conclusion"] = conclusion(domain, summary, intel)
    model["next_steps"] = next_steps(scan, summary, intel)
    model["contacts"] = catalog.get("contacts") or []
    model["import"] = {"target": "lucid", "ready": tier == "full"}
    model["methodology"] = (
        "Coleta limitada no tempo: subdomínios passivos, DNS, portas comuns ou top ports, "
        "HTTP leve, TLS, e-mail (SPF/DKIM/DMARC/DNSBL) e fontes opcionais com conta "
        "(DeHashed, internet.nl, Intelligence X, AbuseIPDB). Sem chave, a fonte fica skipped. "
        "No relatório inicial só os 3 achados de maior severidade e impacto aparecem por completo."
    )
    return model


def refresh(scan: Path) -> Path:
    payload = build_highlights(scan)
    dest = scan / "highlights.json"
    dest.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return dest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Atualiza os números parciais do Raio-X")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ref = sub.add_parser("refresh")
    ref.add_argument("--scan-dir", required=True)
    args = ap.parse_args(argv)
    refresh(Path(args.scan_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
