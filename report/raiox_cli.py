#!/usr/bin/env python3
"""Gera o JSON do Raio-X a partir de um diretório de scan. Sem rede se ECHO_RAIOX_OFFLINE=1."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from raiox.collect import dnstwist_runner  # noqa: E402
from raiox.htmlreport import render_html  # noqa: E402
from raiox.http import UrllibTransport  # noqa: E402
from raiox.io import DomainCache, safe_domain  # noqa: E402
from raiox.live import DohResolver, LiveProbes  # noqa: E402
from raiox.phases import Ctx, load_catalog, publisher_for, run_phase  # noqa: E402


def _split(name: str) -> list[str]:
    return [part.strip() for part in os.environ.get(name, "").split(",") if part.strip()]


def _ttl() -> float:
    raw = os.environ.get("ECHO_CACHE_TTL_HOURS", "")
    if not raw:
        return 24
    try:
        value = float(raw)
    except ValueError:
        return 24
    return value if value >= 0 else 24


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "")
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _bool_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gera o JSON do Raio-X de Exposição (fases A, B ou C).")
    parser.add_argument("--phase", required=True, choices=["a", "b", "c", "quick", "initial", "full"])
    parser.add_argument("--domain", required=True)
    parser.add_argument("--scan-dir", required=True)
    parser.add_argument("--cache-dir", default="")
    parser.add_argument("--catalog", default="")
    parser.add_argument("--profile", default="")
    parser.add_argument("--skip-dehashed", action="store_true", default=_bool_env("ECHO_SKIP_DEHASHED"))
    args = parser.parse_args(argv)
    domain = safe_domain(args.domain)
    scan_dir = Path(args.scan_dir)
    scan_dir.mkdir(parents=True, exist_ok=True)
    cache_root = Path(args.cache_dir) if args.cache_dir else scan_dir.parent / ".cache"
    letter = {"a": "a", "quick": "a", "b": "b", "initial": "b", "c": "c", "full": "c"}[args.phase]
    catalog = load_catalog(Path(args.catalog) if args.catalog else None)
    transport = UrllibTransport()
    ctx = Ctx(
        domain=domain,
        scan_dir=scan_dir,
        cache=DomainCache(cache_root, domain, ttl_hours=_ttl()),
        transport=transport,
        resolver=DohResolver(transport),
        probes=LiveProbes(),
        catalog=catalog,
        publisher=publisher_for(scan_dir, letter),
        keys={
            "dehashed": "" if args.skip_dehashed else os.environ.get("DEHASHED_API_KEY", ""),
            "abuseipdb": os.environ.get("ABUSEIPDB_API_KEY", ""),
            "virustotal": os.environ.get("VIRUSTOTAL_API_KEY", ""),
            "safe_browsing": os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", ""),
            "urlhaus": os.environ.get("URLHAUS_AUTH_KEY", ""),
            "shodan": os.environ.get("SHODAN_API_KEY", ""),
            "chaos": os.environ.get("CHAOS_API_KEY", ""),
            "hudsonrock": os.environ.get("HUDSONROCK_API_KEY", ""),
            "vip_emails": _split("VIVA_VIP_EMAILS"),
            "vip_tokens": _split("VIVA_VIP_LOCALPARTS"),
        },
        profile=args.profile,
        limits={
            "internetdb_max": _int_env("INTERNETDB_MAX_IPS", 15),
            "pqc_max_hosts": _int_env("PQC_MAX_HOSTS", 5),
            "ssllabs_timeout": _int_env("SSLLABS_TIMEOUT_SEC", 120),
        },
        lookalike_runner=dnstwist_runner(float(os.environ.get("DNSTWIST_TIMEOUT_SEC") or 90)),
        skip_dehashed=args.skip_dehashed,
    )
    doc = run_phase(letter, ctx)
    report = scan_dir / "report"
    report.mkdir(parents=True, exist_ok=True)
    (report / "raio-x.html").write_text(render_html(doc), encoding="utf-8")
    try:
        from raiox.pdfreport import render_raiox_pdf

        render_raiox_pdf(doc, report / "raio-x.pdf")
    except Exception:
        print("raio-x: PDF não gerado", file=sys.stderr)
    print(report / "raio-x.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
