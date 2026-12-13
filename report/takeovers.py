#!/usr/bin/env python3
"""Verificação leve de Subdomain Takeover (CNAME órfão + fingerprint HTTP)."""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from raiox.quick_intel import TAKEOVER_CNAME_FINGERPRINTS  # noqa: E402

HTTP_FINGERPRINTS: tuple[tuple[str, str, str], ...] = (
    (".s3.amazonaws.com", "NoSuchBucket", "AWS S3"),
    (".github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
    (".herokuapp.com", "No such app", "Heroku"),
    (".myshopify.com", "Sorry, this shop is currently unavailable", "Shopify"),
    (".azurewebsites.net", "404 Web Site not found", "Azure App Service"),
    (".fastly.net", "Fastly error: unknown domain", "Fastly"),
    (".zendesk.com", "Help Center Closed", "Zendesk"),
    (".pantheonsite.io", "404 error unknown site!", "Pantheon"),
    (".surge.sh", "project not found", "Surge.sh"),
    (".ghost.io", "The thing you were looking for is no longer here", "Ghost"),
    (".bitbucket.io", "Repository not found", "Bitbucket"),
    (".webflow.io", "The page you are looking for doesn't exist", "Webflow"),
    (".statuspage.io", "You are being redirected", "Atlassian Statuspage"),
)


def _http_body(host: str, timeout: float = 5.0) -> str:
    for scheme in ("https", "http"):
        req = urllib.request.Request(
            f"{scheme}://{host}/",
            method="GET",
            headers={"User-Agent": "ECHO-Takeover-Check/2.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read(16384).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            try:
                return exc.read(16384).decode("utf-8", "replace")
            except Exception:
                return ""
        except Exception:
            continue
    return ""


def check_dns_records(dns_rows: list[dict], probe_http: bool = True) -> list[dict]:
    """Analisa registros de dns.json em busca de CNAMEs órfãos ou vulneráveis a takeover."""
    findings: list[dict] = []
    seen: set[str] = set()
    for row in dns_rows:
        host = str(row.get("host") or "").strip().lower()
        if not host or host in seen:
            continue
        cnames = [str(c).strip().lower().rstrip(".") for c in (row.get("cname") or []) if str(c).strip()]
        if not cnames:
            continue
        has_ip = bool(row.get("a") or row.get("aaaa"))
        for target in cnames:
            provider = ""
            for suffix, pname in TAKEOVER_CNAME_FINGERPRINTS:
                if target.endswith(suffix):
                    provider = pname
                    break
            if not provider:
                continue
            if not has_ip:
                seen.add(host)
                findings.append({
                    "host": host,
                    "cname": target,
                    "provider": provider,
                    "severity": "high",
                    "confidence": "dangling_dns",
                    "evidence": f"CNAME {target} sem resolução A/AAAA",
                })
                break
            if probe_http:
                body = _http_body(host)
                if body:
                    for suffix, sig, pname in HTTP_FINGERPRINTS:
                        if target.endswith(suffix) and sig.lower() in body.lower():
                            seen.add(host)
                            findings.append({
                                "host": host,
                                "cname": target,
                                "provider": pname,
                                "severity": "critical",
                                "confidence": "http_fingerprint",
                                "evidence": f"CNAME {target} responde com assinatura '{sig}'",
                            })
                            break
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verifica candidatos a Subdomain Takeover.")
    parser.add_argument("--scan-dir", required=True)
    parser.add_argument("--no-http", action="store_true")
    args = parser.parse_args(argv)
    scan_dir = Path(args.scan_dir)
    dns_file = scan_dir / "hosts" / "dns.json"
    rows: list[dict] = []
    if dns_file.is_file():
        for line in dns_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(obj)
            except json.JSONDecodeError:
                continue
    findings = check_dns_records(rows, probe_http=not args.no_http)
    out = scan_dir / "vulns" / "takeovers.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(findings, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(len(findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
