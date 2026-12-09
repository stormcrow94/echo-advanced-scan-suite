#!/usr/bin/env python3
"""Detecção de WAF e verificação de possível bypass via IP de origem exposto."""
from __future__ import annotations

import argparse
import http.client
import json
import re
import shutil
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _read_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                rows.append(obj)
        except json.JSONDecodeError:
            continue
    return rows


def _extract_title(html: str) -> str:
    m = _TITLE_RE.search(html or "")
    return re.sub(r"\s+", " ", m.group(1)).strip().lower()[:120] if m else ""


def _direct_ip_probe(ip: str, host: str, port: int = 443, timeout: float = 2.5) -> tuple[int | None, str]:
    """Envia GET direto ao IP candidato com cabeçalho Host:<host> (sem seguir CDN)."""
    try:
        if port == 443:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port=443, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port=port, timeout=timeout)
        conn.request("GET", "/", headers={"Host": host, "User-Agent": "ECHO-Origin-Check/2.0"})
        resp = conn.getresponse()
        body = resp.read(16384).decode("utf-8", "replace")
        status = int(resp.status)
        conn.close()
        return status, _extract_title(body)
    except Exception:
        return None, ""


def run_wafw00f(url: str, timeout: float = 20.0) -> list[dict]:
    binary = shutil.which("wafw00f")
    if not binary or not url:
        return []
    try:
        proc = subprocess.run(
            [binary, url, "-f", "json", "-o", "-"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def check_origin_bypass(
    httpx_rows: list[dict],
    dns_rows: list[dict],
    probe_fn=None,
) -> list[dict]:
    """Identifica hosts protegidos por CDN/WAF que também respondem diretamente em IPs não-CDN."""
    probe = probe_fn or _direct_ip_probe

    cdn_hosts: list[dict] = []
    cdn_ips: set[str] = set()
    non_cdn_ips: set[str] = set()

    for row in httpx_rows:
        url = str(row.get("url") or "")
        host = (urlsplit(url).hostname or "").lower()
        if not host:
            continue
        is_cdn = bool(row.get("cdn")) or bool(row.get("cdn_name"))
        ips = [str(ip) for ip in (row.get("a") or []) if ip]
        single_ip = str(row.get("host_ip") or row.get("ip") or "")
        if single_ip and single_ip not in ips:
            ips.append(single_ip)
        if is_cdn:
            cdn_ips.update(ips)
            if int(row.get("status_code") or 0) in (200, 301, 302, 403):
                cdn_hosts.append({
                    "url": url,
                    "host": host,
                    "cdn_name": str(row.get("cdn_name") or "CDN/WAF"),
                    "status_code": int(row.get("status_code") or 0),
                    "title": str(row.get("title") or "").strip().lower(),
                    "port": 443 if url.startswith("https://") else 80,
                })
        else:
            non_cdn_ips.update(ips)

    for row in dns_rows:
        for ip in row.get("a") or []:
            ip_s = str(ip).strip()
            if ip_s and ip_s not in cdn_ips:
                non_cdn_ips.add(ip_s)

    candidate_ips = sorted(ip for ip in non_cdn_ips if ip not in cdn_ips and ":" not in ip)[:10]
    if not cdn_hosts or not candidate_ips:
        return []

    pairs: list[tuple[dict, str]] = [(target, ip) for target in cdn_hosts[:5] for ip in candidate_ips]

    def probe_pair(spec: tuple[dict, str]) -> dict | None:
        target, ip = spec
        host = target["host"]
        expected_title = target["title"]
        status, direct_title = probe(ip, host, target["port"])
        if status != 200:
            return None
        if expected_title and direct_title and expected_title[:20] != direct_title[:20]:
            return None
        return {
            "host": host,
            "cdn_name": target["cdn_name"],
            "origin_ip": ip,
            "port": target["port"],
            "status_code": status,
            "severity": "high",
            "evidence": f"IP direto {ip}:{target['port']} respondeu HTTP {status} para Host: {host}",
        }

    with ThreadPoolExecutor(max_workers=min(12, len(pairs))) as pool:
        raw_results = [res for res in pool.map(probe_pair, pairs) if res is not None]

    findings: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()
    for row in raw_results:
        pair = (row["host"], row["origin_ip"])
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            findings.append(row)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verifica WAF e bypass de origem via IPs expostos.")
    parser.add_argument("--scan-dir", required=True)
    parser.add_argument("--no-wafw00f", action="store_true")
    args = parser.parse_args(argv)
    scan_dir = Path(args.scan_dir)
    httpx_rows = _read_jsonl(scan_dir / "hosts" / "httpx.json")
    dns_rows = _read_jsonl(scan_dir / "hosts" / "dns.json")

    if not args.no_wafw00f and httpx_rows:
        st_file = scan_dir / "status.json"
        domain = ""
        if st_file.is_file():
            try:
                domain = str(json.loads(st_file.read_text(encoding="utf-8")).get("domain") or "").lower()
            except Exception:
                domain = ""
        top_url = next(
            (
                str(r.get("url"))
                for r in httpx_rows
                if domain
                and urlsplit(str(r.get("url") or "")).hostname == domain
                and str(r.get("url") or "").startswith("https://")
            ),
            "",
        ) or next(
            (str(r.get("url")) for r in httpx_rows if str(r.get("url") or "").startswith("https://")),
            str(httpx_rows[0].get("url") or ""),
        )
        waf_res = run_wafw00f(top_url)
        if waf_res:
            (scan_dir / "hosts" / "wafw00f.json").write_text(
                json.dumps(waf_res, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

    findings = check_origin_bypass(httpx_rows, dns_rows)
    out = scan_dir / "vulns" / "origin_bypass.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(findings, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(len(findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
