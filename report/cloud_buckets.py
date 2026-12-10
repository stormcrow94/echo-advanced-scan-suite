#!/usr/bin/env python3
"""Descoberta leve de buckets públicos em nuvem (AWS S3, GCP Storage, Azure Blob)."""
from __future__ import annotations

import argparse
import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SUFFIXES = (
    "", "-assets", "-backup", "-backups", "-data", "-dev", "-docs",
    "-files", "-logs", "-media", "-prod", "-public", "-staging", "-static",
)


def bucket_candidates(domain: str) -> list[str]:
    cleaned = re.sub(r"[^a-z0-9.-]", "", domain.strip().lower())
    sld = cleaned.split(".", 1)[0]
    dash = cleaned.replace(".", "-")
    names: list[str] = []
    for base in (sld, dash):
        if len(base) < 3:
            continue
        for sfx in SUFFIXES:
            cand = f"{base}{sfx}"
            if 3 <= len(cand) <= 63 and cand not in names:
                names.append(cand)
    return names[:20]


def _probe_url(url: str, timeout: float = 4.0) -> int | None:
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "ECHO-Cloud-Check/2.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except Exception:
        return None


def check_buckets(domain: str, probe_fn=None) -> list[dict]:
    probe = probe_fn or _probe_url
    targets: list[tuple[str, str, str]] = []
    for name in bucket_candidates(domain):
        targets.append(("AWS S3", name, f"https://{name}.s3.amazonaws.com/?max-keys=1"))
        targets.append(("GCP Storage", name, f"https://storage.googleapis.com/storage/v1/b/{name}/o?maxResults=1"))
        az_name = name.replace("-", "")
        if len(az_name) >= 3:
            targets.append(("Azure Blob", az_name, f"https://{az_name}.blob.core.windows.net/?comp=list&maxresults=1"))

    def check_one(spec: tuple[str, str, str]) -> dict | None:
        provider, name, url = spec
        code = probe(url)
        if code == 200:
            return {
                "provider": provider,
                "bucket": name,
                "url": url.split("?", 1)[0],
                "access": "public_listable",
                "severity": "high",
                "http_status": 200,
            }
        return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = [item for item in pool.map(check_one, targets) if item is not None]
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verifica buckets públicos em nuvem associados ao domínio.")
    parser.add_argument("--domain", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    rows = check_buckets(args.domain)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(len(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
