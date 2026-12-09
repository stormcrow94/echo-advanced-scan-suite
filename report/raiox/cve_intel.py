"""Enriquecimento de CVEs via CISA KEV (catálogo em cache) e FIRST EPSS (API aberta)."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from raiox.io import atomic_write_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def _now(clock=None) -> datetime:
    current = clock() if clock else datetime.now().astimezone()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current


def _ttl_seconds(env_name: str, default_hours: float) -> float:
    raw = os.environ.get(env_name, "")
    try:
        val = float(raw) if raw else default_hours
    except ValueError:
        val = default_hours
    return max(0.0, val) * 3600


class KevCatalog:
    """Catálogo CISA KEV em cache local (output/.cache/catalog/cisa-kev.json)."""

    def __init__(self, catalog_dir: Path, transport, clock=None):
        self.path = Path(catalog_dir) / "cisa-kev.json"
        self.transport = transport
        self.clock = clock
        self._by_cve: dict[str, dict] | None = None

    def _is_fresh(self, payload: dict) -> bool:
        try:
            fetched = datetime.fromisoformat(str(payload.get("fetched_at") or ""))
        except (TypeError, ValueError):
            return False
        if fetched.tzinfo is None:
            fetched = fetched.replace(tzinfo=timezone.utc)
        ttl = _ttl_seconds("ECHO_KEV_TTL_HOURS", 24.0)
        return (_now(self.clock) - fetched).total_seconds() <= ttl

    def load(self) -> dict[str, dict]:
        if self._by_cve is not None:
            return self._by_cve
        cached = None
        try:
            cached = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            cached = None
        if isinstance(cached, dict) and isinstance(cached.get("cves"), dict) and self._is_fresh(cached):
            self._by_cve = cached["cves"]
            return self._by_cve
        try:
            resp = self.transport.request("GET", KEV_URL, {"Accept": "application/json"}, None, 10)
            if resp.status == 200 and resp.body:
                data = json.loads(resp.body.decode("utf-8", "replace"))
                cves: dict[str, dict] = {}
                for row in data.get("vulnerabilities") or []:
                    cid = str((row or {}).get("cveID") or "").strip().upper()
                    if not cid:
                        continue
                    ransomware = str((row or {}).get("knownRansomwareCampaignUse") or "").strip().lower() == "known"
                    cves[cid] = {
                        "date_added": str((row or {}).get("dateAdded") or ""),
                        "due_date": str((row or {}).get("dueDate") or ""),
                        "ransomware_use": ransomware,
                        "vendor": str((row or {}).get("vendorProject") or ""),
                        "product": str((row or {}).get("product") or ""),
                    }
                if cves:
                    atomic_write_json(
                        self.path,
                        {
                            "schema_version": "1.0",
                            "fetched_at": _now(self.clock).isoformat(timespec="seconds"),
                            "cves": cves,
                        },
                    )
                    self._by_cve = cves
                    return self._by_cve
        except Exception:
            pass
        if isinstance(cached, dict) and isinstance(cached.get("cves"), dict):
            self._by_cve = cached["cves"]
            return self._by_cve
        self._by_cve = {}
        return self._by_cve

    def lookup(self, cve: str) -> dict | None:
        return self.load().get(str(cve or "").strip().upper())


def fetch_epss(cves: list[str], transport, cache=None) -> dict[str, dict]:
    """Consulta probabilidades EPSS (30 dias) em uma única requisição em lote."""
    cleaned = sorted({str(c).strip().upper() for c in cves if _CVE_RE.match(str(c).strip())})[:80]
    if not cleaned:
        return {}
    result: dict[str, dict] = {}
    missing: list[str] = []
    for cid in cleaned:
        if cache is not None:
            hit = cache.get(f"epss-{cid.lower()}")
            if isinstance(hit, dict):
                result[cid] = hit
                continue
        missing.append(cid)
    if not missing:
        return result
    try:
        query = ",".join(missing)
        resp = transport.request("GET", f"{EPSS_URL}?cve={query}", {"Accept": "application/json"}, None, 8)
        if resp.status == 200 and resp.body:
            data = json.loads(resp.body.decode("utf-8", "replace"))
            for row in data.get("data") or []:
                cid = str((row or {}).get("cve") or "").strip().upper()
                if not cid:
                    continue
                try:
                    epss = round(float(row.get("epss")), 5)
                except (TypeError, ValueError):
                    epss = None
                try:
                    pct = round(float(row.get("percentile")), 4)
                except (TypeError, ValueError):
                    pct = None
                entry = {"epss": epss, "percentile": pct}
                result[cid] = entry
                if cache is not None:
                    cache.put(f"epss-{cid.lower()}", entry)
    except Exception:
        pass
    return result


def enrich_cves(
    cves: list[str],
    transport,
    cache=None,
    catalog_dir: Path | None = None,
    clock=None,
) -> dict:
    """Consolida KEV (exploração ativa conhecida) e EPSS para uma lista de CVEs."""
    cleaned = sorted({str(c).strip().upper() for c in cves if _CVE_RE.match(str(c).strip())})
    if not cleaned:
        return {"status": "empty", "items": [], "kev_count": 0, "ransomware_kev_count": 0, "max_epss": None}
    cdir = catalog_dir or (Path(cache.dir).parent / "catalog" if cache is not None else None)
    kev = KevCatalog(cdir, transport, clock=clock) if cdir is not None else None
    epss_map = fetch_epss(cleaned, transport, cache=cache)
    items: list[dict] = []
    kev_count = 0
    ransom_count = 0
    max_epss: float | None = None
    for cid in cleaned:
        k_entry = kev.lookup(cid) if kev is not None else None
        e_entry = epss_map.get(cid) or {}
        epss_val = e_entry.get("epss")
        if epss_val is not None and (max_epss is None or epss_val > max_epss):
            max_epss = epss_val
        is_kev = k_entry is not None
        is_ransom = bool((k_entry or {}).get("ransomware_use"))
        if is_kev:
            kev_count += 1
        if is_ransom:
            ransom_count += 1
        items.append({
            "cve": cid,
            "kev": is_kev,
            "ransomware_use": is_ransom,
            "epss": epss_val,
            "percentile": e_entry.get("percentile"),
        })
    items.sort(key=lambda r: (0 if r["kev"] else 1, -(r["epss"] or 0.0), r["cve"]))
    return {
        "status": "ok",
        "items": items[:40],
        "kev_count": kev_count,
        "ransomware_kev_count": ransom_count,
        "max_epss": max_epss,
    }
