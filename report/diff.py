"""Comparação incremental entre o scan atual e o scan anterior do mesmo domínio."""
from __future__ import annotations

import json
from pathlib import Path


def _read_lines(path: Path) -> set[str]:
    try:
        return {ln.strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()}
    except OSError:
        return set()


def _read_json(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _nuclei_keys(scan_dir: Path) -> set[str]:
    out: set[str] = set()
    p = scan_dir / "vulns" / "nuclei.json"
    if not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            tid = str(row.get("template-id") or "")
            tgt = str(row.get("matched-at") or row.get("host") or "")
            if tid:
                out.add(f"{tid} @ {tgt}")
    return out


def find_previous_scan(scan_dir: Path) -> Path | None:
    scan_dir = Path(scan_dir).resolve()
    status = _read_json(scan_dir / "status.json") or {}
    domain = str(status.get("domain") or "").strip().lower()
    cur_profile = str(status.get("profile") or "").strip().lower()
    if not domain:
        return None
    parent = scan_dir.parent
    if not parent.is_dir():
        return None
    candidates: list[tuple[str, Path]] = []
    for entry in parent.iterdir():
        if not entry.is_dir() or entry.resolve() == scan_dir:
            continue
        st = _read_json(entry / "status.json")
        if not st:
            continue
        if str(st.get("domain") or "").strip().lower() != domain:
            continue
        if st.get("status") != "completed":
            continue
        prev_profile = str(st.get("profile") or "").strip().lower()
        if cur_profile != "quick" and prev_profile == "quick":
            continue
        started = str(st.get("started_at") or entry.name)
        candidates.append((started, entry))
    if not candidates:
        return None
    candidates.sort(key=lambda pair: pair[0], reverse=True)
    return candidates[0][1]


def compute_scan_diff(scan_dir: Path, prev_dir: Path | None = None) -> dict | None:
    scan_dir = Path(scan_dir)
    prev = Path(prev_dir) if prev_dir else find_previous_scan(scan_dir)
    if prev is None or not prev.is_dir():
        return None

    prev_status = _read_json(prev / "status.json") or {}
    cur_subs = _read_lines(scan_dir / "subdomains.txt")
    prv_subs = _read_lines(prev / "subdomains.txt")
    cur_ports = _read_lines(scan_dir / "hosts" / "ports.txt")
    prv_ports = _read_lines(prev / "hosts" / "ports.txt")
    cur_web = _read_lines(scan_dir / "hosts" / "alive.txt")
    prv_web = _read_lines(prev / "hosts" / "alive.txt")
    cur_vulns = _nuclei_keys(scan_dir)
    prv_vulns = _nuclei_keys(prev)

    return {
        "previous_scan_id": prev_status.get("id") or prev.name,
        "previous_finished_at": prev_status.get("finished_at") or "",
        "new_subdomains": sorted(cur_subs - prv_subs)[:50],
        "removed_subdomains": sorted(prv_subs - cur_subs)[:50],
        "new_ports": sorted(cur_ports - prv_ports)[:50],
        "removed_ports": sorted(prv_ports - cur_ports)[:50],
        "new_web": sorted(cur_web - prv_web)[:50],
        "new_findings": sorted(cur_vulns - prv_vulns)[:50],
        "resolved_findings": sorted(prv_vulns - cur_vulns)[:50],
    }
