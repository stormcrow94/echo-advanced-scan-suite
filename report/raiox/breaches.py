"""Datas de vazamento: catálogo DeHashed (data-wells) e, se faltar, Have I Been Pwned.

Os registros de /v2/search não trazem data. O catálogo é gratuito, paginado e
fica em cache local com versão e TTL. Não é uma busca paga.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from raiox.io import atomic_write_json

DATA_WELLS_URL = "https://api.dehashed.com/data-wells"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breaches"
HIBP_USER_AGENT = "ECHO-RaioX (vivasecurity.com.br)"
CATALOG_VERSION = "1.0"
PAGE_COUNT = 50
PUBLICATION_NOTE = "Data de divulgação da coletânea, não a do vazamento original."
COMPILATION_NAMES = {"alien txtbase", "collections", "naz api", "cit0day"}
COMPILATION_MARKERS = ("collection", "combolist", "compilation", "combo list")
_NAME = re.compile(r"[^a-z0-9]+")


def normalize_name(value: str) -> str:
    return " ".join(_NAME.sub(" ", (value or "").lower()).split())


def is_compilation(name: str, description: str) -> bool:
    norm = normalize_name(name)
    if norm in COMPILATION_NAMES:
        return True
    blob = f"{norm} {normalize_name(description)}"
    return any(marker in blob for marker in COMPILATION_MARKERS)


def short_text(value: str, limit: int = 240) -> str:
    text = re.sub(r"<[^>]+>", " ", value or "")
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _ttl_days(value) -> int:
    if value is not None:
        return int(value)
    raw = os.environ.get("ECHO_BREACH_CATALOG_TTL_DAYS", "")
    if raw.isdigit():
        return int(raw)
    return 7


class BreachCatalog:
    def __init__(self, cache_dir: Path, transport, api_key: str = "", clock=None, sleep=None, ttl_days=None, max_pages: int = 600):
        self.dir = Path(cache_dir)
        self.transport = transport
        self.api_key = (api_key or "").strip()
        self.clock = clock
        self.sleep = sleep or (lambda _seconds: None)
        self.ttl = timedelta(days=_ttl_days(ttl_days))
        self.max_pages = max_pages
        self._dehashed: dict[str, dict] | None = None
        self._hibp: dict[str, dict] | None = None

    def _now(self) -> datetime:
        current = self.clock() if self.clock else datetime.now().astimezone()
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        return current

    def _fresh(self, path: Path) -> dict | None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            fetched = datetime.fromisoformat(data["fetched_at"])
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            return None
        if data.get("schema_version") != CATALOG_VERSION:
            return None
        if fetched.tzinfo is None:
            fetched = fetched.replace(tzinfo=timezone.utc)
        if self._now() - fetched > self.ttl:
            return None
        return data

    def _get(self, url: str, headers: dict):
        delay = 1.0
        resp = None
        for attempt in range(4):
            resp = self.transport.request("GET", url, headers, None, 30)
            if resp.status != 429 or attempt == 3:
                return resp
            self.sleep(delay)
            delay = min(delay * 2, 8)
        return resp

    def _load_dehashed(self) -> dict[str, dict]:
        path = self.dir / "dehashed-data-wells.json"
        cached = self._fresh(path)
        wells = None if cached is None else cached.get("wells")
        if not isinstance(wells, list):
            wells = self._download_wells()
            if wells is not None:
                atomic_write_json(path, {
                    "schema_version": CATALOG_VERSION,
                    "fetched_at": self._now().isoformat(timespec="seconds"),
                    "source": "dehashed",
                    "wells": wells,
                })
            else:
                wells = []
        return _index_wells(wells)

    def _download_wells(self) -> list | None:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Dehashed-Api-Key"] = self.api_key
        collected: list = []
        page = 1
        complete = False
        while page <= self.max_pages:
            url = f"{DATA_WELLS_URL}?page={page}&count={PAGE_COUNT}"
            resp = self._get(url, headers)
            if resp is None or resp.status != 200:
                return None
            try:
                data = json.loads(resp.body.decode("utf-8", "replace"))
            except (UnicodeError, json.JSONDecodeError):
                return None
            batch = data.get("data_wells") or []
            if isinstance(batch, list):
                collected.extend(item for item in batch if isinstance(item, dict))
            if not data.get("next_page"):
                complete = True
                break
            page += 1
        if not complete:
            return None
        return [
            {
                "name": str(item.get("name") or ""),
                "date": str(item.get("date") or ""),
                "description": short_text(str(item.get("description") or "")),
            }
            for item in collected
            if item.get("name")
        ]

    def _load_hibp(self) -> dict[str, dict]:
        path = self.dir / "hibp-breaches.json"
        cached = self._fresh(path)
        rows = None if cached is None else cached.get("breaches")
        if not isinstance(rows, list):
            rows = self._download_hibp()
            if rows is not None:
                atomic_write_json(path, {
                    "schema_version": CATALOG_VERSION,
                    "fetched_at": self._now().isoformat(timespec="seconds"),
                    "source": "hibp",
                    "breaches": rows,
                })
            else:
                rows = []
        return _index_hibp(rows)

    def _download_hibp(self) -> list | None:
        resp = self._get(HIBP_URL, {"Accept": "application/json", "User-Agent": HIBP_USER_AGENT})
        if resp is None or resp.status != 200:
            return None
        try:
            data = json.loads(resp.body.decode("utf-8", "replace"))
        except (UnicodeError, json.JSONDecodeError):
            return None
        if not isinstance(data, list):
            return None
        rows = []
        for item in data:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Title") or item.get("Name") or "")
            if not name:
                continue
            rows.append({
                "name": str(item.get("Name") or ""),
                "title": str(item.get("Title") or ""),
                "date": str(item.get("BreachDate") or ""),
                "description": short_text(str(item.get("Description") or "")),
            })
        return rows

    def ensure(self) -> None:
        if self._dehashed is None:
            self._dehashed = self._load_dehashed()
        if self._hibp is None:
            self._hibp = self._load_hibp()

    def lookup(self, database_name: str) -> dict:
        self.ensure()
        key = normalize_name(database_name)
        well = (self._dehashed or {}).get(key)
        if well and well.get("date"):
            return _dated("dehashed", well["name"], well.get("date") or "", well.get("description") or "")
        hibp = (self._hibp or {}).get(key)
        if hibp and hibp.get("date"):
            return _dated("hibp", hibp["name"], hibp.get("date") or "", hibp.get("description") or "")
        return {
            "breach_date": None,
            "date_kind": None,
            "date_source": "unknown",
            "description": "Data desconhecida.",
        }


def _dated(source: str, name: str, date: str, description: str) -> dict:
    kind = "publication" if is_compilation(name, description) else "breach"
    text = description or ("Coletânea." if kind == "publication" else "Vazamento sem descrição no catálogo.")
    if kind == "publication":
        text = f"{PUBLICATION_NOTE} {text}".strip()
    return {
        "breach_date": date or None,
        "date_kind": kind,
        "date_source": source,
        "description": short_text(text),
    }


def _index_wells(wells: list) -> dict[str, dict]:
    index: dict[str, dict] = {}
    for well in wells:
        key = normalize_name(str(well.get("name") or ""))
        if key and key not in index:
            index[key] = well
    return index


def _index_hibp(rows: list) -> dict[str, dict]:
    index: dict[str, dict] = {}
    for row in rows:
        for field in ("title", "name"):
            key = normalize_name(str(row.get(field) or ""))
            if key and key not in index:
                index[key] = {
                    "name": row.get("title") or row.get("name") or "",
                    "date": row.get("date") or "",
                    "description": row.get("description") or "",
                }
    return index
