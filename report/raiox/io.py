"""Relógio com fuso, gravação atômica (tmp + rename) e cache por domínio."""
from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_NAME = "echo-raio-x"
SCHEMA_VERSION = "1.0"
PRODUCT = "RAIO-X DE EXPOSIÇÃO — ECHO"


def iso_now(clock=None) -> str:
    current = clock() if clock else datetime.now().astimezone()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current.isoformat(timespec="seconds")


def atomic_write_json(path: Path, doc: dict) -> None:
    """Grava JSON no mesmo diretório e troca o nome. Leitor não vê arquivo pela metade."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    payload = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
    try:
        with tmp.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


class Publisher:
    def __init__(self, paths, clock=None):
        self.paths = [Path(p) for p in paths]
        self.clock = clock
        self.snapshots: list[dict] = []
        self._lock = threading.Lock()

    def publish(self, doc: dict) -> dict:
        with self._lock:
            doc["generated_at"] = iso_now(self.clock)
            for path in self.paths:
                atomic_write_json(path, doc)
            self.snapshots.append(json.loads(json.dumps(doc)))
            return doc


def safe_domain(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9.-]+", cleaned) or ".." in cleaned or cleaned.startswith("."):
        raise ValueError("domínio inválido")
    return cleaned


class DomainCache:
    """Cache em disco por domínio. O TTL vale para todas as consultas, inclusive DeHashed."""

    def __init__(self, root: Path, domain: str, ttl_hours: float = 24, clock=None):
        self.dir = Path(root) / safe_domain(domain)
        self.ttl_seconds = float(ttl_hours) * 3600
        self.clock = clock
        self._lock = threading.Lock()

    def _now(self) -> datetime:
        current = self.clock() if self.clock else datetime.now().astimezone()
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        return current

    def path_for(self, name: str) -> Path:
        if not re.fullmatch(r"[a-z0-9._-]+", name):
            raise ValueError("nome de cache inválido")
        return self.dir / f"{name}.json"

    def get(self, name: str):
        path = self.path_for(name)
        with self._lock:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                fetched = datetime.fromisoformat(data["fetched_at"])
            except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
                return None
        if fetched.tzinfo is None:
            fetched = fetched.replace(tzinfo=timezone.utc)
        if (self._now() - fetched).total_seconds() > self.ttl_seconds:
            return None
        payload = data.get("payload")
        return payload if isinstance(payload, dict) else None

    def put(self, name: str, payload: dict) -> None:
        with self._lock:
            atomic_write_json(self.path_for(name), {"fetched_at": iso_now(self.clock), "payload": payload})
