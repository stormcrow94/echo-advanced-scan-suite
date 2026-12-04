"""DeHashed API v2: no máximo uma busca por scan; o resto sai do cache do domínio.

A chave vem só de DEHASHED_API_KEY (ou do argumento do teste). Ela não entra em
log, exceção, cache nem JSON. Senha e hash não são gravados — só a forma mascarada.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

from raiox.io import iso_now

API_URL = "https://api.dehashed.com/v2/search"
PAGE_SIZE = 100

_STATUS_DETAIL = {
    401: "DeHashed recusou a autenticação (401).",
    403: "DeHashed sem crédito (403).",
    429: "DeHashed limitou a taxa (429).",
}


def mask_password(value: str) -> str:
    text = value or ""
    if text == "":
        return ""
    if len(text) <= 2:
        return "*" * len(text)
    return text[0] + ("*" * (len(text) - 2)) + text[-1]


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if item not in (None, "")]
    if value == "":
        return []
    return [str(value)]


def mask_entry(raw: dict) -> dict:
    passwords = _as_list(raw.get("password"))
    hashes = _as_list(raw.get("hashed_password"))
    emails = _as_list(raw.get("email"))
    usernames = _as_list(raw.get("username"))
    return {
        "id": str(raw.get("id") or ""),
        "email": emails[0] if emails else "",
        "username": usernames[0] if usernames else "",
        "database_name": str(raw.get("database_name") or ""),
        "password_masked": mask_password(passwords[0]) if passwords else "",
        "has_password": bool(passwords),
        "has_hash": bool(hashes),
    }


@dataclass
class DehashedResult:
    status: str
    detail: str
    total: int | None
    balance: int | None
    cached: bool
    requests: int
    entries: list = field(default_factory=list)
    observed_at: str = ""


class DehashedClient:
    def __init__(self, transport, cache, api_key=None, clock=None):
        self.transport = transport
        self.cache = cache
        self.api_key = api_key
        self.clock = clock

    def _key(self) -> str:
        if self.api_key is not None:
            return str(self.api_key).strip()
        return (os.environ.get("DEHASHED_API_KEY") or "").strip()

    def search_domain(self, domain: str) -> DehashedResult:
        key = self._key()
        if not key:
            return DehashedResult(
                status="skipped",
                detail="DEHASHED_API_KEY ausente. Nenhuma consulta foi feita.",
                total=None,
                balance=None,
                cached=False,
                requests=0,
            )
        hit = self.cache.get("dehashed")
        if hit is not None:
            total = hit.get("total")
            status = "empty" if total == 0 else "ok"
            return DehashedResult(
                status=status,
                detail="Resultado em cache. Nenhum crédito novo.",
                total=total,
                balance=hit.get("balance"),
                cached=True,
                requests=0,
                entries=list(hit.get("entries") or []),
                observed_at=str(hit.get("observed_at") or ""),
            )
        body = json.dumps(
            {
                "query": f"domain:{domain}",
                "page": 1,
                "size": PAGE_SIZE,
                "wildcard": False,
                "regex": False,
                "de_dupe": True,
            }
        ).encode()
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Dehashed-Api-Key": key,
        }
        try:
            resp = self.transport.request("POST", API_URL, headers, body, 20)
        except Exception:
            return DehashedResult(
                status="failed",
                detail="Falha de rede ao falar com o DeHashed. A chave não foi registrada.",
                total=None,
                balance=None,
                cached=False,
                requests=1,
            )
        if resp.status in _STATUS_DETAIL:
            return DehashedResult(
                status="failed",
                detail=_STATUS_DETAIL[resp.status],
                total=None,
                balance=None,
                cached=False,
                requests=1,
            )
        if resp.status != 200:
            return DehashedResult(
                status="failed",
                detail=f"DeHashed respondeu {resp.status}.",
                total=None,
                balance=None,
                cached=False,
                requests=1,
            )
        try:
            data = json.loads(resp.body.decode("utf-8", "replace"))
        except (UnicodeError, json.JSONDecodeError):
            return DehashedResult(
                status="failed",
                detail="Resposta do DeHashed não é JSON.",
                total=None,
                balance=None,
                cached=False,
                requests=1,
            )
        entries = [mask_entry(item) for item in (data.get("entries") or []) if isinstance(item, dict)]
        try:
            total = int(data.get("total") or 0)
        except (TypeError, ValueError):
            total = len(entries)
        balance = data.get("balance")
        try:
            balance = None if balance is None else int(balance)
        except (TypeError, ValueError):
            balance = None
        observed = iso_now(self.clock)
        payload = {"total": total, "balance": balance, "entries": entries, "observed_at": observed}
        self.cache.put("dehashed", payload)
        return DehashedResult(
            status="empty" if total == 0 else "ok",
            detail="Consulta única ao DeHashed.",
            total=total,
            balance=balance,
            cached=False,
            requests=1,
            entries=entries,
            observed_at=observed,
        )
