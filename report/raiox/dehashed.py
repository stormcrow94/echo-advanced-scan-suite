"""DeHashed API v2: no máximo duas buscas por scan; o resto sai do cache do domínio.

A contagem principal é a busca de e-mail do domínio (`email:*@domínio`,
`wildcard: true`). A busca `domain:` só registra quantos registros citam o
domínio — combolists e menções inflam esse total. As duas ficam no mesmo cache.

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
MENTIONS_LABEL = "registros que citam o domínio"
MAX_REQUESTS = 2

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
    unique_emails: int | None
    balance: int | None
    cached: bool
    requests: int
    entries: list = field(default_factory=list)
    observed_at: str = ""
    mentions_total: int | None = None
    mentions_detail: str = ""


def email_query(domain: str) -> str:
    """Sintaxe v2 para e-mails do domínio: o curinga fica no corpo (`wildcard: true`).

    Equivale ao operador `email:*@domínio`. `regex` fica false: a API não aceita
    regex junto com wildcard.
    """
    return f"email:*@{domain}"


def mentions_query(domain: str) -> str:
    return f"domain:{domain}"


def on_domain(email: str, domain: str) -> bool:
    return email.strip().lower().endswith("@" + domain.strip().lower())


def domain_entries(entries: list, domain: str) -> list:
    return [entry for entry in entries if on_domain(entry.get("email") or "", domain)]


def unique_email_count(entries: list, domain: str) -> int:
    seen: set[str] = set()
    for entry in domain_entries(entries, domain):
        seen.add((entry.get("email") or "").strip().lower())
    return len(seen)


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

    def _load(self) -> dict:
        hit = self.cache.get("dehashed")
        if not isinstance(hit, dict):
            return {}
        # Formato antigo (só domain:) não entra: a contagem principal mudou.
        if "email" not in hit and "mentions" not in hit:
            return {}
        return hit

    def _store(self, email: dict | None = None, mentions: dict | None = None) -> None:
        current = self._load()
        if email is not None:
            current["email"] = email
        if mentions is not None:
            current["mentions"] = mentions
        self.cache.put("dehashed", current)

    def _call(self, query: str, wildcard: bool, key: str):
        body = json.dumps(
            {
                "query": query,
                "page": 1,
                "size": PAGE_SIZE,
                "wildcard": wildcard,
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
            return None, "Falha de rede ao falar com o DeHashed. A chave não foi registrada."
        if resp.status in _STATUS_DETAIL:
            return None, _STATUS_DETAIL[resp.status]
        if resp.status != 200:
            return None, f"DeHashed respondeu {resp.status}."
        try:
            data = json.loads(resp.body.decode("utf-8", "replace"))
        except (UnicodeError, json.JSONDecodeError):
            return None, "Resposta do DeHashed não é JSON."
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
        return {
            "query": query,
            "total": total,
            "balance": balance,
            "entries": entries,
            "observed_at": iso_now(self.clock),
        }, ""

    def search_domain(self, domain: str) -> DehashedResult:
        key = self._key()
        if not key:
            return DehashedResult(
                status="skipped",
                detail="DEHASHED_API_KEY ausente. Nenhuma consulta foi feita.",
                total=None,
                unique_emails=None,
                balance=None,
                cached=False,
                requests=0,
                mentions_detail="Não consultado.",
            )
        stored = self._load()
        email = stored.get("email") if isinstance(stored.get("email"), dict) else None
        mentions = stored.get("mentions") if isinstance(stored.get("mentions"), dict) else None
        requests = 0
        if email is None:
            email, error = self._call(email_query(domain), True, key)
            requests += 1
            if error:
                return DehashedResult(
                    status="failed",
                    detail=error,
                    total=None,
                    unique_emails=None,
                    balance=None,
                    cached=False,
                    requests=requests,
                    mentions_detail="A busca de e-mail falhou antes da busca domain:.",
                )
            self._store(email=email)
        if mentions is None:
            mentions, error = self._call(mentions_query(domain), False, key)
            requests += 1
            if error:
                kept = self._email_result(domain, email, requests, False)
                kept.mentions_detail = error
                return kept
            self._store(mentions={
                "query": mentions["query"],
                "total": mentions["total"],
                "balance": mentions["balance"],
                "observed_at": mentions["observed_at"],
                "label": MENTIONS_LABEL,
            })
        return self._email_result(domain, email, requests, requests == 0, mentions)

    def _email_result(self, domain, email, requests, cached, mentions=None) -> DehashedResult:
        entries = domain_entries(list(email.get("entries") or []), domain)
        total = email.get("total")
        status = "empty" if not total else "ok"
        mentions_total = None if not mentions else mentions.get("total")
        mentions_detail = ""
        if mentions is None:
            mentions_detail = "Busca domain: não concluída."
        elif mentions_total == 0:
            mentions_detail = "Nenhum registro cita o domínio."
        else:
            mentions_detail = (
                "A busca domain: também conta combolists e registros que só citam o site. "
                "Este número não é a contagem de credenciais."
            )
        detail = (
            "Busca email:*@domínio com wildcard. "
            "Os e-mails únicos saem da primeira página (até 100 registros)."
        )
        if cached:
            detail = "Resultado em cache. Nenhum crédito novo. " + detail
        return DehashedResult(
            status=status,
            detail=detail,
            total=total,
            unique_emails=unique_email_count(entries, domain),
            balance=email.get("balance") if not mentions else mentions.get("balance", email.get("balance")),
            cached=cached,
            requests=requests,
            entries=entries,
            observed_at=str(email.get("observed_at") or ""),
            mentions_total=mentions_total,
            mentions_detail=mentions_detail,
        )
