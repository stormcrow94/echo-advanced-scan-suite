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
import re
from dataclasses import dataclass, field

from raiox.io import iso_now

API_URL = "https://api.dehashed.com/v2/search"
PAGE_SIZE = 100
MENTIONS_LABEL = "registros que citam o domínio"
MAX_REQUESTS = 2
# 400 de formato não gasta crédito. No máximo estas tentativas, nesta ordem.
MAX_EMAIL_ATTEMPTS = 2

_STATUS_DETAIL = {
    401: "Base de credenciais recusou a autenticação (401).",
    403: "Base de credenciais sem crédito (403).",
    429: "Base de credenciais limitou a taxa (429).",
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
    basis: str | None = None


def email_candidates(domain: str) -> list[dict]:
    """Candidatas da busca de e-mail, na ordem em que o código tenta.

    A v2 não aceita wildcard e regex ao mesmo tempo. `email:*@domínio` com
    `wildcard: true` começa o termo com `*` e a API responde 400
    (`Issue with query format`). A documentação de wildcard diz que a consulta
    não pode começar com curinga. Por isso a primeira candidata é regex e a
    segunda é um termo sem curinga.
    """
    escaped = re.escape(domain)
    candidates = [
        {"query": f"email:.*@{escaped}", "wildcard": False, "regex": True},
        {"query": f"email:@{domain}", "wildcard": False, "regex": False},
    ]
    return candidates[:MAX_EMAIL_ATTEMPTS]


def _error_body(body: bytes) -> str:
    text = (body or b"").decode("utf-8", "replace").strip().replace("\n", " ")
    if not text:
        return "sem corpo"
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return text[:300]
    if isinstance(data, dict) and data.get("error"):
        return str(data["error"])[:300]
    return text[:300]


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

    def _call(self, query: str, wildcard: bool, regex: bool, key: str):
        body = json.dumps(
            {
                "query": query,
                "page": 1,
                "size": PAGE_SIZE,
                "wildcard": wildcard,
                "regex": regex,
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
            return None, "Falha de rede ao consultar base de credenciais. A chave não foi registrada.", 0
        if resp.status == 400:
            return None, f"400 {_error_body(resp.body)}", 400
        if resp.status in _STATUS_DETAIL:
            return None, _STATUS_DETAIL[resp.status], resp.status
        if resp.status != 200:
            return None, f"Base de credenciais respondeu {resp.status}. {_error_body(resp.body)}", resp.status
        try:
            data = json.loads(resp.body.decode("utf-8", "replace"))
        except (UnicodeError, json.JSONDecodeError):
            return None, "Resposta da base de credenciais não é JSON.", resp.status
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
            "basis": "email",
        }, "", 200

    def search_domain(self, domain: str, skip: bool = False) -> DehashedResult:
        if skip:
            return DehashedResult(
                status="skipped",
                detail="Consulta à base de credenciais ignorada para este scan.",
                total=None,
                unique_emails=None,
                balance=None,
                cached=False,
                requests=0,
                mentions_detail="Não consultado.",
            )
        key = self._key()
        if not key:
            return DehashedResult(
                status="skipped",
                detail="Chave da base de credenciais ausente. Nenhuma consulta foi feita.",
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
            email, requests, fatal = self._try_email(domain, key)
            if fatal:
                return fatal
            if email is not None:
                self._store(email=email)
        if mentions is None:
            mentions, error, status = self._call(mentions_query(domain), False, False, key)
            if status != 400:
                requests += 1
            if error:
                if email and email.get("basis") == "email":
                    kept = self._email_result(domain, email, requests, False)
                    kept.mentions_detail = error
                    return kept
                return DehashedResult(
                    status="failed",
                    detail=error,
                    total=None,
                    unique_emails=None,
                    balance=None,
                    cached=False,
                    requests=requests,
                    mentions_detail=error,
                    basis=None,
                )
            mentions = {
                "query": mentions["query"],
                "total": mentions["total"],
                "balance": mentions["balance"],
                "entries": mentions["entries"],
                "observed_at": mentions["observed_at"],
                "label": MENTIONS_LABEL,
            }
            self._store(mentions=mentions)
        if email and email.get("basis") == "email" and not email.get("rejected"):
            mention_entries = domain_entries(list((mentions or {}).get("entries") or []), domain)
            if (email.get("total") or 0) > 0 or not mention_entries:
                return self._email_result(domain, email, requests, requests == 0, mentions)
        return self._filtered_result(domain, email or {}, mentions, requests, requests == 0)

    def _try_email(self, domain: str, key: str):
        errors = []
        queries = []
        for candidate in email_candidates(domain):
            queries.append(candidate["query"])
            payload, error, status = self._call(
                candidate["query"], candidate["wildcard"], candidate["regex"], key,
            )
            if status == 400:
                errors.append(f"{candidate['query']}: {error}")
                continue
            if error:
                return None, 1 if status != 400 else 0, DehashedResult(
                    status="failed",
                    detail=error,
                    total=None,
                    unique_emails=None,
                    balance=None,
                    cached=False,
                    requests=0 if status == 400 else 1,
                    mentions_detail="A busca de e-mail falhou antes da busca domain:.",
                    basis=None,
                )
            return payload, 1, None
        self._store(email={"rejected": True, "basis": "domain_filtered", "errors": errors, "queries": queries})
        return {"rejected": True, "basis": "domain_filtered", "errors": errors, "queries": queries}, 0, None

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
            f"Busca {email.get('query') or 'email'} aceita. "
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
            basis="email",
        )

    def _filtered_result(self, domain, email, mentions, requests, cached) -> DehashedResult:
        raw_entries = list((mentions or {}).get("entries") or [])
        entries = domain_entries(raw_entries, domain)
        unique = unique_email_count(entries, domain)
        errors = email.get("errors") or []
        detail = "Contagem filtrada dos registros domain:, sem crédito extra na busca de e-mail."
        if errors:
            detail = "Busca de e-mail recusada (400): " + " | ".join(str(item) for item in errors) + ". " + detail
        elif email.get("basis") == "email" and not (email.get("total") or 0):
            detail = (
                f"Busca {email.get('query') or 'email'} retornou 0 registros; "
                "contagem filtrada dos registros domain:."
            )
        if cached:
            detail = "Resultado em cache. Nenhum crédito novo. " + detail
        mentions_total = None if not mentions else mentions.get("total")
        return DehashedResult(
            status="empty" if unique == 0 else "ok",
            detail=detail,
            total=len(entries),
            unique_emails=unique,
            balance=None if not mentions else mentions.get("balance"),
            cached=cached,
            requests=requests,
            entries=entries,
            observed_at=str((mentions or {}).get("observed_at") or ""),
            mentions_total=mentions_total,
            mentions_detail=(
                "A busca domain: também conta combolists e registros que só citam o site. "
                "A contagem principal usa só os e-mails @domínio desta página."
            ),
            basis="domain_filtered",
        )
