"""Transporte HTTP injetável. A chave de API fica no cabeçalho, nunca na linha de comando."""
from __future__ import annotations

import os
import urllib.error
import urllib.request


class Response:
    def __init__(self, status: int, body: bytes):
        self.status = int(status)
        self.body = body if isinstance(body, bytes) else str(body).encode()


class UrllibTransport:
    def request(self, method: str, url: str, headers: dict | None, body: bytes | None, timeout: float) -> Response:
        if os.environ.get("ECHO_RAIOX_OFFLINE") == "1":
            raise RuntimeError("rede bloqueada (ECHO_RAIOX_OFFLINE)")
        req = urllib.request.Request(url, data=body, headers=dict(headers or {}), method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return Response(resp.status, resp.read())
        except urllib.error.HTTPError as exc:
            payload = exc.read() if exc.fp is not None else b""
            return Response(exc.code, payload)
