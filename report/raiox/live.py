"""Sondas reais. Os testes não importam este módulo para falar com a rede."""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from urllib.parse import quote

from raiox.http import USER_AGENT
from raiox.nemesiis import scan_body_markers
from raiox.pqc import (
    CERT_NOTE,
    blank_host,
    parse_openssl_text,
    parse_openssl_version,
    parse_ssh_kex,
    ssh_offers_pq,
    supports_hybrid,
)

DOH_TYPES = {"A": "1", "AAAA": "28", "CNAME": "5", "TXT": "16", "MX": "15", "CAA": "257", "DS": "43", "NS": "2"}


def openssl_binary() -> str:
    chosen = os.environ.get("ECHO_OPENSSL") or ""
    if chosen:
        return chosen
    bundled = "/opt/openssl/bin/openssl"
    if os.access(bundled, os.X_OK):
        return bundled
    return shutil.which("openssl") or "openssl"


def _openssl_version(binary: str) -> tuple[int, int, int]:
    try:
        proc = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return (0, 0, 0)
    return parse_openssl_version(proc.stdout + proc.stderr)


def _run(cmd: list[str], timeout: float, data: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=data, capture_output=True, timeout=timeout, check=False)


def _s_client(binary: str, host: str, port: int, timeout: float, force_group: bool) -> str:
    # Sem -brief: o resumo curto omite o PEM e o bloco Public Key, e o certificado sai vazio.
    cmd = [binary, "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"]
    if force_group:
        cmd[2:2] = ["-groups", "X25519MLKEM768", "-tls1_3"]
    try:
        proc = _run(cmd, timeout, b"")
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (proc.stdout or b"").decode("utf-8", "replace") + "\n" + (proc.stderr or b"").decode("utf-8", "replace")


def _cert_text(binary: str, transcript: str) -> str:
    match = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", transcript, re.S)
    if not match:
        return ""
    try:
        proc = _run([binary, "x509", "-noout", "-text"], 10, match.group(0).encode())
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (proc.stdout or b"").decode("utf-8", "replace")


class LiveProbes:
    def __init__(self, openssl_bin: str | None = None, timeout: float = 10):
        self.openssl_bin = openssl_bin or openssl_binary()
        self.timeout = timeout

    def tls(self, host: str, port: int = 443) -> dict:
        row = blank_host(host, port, "tls")
        row["cert_note"] = CERT_NOTE
        if not supports_hybrid(_openssl_version(self.openssl_bin)):
            row["skipped"] = True
            row["detail"] = "OpenSSL 3.5+ é necessário para o grupo X25519MLKEM768."
            return row
        forced = _s_client(self.openssl_bin, host, port, self.timeout, True)
        parsed = parse_openssl_text(forced + "\n" + _cert_text(self.openssl_bin, forced))
        if not parsed["hybrid"] or not parsed["cert_algorithm"]:
            plain = _s_client(self.openssl_bin, host, port, self.timeout, False)
            extra = parse_openssl_text(plain + "\n" + _cert_text(self.openssl_bin, plain))
            parsed["tls13"] = parsed["tls13"] or extra["tls13"]
            parsed["cert_algorithm"] = parsed["cert_algorithm"] or extra["cert_algorithm"]
            parsed["cert_bits"] = parsed["cert_bits"] if parsed["cert_bits"] is not None else extra["cert_bits"]
            parsed["group"] = parsed["group"] or extra["group"]
            parsed["hybrid"] = parsed["hybrid"] or extra["hybrid"]
        combined = forced
        responded = "TLSv1" in combined or parsed["cert_algorithm"] or "alert" in combined.lower()
        row["probed"] = bool(responded)
        row["tls13"] = parsed["tls13"]
        row["hybrid"] = parsed["hybrid"]
        row["group"] = parsed["group"]
        row["cert_algorithm"] = parsed["cert_algorithm"]
        row["cert_bits"] = parsed["cert_bits"]
        if not responded:
            row["detail"] = "Handshake TLS não completou."
        return row

    def ssh(self, host: str, port: int = 22) -> dict:
        row = blank_host(host, port, "ssh")
        if not shutil.which("ssh"):
            row["skipped"] = True
            row["detail"] = "Cliente ssh ausente."
            return row
        cmd = [
            "ssh", "-vvv", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=5", "-o", "PreferredAuthentications=none",
            "-o", "NumberOfPasswordPrompts=0", "-p", str(port), f"raiox@{host}", "exit",
        ]
        try:
            proc = _run(cmd, self.timeout)
        except (OSError, subprocess.TimeoutExpired):
            row["detail"] = "SSH não respondeu."
            return row
        text = (proc.stderr or b"").decode("utf-8", "replace") + (proc.stdout or b"").decode("utf-8", "replace")
        algorithms = parse_ssh_kex(text)
        row["kex"] = algorithms
        row["post_quantum_kex"] = ssh_offers_pq(algorithms)
        row["probed"] = bool(algorithms) or "remote protocol version" in text.lower()
        if not row["probed"]:
            row["detail"] = "SSH não anunciou KEX."
        return row

    def http_get(self, url: str) -> dict:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                headers = {key.lower(): value for key, value in resp.headers.items()}
                set_cookies = resp.headers.get_all("Set-Cookie") or []
                snippet = resp.read(32768).decode("utf-8", "replace")
                title_m = re.search(r"<title[^>]*>(.*?)</title>", snippet, re.I | re.S)
                title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:140] if title_m else ""
                return {
                    "status_code": resp.status,
                    "final_url": resp.geturl() or url,
                    "headers": headers,
                    "set_cookies": set_cookies,
                    "body_signals": scan_body_markers(snippet),
                    "title": title,
                    "error": "",
                }
        except urllib.error.HTTPError as exc:
            headers = {key.lower(): value for key, value in (exc.headers or {}).items()}
            set_cookies = exc.headers.get_all("Set-Cookie") if exc.headers else []
            return {
                "status_code": exc.code,
                "final_url": exc.geturl() or url,
                "headers": headers,
                "set_cookies": set_cookies or [],
                "body_signals": [],
                "title": "",
                "error": "",
            }
        except Exception:
            return {
                "status_code": None,
                "final_url": "",
                "headers": {},
                "set_cookies": [],
                "body_signals": [],
                "title": "",
                "error": "falha",
            }

    def well_known(self, domain: str) -> dict:
        out = {"security_txt_present": False, "robots_body": ""}
        for key, path in (("sec", "/.well-known/security.txt"), ("rob", "/robots.txt")):
            req = urllib.request.Request(f"https://{domain}{path}", method="GET", headers={"User-Agent": USER_AGENT})
            try:
                with urllib.request.urlopen(req, timeout=4) as resp:
                    body = resp.read(16384).decode("utf-8", "replace")
                    if key == "sec" and resp.status == 200 and ("contact:" in body.lower() or "policy:" in body.lower()):
                        out["security_txt_present"] = True
                    elif key == "rob" and resp.status == 200:
                        out["robots_body"] = body
            except Exception:
                continue
        return out

    def tls_cert_quick(self, host: str, port: int = 443) -> dict:
        from datetime import datetime, timezone

        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert() or {}
        except Exception:
            return {}
        not_after_raw = str(cert.get("notAfter") or "")
        days_remaining = None
        not_after_iso = ""
        if not_after_raw:
            try:
                dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                not_after_iso = dt.isoformat(timespec="seconds")
                days_remaining = (dt - datetime.now(timezone.utc)).days
            except ValueError:
                pass
        issuer = ""
        for rdn in cert.get("issuer") or ():
            for k, v in rdn:
                if k in ("organizationName", "commonName"):
                    issuer = str(v)
                    break
            if issuer:
                break
        return {"not_after": not_after_iso, "days_remaining": days_remaining, "issuer": issuer}

    def starttls(self, host: str, port: int = 25) -> dict:
        empty = {"ok": False, "cert_algorithm": "", "cert_bits": None, "not_after": "", "detail": ""}
        try:
            sock = socket.create_connection((host, port), timeout=self.timeout)
        except OSError:
            empty["detail"] = "MX sem conexão na porta 25."
            return empty
        try:
            sock.settimeout(self.timeout)
            sock.recv(2048)
            sock.sendall(b"EHLO echo-raio-x.local\r\n")
            data = b""
            while len(data) < 16384:
                chunk = sock.recv(2048)
                if not chunk:
                    break
                data += chunk
                if b"STARTTLS" in data.upper() and re.search(br"(?m)^250 ", data):
                    break
            if b"STARTTLS" not in data.upper():
                empty["detail"] = "Servidor não anunciou STARTTLS."
                return empty
            sock.sendall(b"STARTTLS\r\n")
            sock.recv(1024)
            wrapped = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            der = wrapped.getpeercert(True)
            wrapped.close()
            sock = None
        except Exception:
            empty["detail"] = "STARTTLS não completou."
            return empty
        finally:
            if sock is not None:
                sock.close()
        try:
            proc = _run([self.openssl_bin, "x509", "-inform", "DER", "-noout", "-text"], 10, der)
            parsed = parse_openssl_text((proc.stdout or b"").decode("utf-8", "replace"))
        except (OSError, subprocess.TimeoutExpired):
            empty["ok"] = True
            empty["detail"] = "STARTTLS ok, certificado não lido."
            return empty
        return {
            "ok": True,
            "cert_algorithm": parsed["cert_algorithm"],
            "cert_bits": parsed["cert_bits"],
            "not_after": "",
            "detail": "",
        }


class DohResolver:
    """DNS-over-HTTPS para não herdar o proxy fake-IP do Docker Desktop."""

    def __init__(self, transport, timeout: float = 8):
        self.transport = transport
        self.timeout = timeout

    def resolve(self, name: str, rdtype: str) -> list[str]:
        qtype = DOH_TYPES[rdtype]
        url = f"https://cloudflare-dns.com/dns-query?name={quote(name)}&type={qtype}"
        resp = self.transport.request("GET", url, {"accept": "application/dns-json"}, None, self.timeout)
        if resp.status != 200:
            return []
        try:
            data = json.loads(resp.body.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            return []
        found = []
        for answer in data.get("Answer") or []:
            if str(answer.get("type")) != qtype:
                continue
            raw = str(answer.get("data") or "")
            if rdtype == "TXT":
                parts = re.findall(r'"([^"]*)"', raw)
                raw = "".join(parts) if parts else raw.strip('"')
            elif rdtype == "MX":
                raw = raw.split()[-1].rstrip(".") if raw.split() else ""
            else:
                raw = raw.rstrip(".")
            if raw:
                found.append(raw)
        return found
