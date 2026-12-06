"""Indicador pós-quântico e leitura da saída do OpenSSL / OpenSSH.

O grupo híbrido X25519MLKEM768 é o code point IANA 0x11EC (4588). Ele só existe
no cliente OpenSSL 3.5 ou mais novo. A assinatura do certificado não entra na conta.
"""
from __future__ import annotations

import re

HYBRID_GROUP = "X25519MLKEM768"
HYBRID_CODE = "0x11EC"
CERT_NOTE = "Informativo: a assinatura e o tamanho da chave não mitigam colher-agora-decifrar-depois."
PQ_SSH = ("mlkem768x25519-sha256", "sntrup761x25519-sha512")

_HYBRID = re.compile(r"Negotiated TLS1\.3 group:\s*X25519MLKEM768\b", re.I)
_GROUP = re.compile(r"Negotiated TLS1\.3 group:\s*(\S+)", re.I)
_TLS13 = re.compile(r"TLSv1\.3", re.I)
_ALG = re.compile(r"Public Key Algorithm:\s*([A-Za-z0-9-]+)")
_BITS = re.compile(r"Public-Key:\s*\((\d+)\s+bit\)", re.I)
_PKEY = re.compile(r"PKEY:\s*([A-Za-z0-9-]+)(?:,\s*(\d+)\s*\(bit\))?", re.I)
_ALG_NAMES = {
    "rsaencryption": "RSA",
    "id-ecpublickey": "EC",
    "ecpublickey": "EC",
    "ed25519": "Ed25519",
    "ed448": "Ed448",
}
_OPENSSL_VER = re.compile(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)")


def parse_openssl_version(text: str) -> tuple[int, int, int]:
    match = _OPENSSL_VER.search(text or "")
    if not match:
        return (0, 0, 0)
    return tuple(int(part) for part in match.groups())


def supports_hybrid(version: tuple[int, int, int]) -> bool:
    return version >= (3, 5, 0)


def parse_openssl_text(text: str) -> dict:
    group_match = _GROUP.search(text or "")
    group = group_match.group(1).rstrip(",") if group_match else ""
    if group.lower() in {"<null>", "(none)", "none"}:
        group = ""
    alg_match = _ALG.search(text or "")
    algorithm = alg_match.group(1) if alg_match else ""
    bits_match = _BITS.search(text or "")
    bits = int(bits_match.group(1)) if bits_match else None
    if not algorithm or bits is None:
        pkey = _PKEY.search(text or "")
        if pkey:
            algorithm = algorithm or pkey.group(1)
            if bits is None and pkey.group(2):
                bits = int(pkey.group(2))
    algorithm = _ALG_NAMES.get(algorithm.lower(), algorithm)
    return {
        "hybrid": bool(_HYBRID.search(text or "")),
        "group": group,
        "tls13": bool(_TLS13.search(text or "")),
        "cert_algorithm": algorithm,
        "cert_bits": bits,
    }


def parse_ssh_kex(text: str) -> list[str]:
    lines = (text or "").splitlines()
    for index, line in enumerate(lines):
        if "peer server KEXINIT" not in line:
            continue
        for follow in lines[index + 1 : index + 8]:
            if "KEX algorithms:" not in follow:
                continue
            payload = follow.split(":", 1)[1]
            return [item.strip() for item in payload.split(",") if item.strip()]
    return []


def is_pq_kex(name: str) -> bool:
    base = name.split("@", 1)[0].lower()
    return base.startswith(PQ_SSH)


def ssh_offers_pq(algorithms: list[str]) -> bool:
    return any(is_pq_kex(name) for name in algorithms)


def host_is_ready(host: dict) -> bool | None:
    if not host.get("probed"):
        return None
    if host.get("kind") == "tls":
        return bool(host.get("hybrid"))
    if host.get("kind") == "ssh":
        return bool(host.get("post_quantum_kex"))
    return None


def indicator_for(hosts: list[dict]) -> str:
    flags = [flag for flag in (host_is_ready(host) for host in hosts) if flag is not None]
    if not flags:
        return "not_ready"
    if all(flags):
        return "ready"
    if any(flags):
        return "partial"
    return "not_ready"


def blank_host(host: str, port: int, kind: str) -> dict:
    return {
        "host": host,
        "port": port,
        "kind": kind,
        "probed": False,
        "skipped": False,
        "tls13": False,
        "hybrid": False,
        "group": "",
        "cert_algorithm": "",
        "cert_bits": None,
        "cert_note": CERT_NOTE if kind == "tls" else "",
        "kex": [],
        "post_quantum_kex": False,
        "detail": "",
    }
