"""Apoio dos testes do Raio-X. Nenhum teste fala com a rede."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "report"))

from raiox.http import Response  # noqa: E402

FIXED = datetime(2026, 12, 4, 19, 45, tzinfo=timezone(timedelta(hours=-3)))
SECRET_KEY = "TEST-KEY-DO-NOT-LEAK"
RAW_PASSWORD = "segredo123"
RAW_HASH = "HASH-SECRETO-NAO-VAZAR"


def clock():
    return FIXED


def validate(doc: dict, schema_name: str) -> None:
    import jsonschema

    schema = json.loads((ROOT / "docs" / "schemas" / schema_name).read_text(encoding="utf-8"))
    jsonschema.Draft7Validator(schema).validate(doc)


def assert_no_secrets(blob: str) -> None:
    for secret in (SECRET_KEY, RAW_PASSWORD, RAW_HASH, "outrasenha", "semdata99", "MENCAO-NAO-GRAVAR"):
        if secret in blob:
            raise AssertionError(f"segredo vazou no documento: {secret}")


class MapTransport:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def request(self, method, url, headers=None, body=None, timeout=30):
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {}), "body": body})
        raw_body = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else (body or "")
        for spec in self.routes:
            if spec["method"] != method or spec["match"] not in url:
                continue
            needle = spec.get("body_has")
            if needle and needle not in raw_body:
                continue
            payload = spec["body"]
            raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            return Response(spec["status"], raw)
        return Response(404, b"{}")

    def urls(self):
        return [call["url"] for call in self.calls]


class MapResolver:
    def __init__(self, table):
        self.table = table
        self.calls = []

    def resolve(self, name, rdtype):
        cleaned = name.rstrip(".").lower()
        self.calls.append((cleaned, rdtype))
        return list(self.table.get((cleaned, rdtype), []))


class FakeProbes:
    def __init__(self, hybrid=False, pq_ssh=False):
        self.hybrid = hybrid
        self.pq_ssh = pq_ssh
        self.tls_calls = []
        self.ssh_calls = []
        self.http_calls = []
        self.starttls_calls = []

    def tls(self, host, port=443):
        self.tls_calls.append((host, port))
        return {
            "probed": True,
            "skipped": False,
            "tls13": True,
            "hybrid": self.hybrid,
            "group": "X25519MLKEM768" if self.hybrid else "X25519",
            "cert_algorithm": "RSA",
            "cert_bits": 2048,
            "kex": [],
            "post_quantum_kex": False,
            "detail": "",
        }

    def ssh(self, host, port=22):
        self.ssh_calls.append((host, port))
        kex = ["mlkem768x25519-sha256"] if self.pq_ssh else ["curve25519-sha256"]
        return {
            "probed": True,
            "skipped": False,
            "kex": kex,
            "post_quantum_kex": self.pq_ssh,
            "detail": "",
        }

    def http_get(self, url):
        self.http_calls.append(url)
        return {
            "status_code": 200,
            "headers": {"strict-transport-security": "max-age=31536000"},
            "error": "",
        }

    def starttls(self, host, port=25):
        self.starttls_calls.append((host, port))
        return {
            "ok": True,
            "cert_algorithm": "RSA",
            "cert_bits": 2048,
            "not_after": "2027-01-01T00:00:00Z",
            "detail": "",
        }


def dehashed_email_payload():
    return {
        "balance": 8,
        "total": 3,
        "entries": [
            {
                "id": "30",
                "email": ["ceo@example.com"],
                "password": [RAW_PASSWORD],
                "hashed_password": [RAW_HASH],
                "database_name": "Adobe",
            },
            {
                "id": "20",
                "email": ["user@example.com"],
                "password": ["outrasenha"],
                "database_name": "ALIEN TXTBASE",
            },
            {
                "id": "10",
                "email": ["guest@example.com"],
                "password": ["semdata99"],
                "database_name": "Mystery Dump",
            },
        ],
    }


def dehashed_mentions_payload():
    return {
        "balance": 6,
        "total": 17999,
        "entries": [
            {
                "id": "1",
                "email": ["someone@gmail.com"],
                "password": ["MENCAO-NAO-GRAVAR"],
                "database_name": "combolist",
            },
        ],
    }


def dehashed_routes():
    return [
        {"method": "POST", "match": "api.dehashed.com", "body_has": "email:", "status": 200,
         "body": dehashed_email_payload()},
        {"method": "POST", "match": "api.dehashed.com", "body_has": "domain:", "status": 200,
         "body": dehashed_mentions_payload()},
    ]


def catalog_routes():
    return [
        {"method": "GET", "match": "api.dehashed.com/data-wells", "status": 200, "body": {
            "next_page": False,
            "total": 2,
            "data_wells": [
                {"name": "Adobe", "date": "2013-10-04", "description": "Vazamento da Adobe.", "records": 1},
                {"name": "ALIEN TXTBASE", "date": "2024-05-01",
                 "description": "Combolist compilation of stealer logs.", "records": 10},
            ],
        }},
        {"method": "GET", "match": "haveibeenpwned.com/api/v3/breaches", "status": 200, "body": [
            {"Name": "Other", "Title": "Other Breach", "BreachDate": "2020-01-01", "Description": "Outro."},
        ]},
    ]


def phase_a_routes():
    return [
        {"method": "GET", "match": "crt.sh", "status": 200, "body": [
            {"name_value": "www.example.com\nexample.com"},
        ]},
        {"method": "GET", "match": "internetdb.shodan.io/192.0.2.10", "status": 200, "body": {
            "ip": "192.0.2.10", "ports": [443, 80], "vulns": ["CVE-2024-0001"], "hostnames": ["example.com"], "tags": [],
        }},
        {"method": "GET", "match": "internetdb.shodan.io/192.0.2.11", "status": 404, "body": {}},
        *dehashed_routes(),
    ]


def phase_a_resolver():
    return MapResolver({
        ("example.com", "A"): ["192.0.2.10"],
        ("www.example.com", "A"): ["192.0.2.11"],
        ("example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"],
    })


def phase_b_routes():
    includes = " ".join(f"include:s{i}.example.net" for i in range(11))
    return [
        *dehashed_routes(),
        *catalog_routes(),
        {"method": "GET", "match": "api.ssllabs.com", "status": 200, "body": {
            "status": "READY",
            "endpoints": [{"grade": "A", "details": {"key": {"alg": "RSA", "size": 2048}}}],
        }},
        {"method": "GET", "match": "rdap.org", "status": 200, "body": {
            "events": [{"eventAction": "expiration", "eventDate": "2027-11-25T00:00:00Z"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}],
        }},
        {"method": "GET", "match": "mta-sts.example.com", "status": 200,
         "body": b"version: STSv1\nmode: enforce\nmax_age: 86400\n"},
    ], includes


def mail_table(includes: str):
    table = {
        ("example.com", "TXT"): [f"v=spf1 {includes} -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"],
        ("google._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=AAAA"],
        ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=20260101"],
        ("_smtp._tls.example.com", "TXT"): ["v=TLSRPTv1; rua=mailto:tlsrpt@example.com"],
        ("default._bimi.example.com", "TXT"): ["v=BIMI1; l=https://example.com/bimi.svg"],
        ("example.com", "MX"): ["mail.example.com"],
        ("example.com", "DS"): ["123 13 2 ABCDEF"],
        ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
        ("example.com", "A"): ["192.0.2.10"],
        ("exampl3.com", "A"): ["192.0.2.55"],
    }
    for index in range(11):
        table[(f"s{index}.example.net", "TXT")] = ["v=spf1 -all"]
    return table
