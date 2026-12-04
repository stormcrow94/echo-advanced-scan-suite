#!/usr/bin/env python3
"""User-Agent do transporte, detalhe do 403 do InternetDB e certificado preenchido."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "report"))

import raiox_helpers  # noqa: E402
from raiox.collect import collect_internetdb  # noqa: E402
from raiox.http import USER_AGENT, Response, UrllibTransport  # noqa: E402
from raiox.io import DomainCache  # noqa: E402
from raiox.pqc import parse_openssl_text  # noqa: E402


class HeaderTransport:
    """Imita o Cloudflare: 403 se o cliente for o urllib sem User-Agent."""

    def __init__(self):
        self.calls = []

    def request(self, method, url, headers=None, body=None, timeout=30):
        sent = dict(headers or {})
        self.calls.append(sent)
        agent = sent.get("User-Agent", "")
        if "ECHO-RaioX" not in agent:
            return Response(403, b"error code: 1010")
        return Response(200, json.dumps({
            "ports": [443], "vulns": ["CVE-2024-0001"], "hostnames": ["example.com"], "tags": [],
        }).encode())


class HttpAndCertTest(unittest.TestCase):
    def test_urllib_transport_sends_user_agent(self):
        captured = {}

        class FakeResp:
            status = 200

            def read(self):
                return b"{}"

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        def urlopen(req, timeout=0):
            captured["ua"] = req.get_header("User-agent")
            return FakeResp()

        with mock.patch("urllib.request.urlopen", urlopen):
            UrllibTransport().request("GET", "https://internetdb.shodan.io/192.0.2.10", {"Accept": "application/json"}, None, 5)
        self.assertEqual(captured["ua"], USER_AGENT)

    def test_internetdb_403_without_user_agent_keeps_http_detail(self):
        tmp = Path(self._tmpdir())
        transport = HeaderTransport()
        bare = type("Bare", (), {})()

        def bare_request(method, url, headers=None, body=None, timeout=30):
            return transport.request(method, url, headers, body, timeout)

        bare.request = bare_request
        status, extra = collect_internetdb(
            ["192.0.2.10"], bare, DomainCache(tmp, "example.com", 24, raiox_helpers.clock), limit=5,
        )
        self.assertEqual(status, "failed")
        self.assertEqual(extra["internetdb"][0]["http_status"], 403)
        self.assertIn("HTTP 403", extra["internetdb"][0]["detail"])
        self.assertIn("1010", extra["internetdb_detail"])
        self.assertNotIn("User-Agent", transport.calls[0])

        wrapped = UrllibTransport()

        def wrapped_request(method, url, headers=None, body=None, timeout=30):
            from raiox.http import with_user_agent
            return transport.request(method, url, with_user_agent(headers), body, timeout)

        wrapped.request = wrapped_request
        status_ok, extra_ok = collect_internetdb(
            ["192.0.2.11"], wrapped, DomainCache(tmp / "b", "example.com", 24, raiox_helpers.clock), limit=5,
        )
        self.assertEqual(status_ok, "ok")
        self.assertEqual(extra_ok["internetdb"][0]["vulns"], ["CVE-2024-0001"])
        self.assertIn("ECHO-RaioX", transport.calls[-1]["User-Agent"])

    def test_certificate_fields_are_filled_from_x509_text(self):
        transcript = "Protocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\n"
        cert = "Public Key Algorithm: rsaEncryption\nPublic-Key: (2048 bit)\n"
        parsed = parse_openssl_text(transcript + "\n" + cert)
        self.assertEqual(parsed["cert_algorithm"], "RSA")
        self.assertEqual(parsed["cert_bits"], 2048)
        self.assertTrue(parsed["hybrid"])
        ec = parse_openssl_text("PKEY: id-ecPublicKey, 256 (bit)\nProtocol version: TLSv1.3\n")
        self.assertEqual(ec["cert_algorithm"], "EC")
        self.assertEqual(ec["cert_bits"], 256)

    def _tmpdir(self):
        import tempfile
        path = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(path, ignore_errors=True))
        return path


if __name__ == "__main__":
    unittest.main()
