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
from raiox.collect import _rows_to_domains, collect_internetdb, collect_pqc, pqc_targets_from_scan  # noqa: E402
from raiox.http import USER_AGENT, Response, UrllibTransport  # noqa: E402
from raiox.io import DomainCache  # noqa: E402
from raiox.phases import _preview, load_catalog  # noqa: E402
from raiox.pqc import blank_host, parse_openssl_text  # noqa: E402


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

    def test_pqc_targets_filter_http_and_reprobe_incomplete_cache(self):
        tmp = Path(self._tmpdir())
        (tmp / "hosts").mkdir(parents=True)
        (tmp / "hosts" / "alive.txt").write_text(
            "http://plain.example.com\nhttp://plain.example.com:8080\nhttps://app.example.com:8443\n",
            encoding="utf-8",
        )
        (tmp / "hosts" / "ports.txt").write_text("", encoding="utf-8")
        targets = pqc_targets_from_scan(tmp, "example.com", limit=5)
        self.assertEqual(
            targets,
            [{"host": "example.com", "port": 443, "kind": "tls"}, {"host": "app.example.com", "port": 8443, "kind": "tls"}],
        )

        cache = DomainCache(tmp / "cache", "example.com", 24, raiox_helpers.clock)
        stale = blank_host("example.com", 443, "tls")
        stale.update({"probed": True, "tls13": True, "hybrid": True, "group": "X25519MLKEM768"})
        cache.put("pqc-tls-example.com-443", stale)
        probes = raiox_helpers.FakeProbes(hybrid=True)
        status, extra = collect_pqc(
            [{"host": "example.com", "port": 443, "kind": "tls"}],
            probes,
            load_catalog()["post_quantum"],
            cache,
        )
        self.assertEqual(status, "ok")
        self.assertEqual(probes.tls_calls, [("example.com", 443)])
        self.assertEqual(extra["post_quantum"]["hosts"][0]["cert_algorithm"], "RSA")

    def test_pqc_null_group_dnstwist_servfail_and_preview_fallback(self):
        parsed = parse_openssl_text("Protocol version: TLSv1.3\nNegotiated TLS1.3 group: <NULL>\n")
        self.assertEqual(parsed["group"], "")

        domains = _rows_to_domains("example.com", [
            {"domain": "examp1e.com", "dns_a": ["!ServFail"], "fuzzer": "homoglyph"},
            {"domain": "examp1e2.com", "dns_a": ["!ServFail", "192.0.2.10"], "fuzzer": "homoglyph"},
        ])
        self.assertEqual(domains, [{"domain": "examp1e2.com", "dns_a": ["192.0.2.10"], "fuzzer": "homoglyph"}])

        prev = _preview([
            {"id": "aspx-debug-mode", "source": "nuclei", "severity": "medium", "name": "ASP.NET Debugging Enabled",
             "target": "https://portal.example.com/Foobar-debug.aspx", "description": "", "remediation": "", "evidence": []},
        ])
        self.assertEqual(len(prev["visible"]), 1)
        self.assertEqual(prev["hidden_count"], 0)
        self.assertTrue(prev["visible"][0]["description"])
        self.assertTrue(prev["visible"][0]["remediation"])
        self.assertEqual(prev["visible"][0]["evidence"], ["https://portal.example.com/Foobar-debug.aspx"])

    def _tmpdir(self):
        import tempfile
        path = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(path, ignore_errors=True))
        return path


if __name__ == "__main__":
    unittest.main()
