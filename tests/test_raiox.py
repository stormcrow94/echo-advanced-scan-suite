#!/usr/bin/env python3
"""Testes herméticos do Raio-X. Não chama DeHashed, internet.nl, AbuseIPDB nem DNS real."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "report"))

import intel  # noqa: E402
import raiox  # noqa: E402

SECRET = "SuperSecret123"
RAW_EMAIL = "ceo@example.com"


class Handler(BaseHTTPRequestHandler):
    calls = 0
    mode = "ok"

    def log_message(self, fmt, *args):
        return

    def _read(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_POST(self):
        Handler.calls += 1
        body = self._read()
        if self.path.endswith("/v2/search"):
            if self.headers.get("Dehashed-Api-Key") != "teste-local":
                self.send_response(401)
                self.end_headers()
                return
            if Handler.mode == "429":
                self.send_response(429)
                self.end_headers()
                return
            payload = json.loads(body.decode())
            if payload.get("query") != "domain:example.com" or payload.get("page") != 1:
                self.send_response(400)
                self.end_headers()
                return
            data = {
                "total": 2,
                "balance": 39,
                "entries": [
                    {"email": RAW_EMAIL, "username": "ceo", "password": SECRET, "hashed_password": "abc",
                     "database_name": "BaseAntiga", "obtained_at": "2020-01-02"},
                    {"email": "ana@example.com", "password": SECRET, "database_name": "BaseNova",
                     "obtained_at": "2024-05-01"},
                ],
            }
            raw = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self):
        Handler.calls += 1
        path = self.path.split("?", 1)[0]
        if path.endswith("/8.8.8.8"):
            data = {"ip": "8.8.8.8", "ports": [443], "vulns": ["CVE-2024-0001"], "cpes": [], "hostnames": []}
        elif path.startswith("/analyze"):
            data = {"status": "READY", "endpoints": [{"grade": "A"}]}
        elif "/domain/" in path:
            data = {"events": [{"eventAction": "expiration", "eventDate": "2027-01-15T00:00:00Z"}]}
        elif self.headers.get("Key") != "teste-abuse":
            self.send_response(401)
            self.end_headers()
            return
        else:
            data = {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 15, "totalReports": 2}}
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class IntelTests(unittest.TestCase):
    def setUp(self):
        self._saved = os.environ.get("DEHASHED_API_KEY")
        os.environ.pop("DEHASHED_API_KEY", None)
        os.environ.pop("ABUSEIPDB_API_KEY", None)
        os.environ.pop("ECHO_DNS_MODE", None)
        Handler.calls = 0
        Handler.mode = "ok"

    def tearDown(self):
        if self._saved is None:
            os.environ.pop("DEHASHED_API_KEY", None)
        else:
            os.environ["DEHASHED_API_KEY"] = self._saved

    def test_skip_without_key(self):
        result = intel.dehashed_lookup("example.com", None)
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(result["credits_used"], 0)
        self.assertNotIn(SECRET, json.dumps(result))

    def test_dehashed_masks_and_caches(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        os.environ["DEHASHED_API_KEY"] = "teste-local"
        os.environ["DEHASHED_API_URL"] = f"http://127.0.0.1:{port}/v2/search"
        cache = Path(self.id().replace(".", "_"))
        cache = Path(os.environ.get("TMPDIR", "/tmp")) / "echo-raiox-cache" / self.id()
        if cache.exists():
            for child in cache.glob("*"):
                child.unlink()
        cache.mkdir(parents=True, exist_ok=True)
        first = intel.dehashed_lookup("example.com", cache)
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first["total"], 2)
        self.assertEqual(first["credits_used"], 1)
        blob = json.dumps(first)
        self.assertNotIn(SECRET, blob)
        self.assertNotIn(RAW_EMAIL, blob)
        self.assertIn("c***@example.com", blob)
        self.assertNotIn("balance", blob)
        self.assertTrue(any(e["possible_vip"] for e in first["entries"]))
        recent, basis = raiox.recent_leaks(first["entries"])
        self.assertEqual(basis, "obtained_at")
        self.assertEqual(recent[0]["database_name"], "BaseNova")
        second = intel.dehashed_lookup("example.com", cache)
        self.assertEqual(second["credits_used"], 0)
        self.assertTrue(second["cached"])
        self.assertEqual(Handler.calls, 1)
        cached_blob = "".join(p.read_text() for p in cache.glob("*.json"))
        self.assertNotIn(SECRET, cached_blob)

    def test_dehashed_429(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        Handler.mode = "429"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        os.environ["DEHASHED_API_KEY"] = "teste-local"
        os.environ["DEHASHED_API_URL"] = f"http://127.0.0.1:{server.server_address[1]}/v2/search"
        result = intel.dehashed_lookup("example.com", None)
        self.assertEqual(result["status"], "failed")
        self.assertIn("429", result["detail"])
        self.assertNotIn("teste-local", result["detail"])

    def test_abuse_optional(self):
        skipped = intel.abuseipdb_lookup(["192.0.2.10"], None)
        self.assertEqual(skipped["status"], "skipped")
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        os.environ["ABUSEIPDB_API_KEY"] = "teste-abuse"
        os.environ["ABUSEIPDB_API_URL"] = f"http://127.0.0.1:{server.server_address[1]}/check"
        result = intel.abuseipdb_lookup(["8.8.8.8", "10.0.0.1"], None)
        self.assertEqual(result["checked"], 1)
        self.assertEqual(result["reported"], 1)
        self.assertNotIn("teste-abuse", json.dumps(result))

    def test_email_and_reputation_from_fixture(self):
        records = [
            {"name": "example.com", "type": "A", "value": "192.0.2.10"},
            {"name": "example.com", "type": "TXT", "value": "v=spf1 -all"},
            {"name": "example.com", "type": "MX", "value": "mail.example.com"},
            {"name": "_dmarc.example.com", "type": "TXT", "value": "v=DMARC1; p=reject"},
            {"name": "selector1._domainkey.example.com", "type": "TXT", "value": "v=DKIM1; k=rsa; p=abc"},
        ]
        email = intel.analyze_email("example.com", records, {"192.0.2.10": ["zen.spamhaus.org"]})
        self.assertTrue(email["spf"]["present"])
        self.assertTrue(email["dmarc"]["present"])
        self.assertIn("selector1", email["dkim"]["selectors"])
        self.assertEqual(email["dnsbl"][0]["zones"], ["zen.spamhaus.org"])
        os.environ["REPUTATION_PROVIDER"] = "builtin"
        rep = intel.reputation_report("example.com", records)
        self.assertEqual(rep["status"], "ok")
        self.assertTrue(all(p["status"] == "skipped" for p in rep["providers"]))
        os.environ.pop("REPUTATION_PROVIDER", None)
        self.assertEqual(intel.safebrowsing_lookup("example.com")["status"], "skipped")
        self.assertEqual(intel.urlhaus_lookup("example.com")["status"], "skipped")
        self.assertEqual(intel.virustotal_lookup("example.com")["status"], "skipped")

    def test_passive_sources_mocked(self):
        email = intel.analyze_email("example.com", [
            {"name": "example.com", "type": "TXT", "value": "v=spf1 " + " ".join(f"include:a{i}.example.net" for i in range(11))},
            {"name": "_dmarc.example.com", "type": "TXT", "value": "v=DMARC1; p=none"},
            {"name": "_mta-sts.example.com", "type": "TXT", "value": "v=STSv1; id=1"},
            {"name": "example.com", "type": "CAA", "value": "0 issue letsencrypt.org"},
            {"name": "example.com", "type": "DS", "value": "123 8 2 AB"},
        ])
        self.assertTrue(email["spf"]["too_many_lookups"])
        self.assertEqual(email["dmarc"]["policy"], "none")
        self.assertTrue(email["mta_sts"]["present"])
        self.assertFalse(email["bimi"]["present"])
        self.assertTrue(email["dnssec"]["present"])
        self.assertTrue(email["caa"]["present"])
        headers = intel.assess_headers({"Strict-Transport-Security": "max-age=10", "X-Frame-Options": "DENY"})
        self.assertIn("strict-transport-security", headers["present"])
        self.assertIn("content-security-policy", headers["missing"])
        cands = intel.typo_candidates("example.com")
        self.assertTrue(cands)
        looked = intel.typosquat_lookup("example.com", {cands[0]: ["192.0.2.9"]})
        self.assertEqual(looked["status"], "ok")
        self.assertEqual(looked["hits"][0]["ips"], ["192.0.2.9"])
        os.environ.pop("ECHO_DNS_MODE", None)
        self.assertEqual(intel.typosquat_lookup("example.com")["status"], "skipped")

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        os.environ["SHODAN_INTERNETDB_URL"] = base
        db = intel.internetdb_lookup(["8.8.8.8", "192.0.2.10"])
        self.assertEqual(db["results"][0]["vulns"], ["CVE-2024-0001"])
        os.environ["SSLLABS_API_URL"] = base + "/analyze"
        labs = intel.ssllabs_lookup("example.com")
        self.assertEqual(labs["grades"], ["A"])
        os.environ["RDAP_API_URL"] = base + "/domain"
        rdap = intel.rdap_lookup("example.com")
        self.assertTrue(str(rdap.get("expires", "")).startswith("2027"))
        for var in ("SHODAN_INTERNETDB_URL", "SSLLABS_API_URL", "RDAP_API_URL"):
            os.environ.pop(var, None)

    def test_private_ip_not_sent(self):
        ips = intel._public_ips(None)
        self.assertEqual(ips, [])


class RaioXTests(unittest.TestCase):
    def test_top_three_by_severity_and_impact(self):
        findings = [
            {"id": "info-1", "severity": "info", "name": "banner", "tags": []},
            {"id": "low-1", "severity": "low", "name": "cookie", "tags": []},
            {"id": "high-mis", "severity": "high", "name": "header", "tags": ["misconfig"]},
            {"id": "high-take", "severity": "high", "name": "takeover", "tags": ["takeover"]},
            {"id": "critical-1", "severity": "critical", "name": "rce", "tags": ["cve"]},
        ]
        visible, hidden = raiox.choose_visible(findings, "initial")
        self.assertEqual(hidden, 2)
        self.assertEqual([f["id"] for f in visible], ["critical-1", "high-take", "high-mis"])
        demo_visible, demo_hidden = raiox.choose_visible(findings, "demo")
        self.assertEqual(demo_visible, [])
        self.assertEqual(demo_hidden, 5)
        full_visible, full_hidden = raiox.choose_visible(findings, "full")
        self.assertEqual(full_hidden, 0)
        self.assertEqual(len(full_visible), 5)

    def test_next_steps_and_highlights(self):
        scan = Path(os.environ.get("TMPDIR", "/tmp")) / "echo-raiox-scan"
        if scan.exists():
            for path in scan.rglob("*"):
                if path.is_file():
                    path.unlink()
        (scan / "intel").mkdir(parents=True, exist_ok=True)
        (scan / "subdomains.txt").write_text("a.example.com\nexample.com\n")
        (scan / "hosts").mkdir(exist_ok=True)
        (scan / "hosts" / "resolved.txt").write_text("example.com\n")
        (scan / "hosts" / "ports.txt").write_text("example.com:443\n")
        (scan / "hosts" / "alive.txt").write_text("https://example.com\n")
        (scan / "status.json").write_text(json.dumps({"domain": "example.com", "status": "running"}))
        (scan / "intel" / "dehashed.json").write_text(json.dumps({
            "status": "ok", "total": 2, "entries": [
                {"email_masked": "c***@example.com", "database_name": "BaseNova", "obtained_at": "2024-05-01",
                 "password_masked": intel.PASSWORD_MARK},
            ],
        }))
        highlights = raiox.build_highlights(scan)
        self.assertEqual(highlights["subdomains"], 2)
        self.assertEqual(highlights["leaked_credentials"], 2)
        self.assertNotIn(SECRET, json.dumps(highlights))
        ids = {step["id"] for step in highlights["next_steps"]}
        self.assertIn("soc", ids)
        self.assertTrue(highlights["contacts"])
        raiox.refresh(scan)
        self.assertTrue((scan / "highlights.json").is_file())

    def test_demo_dry_run_lists_modules(self):
        env = os.environ.copy()
        env.pop("MAX_SCAN_MINUTES", None)
        out = subprocess.check_output(
            ["bash", str(ROOT / "recon.sh"), "-d", "example.com", "-p", "demo", "--dry-run", "--no-banner"],
            text=True, cwd=ROOT, env=env,
        )
        for token in ("demo", "dehashed", "reputation", "abuseipdb", "internetdb", "typosquat", "headers", "4 min"):
            self.assertIn(token, out)
        self.assertNotIn("ssllabs", out)
        presale = subprocess.check_output(
            ["bash", str(ROOT / "recon.sh"), "-d", "example.com", "-p", "presale", "--dry-run", "--no-banner"],
            text=True, cwd=ROOT, env=env,
        )
        self.assertIn("ssllabs", presale)
        self.assertIn("25 min", presale)


if __name__ == "__main__":
    unittest.main()
