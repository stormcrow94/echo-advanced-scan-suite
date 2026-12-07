#!/usr/bin/env python3
"""Fase B: schema, três achados, SPF acima de 10 lookups e senha mascarada."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import raiox_helpers  # noqa: E402
from echo_report import build_model  # noqa: E402
from raiox.collect import dnstwist_argv
from raiox.io import DomainCache
from raiox.phases import Ctx, load_catalog, publisher_for, run_phase_b

ROOT = Path(__file__).resolve().parents[1]


class PhaseBTest(unittest.TestCase):
    def test_initial_report_matches_schema(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        subprocess.check_call([sys.executable, str(ROOT / "tests" / "make_fixture.py"), str(tmp)], stdout=subprocess.DEVNULL)
        scan = tmp / "recon-example.com-2026-11-25-120000"
        routes, includes = raiox_helpers.phase_b_routes()
        transport = raiox_helpers.MapTransport(routes)
        probes = raiox_helpers.FakeProbes()
        runner_calls = []

        def runner(domain):
            runner_calls.append(domain)
            return "missing", None

        def tls_runner(domain):
            return "ok", {
                "host": domain,
                "port": "443",
                "tls_version": "tls13",
                "version-enum": ["TLS1.2", "TLS1.3"],
                "cipher-enum": ["TLS_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256"],
            }

        ctx = Ctx(
            domain="example.com",
            scan_dir=scan,
            cache=DomainCache(tmp / "cache", "example.com", ttl_hours=24, clock=raiox_helpers.clock),
            transport=transport,
            resolver=raiox_helpers.MapResolver(raiox_helpers.mail_table(includes)),
            probes=probes,
            catalog=load_catalog(),
            publisher=publisher_for(scan, "b", clock=raiox_helpers.clock),
            keys={"dehashed": raiox_helpers.SECRET_KEY},
            profile="standard",
            clock=raiox_helpers.clock,
            lookalike_runner=runner,
            tls_runner=tls_runner,
        )
        doc = run_phase_b(ctx)
        raiox_helpers.validate(doc, "raio-x-fase-b-1.0.schema.json")
        model = build_model(scan, "pt-BR", None, None, None)
        self.assertEqual(doc["summary"]["findings_total"], model["summary"]["findings_total"])
        self.assertEqual(doc["summary_table"][0]["value"], model["summary"]["subdomains"])
        visible = doc["findings_preview"]["visible"]
        self.assertEqual(len(visible), 3)
        for finding in visible:
            self.assertTrue(finding["description"])
            self.assertTrue(finding["remediation"])
            self.assertTrue(finding["evidence"])
        hidden = doc["findings_preview"]["hidden_count"]
        self.assertEqual(hidden, doc["summary"]["findings_total"] - 3)
        self.assertEqual(doc["findings_preview"]["hidden_label"], f"+{hidden} achados ocultos")
        self.assertGreater(doc["email"]["spf"]["lookup_count"], 10)
        self.assertTrue(doc["email"]["spf"]["exceeds_ten"])
        self.assertTrue(doc["email"]["dmarc"]["policy_none"])
        self.assertTrue(doc["email"]["dmarc"]["has_rua"])
        self.assertEqual(doc["email"]["mta_sts"]["policy_mode"], "enforce")
        self.assertEqual(doc["email"]["rdap"]["expiration"], "2027-11-25T00:00:00Z")
        self.assertTrue(doc["email"]["starttls"][0]["ok"])
        self.assertEqual(doc["ssl_diagnosis"]["assessment"]["grade"], "A+")
        self.assertEqual(doc["ssl_diagnosis"]["assessment"]["engine"], "local-tlsx")
        self.assertIn("TLS 1.3", doc["ssl_diagnosis"]["assessment"]["protocols"])
        self.assertNotIn("ssllabs", " ".join(transport.urls()))
        recent = doc["credentials"]["recent"]
        self.assertEqual([item["database_name"] for item in recent], ["ALIEN TXTBASE", "Adobe", "Mystery Dump"])
        self.assertEqual(recent[0]["breach_date"], "2024-05-01")
        self.assertEqual(recent[0]["date_kind"], "publication")
        self.assertEqual(recent[0]["date_source"], "dehashed")
        self.assertIn("divulgação", recent[0]["description"])
        self.assertEqual(recent[1]["date_kind"], "breach")
        self.assertEqual(recent[1]["breach_date"], "2013-10-04")
        self.assertIsNone(recent[2]["breach_date"])
        self.assertEqual(recent[2]["date_source"], "unknown")
        self.assertEqual(recent[2]["description"], "Data desconhecida.")
        for leak in recent:
            self.assertRegex(leak["password_masked"], r"^$|^\*+$|^[^*]\*+[^*]$")
        self.assertEqual(doc["lookalikes"]["engine"], "builtin")
        self.assertIn("exampl3.com", {item["domain"] for item in doc["lookalikes"]["domains"]})
        self.assertNotIn("crt.sh", " ".join(transport.urls()))
        self.assertNotIn("internetdb", " ".join(transport.urls()))
        raiox_helpers.assert_no_secrets(json.dumps(doc))
        self.assertEqual(dnstwist_argv("dnstwist", "example.com"),
                         ["dnstwist", "--registered", "--format", "json", "example.com"])
        self.assertFalse(re.search(r"ssdeep|phash|http", " ".join(dnstwist_argv("dnstwist", "example.com"))))
        self.assertEqual(runner_calls, ["example.com"])
        # guarda o contexto para a fase C reaproveitar o mesmo cache
        self.cache_dir = tmp
        self.shared = {
            "tmp": tmp,
            "scan": scan,
            "transport": transport,
            "probes": probes,
            "runner_calls": runner_calls,
            "runner": runner,
            "includes": includes,
        }


if __name__ == "__main__":
    unittest.main()
