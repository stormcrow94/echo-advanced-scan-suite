#!/usr/bin/env python3
"""Fase C: export do LUCID e reaproveitamento do cache do DeHashed."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import raiox_helpers  # noqa: E402
from raiox.io import DomainCache
from raiox.phases import Ctx, load_catalog, publisher_for, run_phase_b, run_phase_c

ROOT = Path(__file__).resolve().parents[1]


class PhaseCTest(unittest.TestCase):
    def test_full_export_reuses_dehashed_cache(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        subprocess.check_call([sys.executable, str(ROOT / "tests" / "make_fixture.py"), str(tmp)], stdout=subprocess.DEVNULL)
        scan = tmp / "recon-example.com-2026-11-25-120000"
        zap = {
            "site": [{
                "@name": "https://example.com",
                "alerts": [{
                    "pluginid": "10038",
                    "name": "Content Security Policy ausente",
                    "riskcode": "1",
                    "desc": "A resposta não envia Content-Security-Policy.",
                    "solution": "Publicar uma Content-Security-Policy restritiva.",
                    "reference": "",
                    "instances": [{"uri": "https://example.com/"}],
                }],
            }],
        }
        (scan / "vulns" / "zap_example.com.json").write_text(json.dumps(zap), encoding="utf-8")
        routes, includes = raiox_helpers.phase_b_routes()
        transport = raiox_helpers.MapTransport(routes)
        probes = raiox_helpers.FakeProbes()
        def tls_runner(domain):
            calls["tls"] += 1
            return "ok", {
                "host": domain,
                "port": "443",
                "tls_version": "tls13",
                "version-enum": ["TLS1.2", "TLS1.3"],
                "cipher-enum": ["TLS_AES_128_GCM_SHA256"],
            }

        calls = {"runner": 0, "tls": 0}

        def runner(domain):
            calls["runner"] += 1
            return "missing", None

        cache = DomainCache(tmp / "cache", "example.com", ttl_hours=24, clock=raiox_helpers.clock)

        def make_ctx(phase, profile):
            return Ctx(
                domain="example.com",
                scan_dir=scan,
                cache=cache,
                transport=transport,
                resolver=raiox_helpers.MapResolver(raiox_helpers.mail_table(includes)),
                probes=probes,
                catalog=load_catalog(),
                publisher=publisher_for(scan, phase, clock=raiox_helpers.clock),
                keys={"dehashed": raiox_helpers.SECRET_KEY, "vip_emails": ["ceo@example.com"]},
                profile=profile,
                clock=raiox_helpers.clock,
                lookalike_runner=runner,
                tls_runner=tls_runner,
            )

        run_phase_b(make_ctx("b", "standard"))
        def search_posts():
            return [call for call in transport.calls if call["method"] == "POST" and "/v2/search" in call["url"]]

        def well_gets():
            return [call for call in transport.calls if "data-wells" in call["url"]]

        dehashed_after_b = len(search_posts())
        wells_after_b = len(well_gets())
        tls_after_b = calls["tls"]
        probes_after_b = (len(probes.tls_calls), len(probes.ssh_calls), len(probes.starttls_calls), len(probes.http_calls))
        doc = run_phase_c(make_ctx("c", "deep"))
        raiox_helpers.validate(doc, "raio-x-fase-c-1.0.schema.json")
        self.assertFalse(doc["lucid"]["integrated"])
        self.assertTrue(doc["lucid"]["export"])
        self.assertTrue(doc["ssl_diagnosis"]["assessment"]["cached"])
        self.assertEqual(doc["ssl_diagnosis"]["assessment"]["grade"], "A+")
        self.assertGreater(len(doc["findings"]), 3)
        self.assertEqual(len(doc["findings"]), doc["summary"]["findings_total"])
        self.assertTrue(any(item["source"] == "zap" for item in doc["zap"]))
        self.assertTrue(doc["credentials"]["cached"])
        self.assertEqual(doc["credentials"]["requests"], 0)
        self.assertTrue(any(item["email"] == "ceo@example.com" for item in doc["credentials"]["vips"]))
        self.assertTrue(any(item["priority"] == "alta" for item in doc["credentials"]["triage"]))
        self.assertEqual(len(doc["credentials"]["lifecycle"]), 3)
        kinds = {row["database_name"]: row for row in doc["credentials"]["lifecycle"]}
        self.assertEqual(kinds["ALIEN TXTBASE"]["date_kind"], "publication")
        self.assertEqual(kinds["Mystery Dump"]["date_source"], "unknown")
        for row in doc["credentials"]["lifecycle"]:
            self.assertIn(row["date_source"], {"dehashed", "hibp", "unknown"})
            self.assertRegex(row["password_masked"], r"^$|^\*+$|^[^*]\*+[^*]$")
        raiox_helpers.assert_no_secrets(json.dumps(doc))
        dehashed_after_c = len(search_posts())
        wells_after_c = len(well_gets())
        tls_after_c = calls["tls"]
        self.assertEqual(dehashed_after_b, 2)
        self.assertEqual(dehashed_after_c, 2)
        self.assertEqual(wells_after_b, 1)
        self.assertEqual(wells_after_c, 1)
        self.assertEqual(tls_after_b, 1)
        self.assertEqual(tls_after_c, 1)
        self.assertNotIn("ssllabs", " ".join(transport.urls()))
        self.assertEqual(calls["runner"], 1)
        self.assertEqual(
            (len(probes.tls_calls), len(probes.ssh_calls), len(probes.starttls_calls), len(probes.http_calls)),
            probes_after_b,
        )


if __name__ == "__main__":
    unittest.main()
