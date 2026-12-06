#!/usr/bin/env python3
"""Fase A: JSON incremental, schema e nenhum módulo lento."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import raiox_helpers  # noqa: E402
from raiox.htmlreport import render_html
from raiox.io import DomainCache
from raiox.phases import Ctx, load_catalog, publisher_for, run_phase_a
from raiox.pqc import indicator_for, parse_openssl_text, parse_ssh_kex, supports_hybrid


class PhaseATest(unittest.TestCase):
    def test_incremental_document_matches_schema_and_skips_slow_work(self):
        import tempfile
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        scan = tmp / "scan"
        scan.mkdir()
        transport = raiox_helpers.MapTransport(raiox_helpers.phase_a_routes())
        probes = raiox_helpers.FakeProbes()
        publisher = publisher_for(scan, "a", clock=raiox_helpers.clock)
        ctx = Ctx(
            domain="example.com",
            scan_dir=scan,
            cache=DomainCache(tmp / "cache", "example.com", ttl_hours=24, clock=raiox_helpers.clock),
            transport=transport,
            resolver=raiox_helpers.phase_a_resolver(),
            probes=probes,
            catalog=load_catalog(),
            publisher=publisher,
            keys={"dehashed": raiox_helpers.SECRET_KEY},
            profile="quick",
            clock=raiox_helpers.clock,
        )
        doc = run_phase_a(ctx)
        self.assertEqual(doc["status"], "complete")
        self.assertEqual(doc["phase"], "a")
        self.assertEqual(publisher.snapshots[0]["status"], "running")
        self.assertEqual(publisher.snapshots[0]["modules"], {})
        self.assertIn("surface", publisher.snapshots[1]["modules"])
        self.assertEqual(publisher.snapshots[-1]["status"], "complete")
        for snap in publisher.snapshots:
            raiox_helpers.validate(snap, "raio-x-fase-a-1.0.schema.json")
        self.assertFalse(list(scan.glob("*.tmp")))
        self.assertEqual((scan / "raio-x.json").read_text(encoding="utf-8")[:1], "{")
        self.assertEqual(doc["modules"]["credentials"], "ok")
        self.assertNotIn("recent", doc["credentials"])
        self.assertEqual(doc["credentials"]["requests"], 2)
        self.assertEqual(doc["credentials"]["basis"], "email")
        self.assertEqual(doc["credentials"]["unique_emails"], 3)
        self.assertEqual(doc["credentials"]["total"], 3)
        self.assertEqual(doc["credentials"]["mentions"]["total"], 17999)
        self.assertEqual(doc["credentials"]["mentions"]["label"], "registros que citam o domínio")
        self.assertTrue(doc["credentials"]["summary"].startswith("3 e-mails únicos @example.com"))
        self.assertNotIn("17999", doc["credentials"]["summary"])
        self.assertEqual(doc["internetdb"][0]["vulns"], ["CVE-2024-0001"])
        self.assertEqual(doc["target_probe"]["status_code"], 200)
        self.assertIn("www.example.com", {row["host"] for row in doc["attack_surface"]["subdomains"]})
        self.assertEqual(doc["post_quantum"]["indicator"], "not_ready")
        self.assertIn("troca de chaves", doc["post_quantum"]["explanation"])
        self.assertIn("FIPS 203", doc["post_quantum"]["reference"])
        self.assertIn("assinatura", doc["post_quantum"]["explanation"])
        self.assertTrue(doc["conclusion"]["contacts"]["email"].endswith("vivasecurity.com.br"))
        blob = json_blob(doc) + (tmp / "cache" / "example.com" / "dehashed.json").read_text(encoding="utf-8")
        raiox_helpers.assert_no_secrets(blob)
        joined = " ".join(transport.urls())
        for banned in ("ssllabs", "nuclei", "naabu", "katana", "nikto", "zap", "data-wells"):
            self.assertNotIn(banned, joined)
        self.assertEqual(probes.starttls_calls, [])
        self.assertEqual(len(probes.tls_calls), 1)
        self.assertEqual(len(probes.ssh_calls), 1)
        self.assertLessEqual(len(probes.http_calls), 2)
        self.assertEqual(probes.http_calls[0], "https://example.com/")
        html = render_html(doc)
        for token in ("#030d48", "#5808fd", "#0f5af1", "#9601f8", "Montserrat", "Open Sans"):
            self.assertIn(token, html)
        try:
            from raiox.pdfreport import render_raiox_pdf
            pdf = scan / "report" / "raio-x.pdf"
            render_raiox_pdf(doc, pdf)
        except ModuleNotFoundError:
            return
        self.assertTrue(pdf.read_bytes().startswith(b"%PDF"))

    def test_openssl_parser_and_indicator(self):
        ready = parse_openssl_text(
            "Protocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\n"
            "Public Key Algorithm: rsaEncryption\nPublic-Key: (2048 bit)\n"
        )
        self.assertTrue(ready["hybrid"])
        self.assertEqual(ready["cert_algorithm"], "RSA")
        self.assertEqual(ready["cert_bits"], 2048)
        classic = parse_openssl_text("Negotiated TLS1.3 group: X25519\nProtocol version: TLSv1.3\n")
        self.assertFalse(classic["hybrid"])
        kex = parse_ssh_kex(
            "debug2: peer server KEXINIT proposal\n"
            "debug2: KEX algorithms: curve25519-sha256,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256\n"
        )
        self.assertIn("mlkem768x25519-sha256", kex)
        self.assertEqual(indicator_for([
            {"kind": "tls", "probed": True, "hybrid": True},
            {"kind": "ssh", "probed": True, "post_quantum_kex": True},
        ]), "ready")
        self.assertEqual(indicator_for([
            {"kind": "tls", "probed": True, "hybrid": True},
            {"kind": "tls", "probed": True, "hybrid": False},
        ]), "partial")
        self.assertEqual(indicator_for([
            {"kind": "tls", "probed": True, "hybrid": False},
        ]), "not_ready")
        self.assertTrue(supports_hybrid((3, 5, 10)))
        self.assertFalse(supports_hybrid((3, 0, 13)))


    def test_checked_in_examples_match_schemas(self):
        root = Path(__file__).resolve().parents[1] / "docs" / "examples"
        for phase, name in (
            ("a", "raio-x-fase-a.example.json"),
            ("b", "raio-x-fase-b.example.json"),
            ("c", "raio-x-fase-c.example.json"),
        ):
            doc = json.loads((root / name).read_text(encoding="utf-8"))
            raiox_helpers.validate(doc, f"raio-x-fase-{phase}-1.0.schema.json")
            raiox_helpers.assert_no_secrets(json.dumps(doc))


def json_blob(doc) -> str:
    import json
    return json.dumps(doc)


if __name__ == "__main__":
    unittest.main()
