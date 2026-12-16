#!/usr/bin/env python3
"""Testes do detector externo de exposição à CVE-2026-142748 (NemesIIS)."""
from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "report"))

import raiox_helpers  # noqa: E402
from echo_report import build_model, render_pdf  # noqa: E402
from raiox.htmlreport import render_html  # noqa: E402
from raiox.io import DomainCache  # noqa: E402
from raiox.nemesiis import (  # noqa: E402
    NEMESIIS_CVE,
    assess_nemesiis_from_scan,
    detect_nemesiis_findings,
    extract_http_signals,
    scan_body_markers,
)
from raiox.pdfreport import render_raiox_pdf  # noqa: E402
from raiox.phases import Ctx, load_catalog, publisher_for, run_phase_a, run_phase_b  # noqa: E402
from test_raiox_render import FORBIDDEN_TOOL_NAMES  # noqa: E402


class NemesiisTest(unittest.TestCase):
    def test_http_signals_and_body_markers(self):
        markers = scan_body_markers('<form action="Login.aspx"><input name="__VIEWSTATE" value="abc"></form>')
        self.assertIn("ASP.NET __VIEWSTATE", markers)
        self.assertIn("Referência .aspx/.axd", markers)

        sig = extract_http_signals(
            {
                "server": "Microsoft-IIS/10.0",
                "x-aspnet-version": "4.0.30319",
                "x-powered-by": "ASP.NET",
            },
            set_cookies=["ASP.NET_SessionId=xyz; Path=/; HttpOnly"],
            body_signals=markers,
        )
        self.assertTrue(sig["has_iis"])
        self.assertEqual(sig["iis_version"], "10.0")
        self.assertEqual(sig["aspnet_version"], "4.0.30319")
        self.assertTrue(sig["has_classic_aspnet"])

        core_sig = extract_http_signals({"server": "Kestrel", "x-powered-by": "ASP.NET Core"})
        self.assertFalse(core_sig["has_iis"])
        self.assertFalse(core_sig["has_classic_aspnet"])

        waf_sig = extract_http_signals({"server": "cloudflare", "cf-ray": "12345"})
        self.assertEqual(waf_sig["waf_cdn"], "Cloudflare")
        self.assertFalse(waf_sig["has_iis"])

    def test_phase_a_iis_aspnet_exposure_and_waf_inconclusive(self):
        class IisProbes(raiox_helpers.FakeProbes):
            def http_get(self, url):
                self.http_calls.append(url)
                return {
                    "status_code": 200,
                    "final_url": url,
                    "headers": {
                        "server": "Microsoft-IIS/10.0",
                        "x-aspnet-version": "4.0.30319",
                        "x-powered-by": "ASP.NET",
                    },
                    "set_cookies": ["ASP.NET_SessionId=123; HttpOnly"],
                    "body_signals": ["ASP.NET __VIEWSTATE"],
                    "error": "",
                }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scan = tmp_path / "scan"
            scan.mkdir()
            ctx = Ctx(
                domain="example.com",
                scan_dir=scan,
                cache=DomainCache(tmp_path / "cache", "example.com", ttl_hours=24, clock=raiox_helpers.clock),
                transport=raiox_helpers.MapTransport(raiox_helpers.phase_a_routes()),
                resolver=raiox_helpers.phase_a_resolver(),
                probes=IisProbes(),
                catalog=load_catalog(),
                publisher=publisher_for(scan, "a", clock=raiox_helpers.clock),
                keys={"dehashed": raiox_helpers.SECRET_KEY},
                profile="quick",
                clock=raiox_helpers.clock,
            )
            doc = run_phase_a(ctx)
            raiox_helpers.validate(doc, "raio-x-fase-a-1.0.schema.json")
            nem = doc["nemesiis"]
            self.assertEqual(nem["cve"], NEMESIIS_CVE)
            self.assertEqual(nem["status"], "potential")
            self.assertEqual(nem["confidence"], "medium")
            self.assertTrue(nem["vulnerable_indication"])
            self.assertTrue(nem["requires_host_validation"])
            self.assertEqual(doc["modules"]["nemesiis"], "ok")
            self.assertTrue(any("NemesIIS" in r["title"] for r in doc["exposure_score"]["top_risks"]))

            html = render_html(doc)
            self.assertIn("Alerta NemesIIS (CVE-2026-142748)", html)
            self.assertIn("Microsoft-IIS/10.0", html)
            for tool in FORBIDDEN_TOOL_NAMES:
                self.assertNotRegex(html, rf"\b{re.escape(tool)}\b")
            pdf = tmp_path / "raiox-a.pdf"
            render_raiox_pdf(doc, pdf)
            self.assertTrue(pdf.read_bytes().startswith(b"%PDF"))

        class WafProbes(raiox_helpers.FakeProbes):
            def http_get(self, url):
                self.http_calls.append(url)
                return {
                    "status_code": 200,
                    "final_url": url,
                    "headers": {"server": "cloudflare", "cf-ray": "999"},
                    "error": "",
                }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scan = tmp_path / "scan"
            scan.mkdir()
            routes = [
                spec for spec in raiox_helpers.phase_a_routes()
                if "internetdb" not in spec["match"]
            ] + [{
                "method": "GET",
                "match": "internetdb.shodan.io",
                "status": 200,
                "body": {"ports": [443], "vulns": [], "hostnames": ["example.com"], "tags": []},
            }]
            ctx = Ctx(
                domain="example.com",
                scan_dir=scan,
                cache=DomainCache(tmp_path / "cache", "example.com", ttl_hours=24, clock=raiox_helpers.clock),
                transport=raiox_helpers.MapTransport(routes),
                resolver=raiox_helpers.phase_a_resolver(),
                probes=WafProbes(),
                catalog=load_catalog(),
                publisher=publisher_for(scan, "a", clock=raiox_helpers.clock),
                keys={"dehashed": raiox_helpers.SECRET_KEY},
                profile="quick",
                clock=raiox_helpers.clock,
            )
            doc = run_phase_a(ctx)
            raiox_helpers.validate(doc, "raio-x-fase-a-1.0.schema.json")
            self.assertEqual(doc["nemesiis"]["status"], "inconclusive_waf")
            self.assertFalse(doc["nemesiis"]["vulnerable_indication"])
            self.assertEqual(doc["modules"]["nemesiis"], "empty")

    def test_scan_phase_b_and_echo_report_nemesiis_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            scan = Path(tmp) / "recon-example.com-2026-12-10-120000"
            for sub in ("hosts", "vulns", "js", "tls", "urls"):
                (scan / sub).mkdir(parents=True)
            (scan / "subdomains.txt").write_text("example.com\nportal.example.com\n", encoding="utf-8")
            (scan / "hosts" / "resolved.txt").write_text("example.com\nportal.example.com\n", encoding="utf-8")
            (scan / "hosts" / "dns.json").write_text(
                json.dumps({"host": "portal.example.com", "a": ["192.0.2.20"]}) + "\n",
                encoding="utf-8",
            )
            (scan / "hosts" / "ports.txt").write_text("portal.example.com:443\n", encoding="utf-8")
            (scan / "hosts" / "httpx.json").write_text(
                json.dumps({
                    "url": "https://portal.example.com",
                    "status_code": 200,
                    "title": "Portal Corporativo",
                    "webserver": "Microsoft-IIS/10.0",
                    "tech": ["IIS:10.0", "Microsoft ASP.NET"],
                    "a": ["192.0.2.20"],
                }) + "\n",
                encoding="utf-8",
            )
            (scan / "hosts" / "alive.txt").write_text("https://portal.example.com\n", encoding="utf-8")
            (scan / "urls.txt").write_text(
                "https://portal.example.com/Default.aspx?tab=1\nhttps://portal.example.com/api/health\n",
                encoding="utf-8",
            )
            (scan / "status.json").write_text(
                json.dumps({
                    "id": scan.name,
                    "domain": "example.com",
                    "profile": "presales",
                    "status": "completed",
                    "modules": [],
                }),
                encoding="utf-8",
            )

            model_pt = build_model(scan, "pt-BR", None, None, None)
            self.assertEqual(model_pt["nemesiis"]["status"], "potential")
            self.assertEqual(model_pt["nemesiis"]["confidence"], "medium")
            nem_findings = [f for f in model_pt["findings"] if f["source"] == "nemesiis"]
            self.assertEqual(len(nem_findings), 1)
            self.assertEqual(nem_findings[0]["severity"], "high")
            self.assertIn("https://portal.example.com/Default.aspx", "\n".join(nem_findings[0]["evidence"]))

            model_en = build_model(scan, "en", None, None, None)
            pdf_en = Path(tmp) / "report-en.pdf"
            render_pdf(model_en, pdf_en, None)
            self.assertTrue(pdf_en.read_bytes().startswith(b"%PDF"))

            routes, includes = raiox_helpers.phase_b_routes()
            ctx = Ctx(
                domain="example.com",
                scan_dir=scan,
                cache=DomainCache(Path(tmp) / "cache", "example.com", ttl_hours=24, clock=raiox_helpers.clock),
                transport=raiox_helpers.MapTransport(routes),
                resolver=raiox_helpers.MapResolver(raiox_helpers.mail_table(includes)),
                probes=raiox_helpers.FakeProbes(),
                catalog=load_catalog(),
                publisher=publisher_for(scan, "b", clock=raiox_helpers.clock),
                keys={"dehashed": raiox_helpers.SECRET_KEY},
                profile="presales",
                clock=raiox_helpers.clock,
                lookalike_runner=lambda _d: ("missing", None),
                tls_runner=lambda d: ("ok", {"host": d, "port": "443", "tls_version": "tls13"}),
            )
            doc_b = run_phase_b(ctx)
            raiox_helpers.validate(doc_b, "raio-x-fase-b-1.0.schema.json")
            self.assertEqual(doc_b["nemesiis"]["status"], "potential")
            self.assertEqual(doc_b["modules"]["nemesiis"], "ok")
            self.assertTrue(any(f["source"] == "nemesiis" for f in doc_b["findings_preview"]["visible"]))
            html_b = render_html(doc_b)
            for tool in FORBIDDEN_TOOL_NAMES:
                self.assertNotRegex(html_b, rf"\b{re.escape(tool)}\b")

    def test_confirmed_cve_and_clean_nginx_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            scan = Path(tmp)
            confirmed = assess_nemesiis_from_scan(
                scan,
                web_assets=[{"url": "https://app.example.com", "webserver": "Microsoft-IIS/10.0", "technologies": ["IIS"]}],
                findings=[{"id": "cve-2026-142748", "name": "NemesIIS RCE", "target": "https://app.example.com"}],
            )
            self.assertEqual(confirmed["status"], "confirmed")
            self.assertEqual(confirmed["confidence"], "high")
            self.assertFalse(confirmed["requires_host_validation"])
            f_conf = detect_nemesiis_findings(confirmed, lang="en")
            self.assertEqual(f_conf[0]["severity"], "critical")

            clean = assess_nemesiis_from_scan(
                scan,
                web_assets=[{"url": "https://app.example.com", "webserver": "nginx", "technologies": ["Nginx"]}],
            )
            self.assertEqual(clean["status"], "not_detected")
            self.assertFalse(clean["vulnerable_indication"])
            self.assertEqual(detect_nemesiis_findings(clean), [])


if __name__ == "__main__":
    unittest.main()
