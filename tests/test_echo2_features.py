#!/usr/bin/env python3
"""Testes das expansões ECHO 2.0: Quick Mode, KEV/EPSS, Takeover, EOL, Cloud, Secrets e Diff."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "report"))

import raiox_helpers  # noqa: E402
from cloud_buckets import bucket_candidates, check_buckets  # noqa: E402
from diff import compute_scan_diff  # noqa: E402
from echo_report import build_model  # noqa: E402
from eol import detect_eol_findings  # noqa: E402
from origin_bypass import check_origin_bypass  # noqa: E402
from raiox.cve_intel import enrich_cves  # noqa: E402
from raiox.io import DomainCache  # noqa: E402
from raiox.phases import Ctx, load_catalog, publisher_for, run_phase_a  # noqa: E402
from raiox.quick_intel import (  # noqa: E402
    analyze_apex_probe,
    analyze_email_spoofability,
    compute_exposure_score,
    detect_dangling_cnames,
)
from takeovers import check_dns_records  # noqa: E402


class Echo2FeaturesTest(unittest.TestCase):
    def test_apex_deep_inspection_headers_cookies_waf_cors(self):
        got = {
            "status_code": 200,
            "final_url": "https://example.com/",
            "headers": {
                "server": "cloudflare",
                "cf-ray": "abc123",
                "strict-transport-security": "max-age=31536000",
                "access-control-allow-origin": "*",
                "x-powered-by": "PHP/7.4.3",
            },
            "set_cookies": ["sid=xyz; Path=/"],
            "title": "Example Corp",
        }
        wk = {"security_txt_present": False, "robots_body": "User-agent: *\nDisallow: /admin\nDisallow: /backup\n"}
        cert = {"not_after": "2026-12-20T00:00:00+00:00", "days_remaining": 11, "issuer": "Let's Encrypt"}
        out = analyze_apex_probe("https://example.com/", got, cert_info=cert, well_known=wk)
        self.assertEqual(out["waf_cdn"], "Cloudflare")
        self.assertEqual(out["headers_grade"], "D")
        self.assertTrue(out["cors"]["permissive"])
        self.assertEqual(out["cookies"]["missing_secure"], 1)
        self.assertEqual(out["cookies"]["missing_httponly"], 1)
        self.assertIn("/admin", out["robots_sensitive_paths"])
        self.assertEqual(out["cert_days_remaining"], 11)

    def test_email_spoofability_and_saas_footprint(self):
        txt = [
            "v=spf1 include:spf.protection.outlook.com ~all",
            "MS=ms12345",
            "atlassian-domain-verification=abc",
            "docusign=xyz",
        ]
        dmarc = ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"]
        mx = ["example-com.mail.protection.outlook.com"]
        res = analyze_email_spoofability(txt, dmarc, mx, ['0 issue "letsencrypt.org"'], ["123 13 2 AA"])
        self.assertTrue(res["email_dns"]["spoofable"])
        self.assertEqual(res["email_dns"]["dmarc_policy"], "none")
        names = {item["name"] for item in res["saas_footprint"]}
        self.assertIn("Microsoft 365", names)
        self.assertIn("Atlassian Cloud", names)
        self.assertIn("DocuSign", names)

    def test_dangling_cname_and_takeovers_module(self):
        resolver = raiox_helpers.MapResolver({("dead-app.herokuapp.com", "A"): []})
        dangling = detect_dangling_cnames({"app.example.com": ["dead-app.herokuapp.com"]}, resolver)
        self.assertEqual(len(dangling), 1)
        self.assertEqual(dangling[0]["provider"], "Heroku")

        rows = [{"host": "blog.example.com", "cname": ["old.github.io"], "a": [], "aaaa": []}]
        tk = check_dns_records(rows, probe_http=False)
        self.assertEqual(len(tk), 1)
        self.assertEqual(tk[0]["provider"], "GitHub Pages")

    def test_cve_kev_and_epss_enrichment(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = DomainCache(Path(tmp) / "cache", "example.com", ttl_hours=24, clock=raiox_helpers.clock)
            cdir = Path(tmp) / "cache" / "catalog"
            transport = raiox_helpers.MapTransport([
                {
                    "method": "GET",
                    "match": "known_exploited_vulnerabilities.json",
                    "status": 200,
                    "body": {
                        "vulnerabilities": [
                            {
                                "cveID": "CVE-2024-0001",
                                "dateAdded": "2024-02-01",
                                "dueDate": "2024-02-22",
                                "knownRansomwareCampaignUse": "Known",
                                "vendorProject": "Acme",
                                "product": "Gateway",
                            }
                        ]
                    },
                },
                {
                    "method": "GET",
                    "match": "api.first.org/data/v1/epss",
                    "status": 200,
                    "body": {
                        "data": [
                            {"cve": "CVE-2024-0001", "epss": "0.9412", "percentile": "0.998"},
                            {"cve": "CVE-2024-9999", "epss": "0.012", "percentile": "0.25"},
                        ]
                    },
                },
            ])
            res = enrich_cves(["CVE-2024-0001", "CVE-2024-9999"], transport, cache=cache, catalog_dir=cdir, clock=raiox_helpers.clock)
            self.assertEqual(res["kev_count"], 1)
            self.assertEqual(res["ransomware_kev_count"], 1)
            self.assertEqual(res["items"][0]["cve"], "CVE-2024-0001")
            self.assertTrue(res["items"][0]["kev"])
            self.assertAlmostEqual(res["max_epss"], 0.9412, places=4)

    def test_phase_a_includes_echo2_sections_and_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scan = tmp_path / "scan"
            scan.mkdir()
            routes = raiox_helpers.phase_a_routes() + [
                {
                    "method": "GET",
                    "match": "ransomware.live",
                    "status": 200,
                    "body": [{"post_title": "example.com", "website": "https://example.com", "group_name": "lockbit3"}],
                },
                {
                    "method": "GET",
                    "match": "cavalier.hudsonrock.com",
                    "status": 200,
                    "body": {"employees": 2, "users": 14},
                },
                {
                    "method": "GET",
                    "match": "rdap.org",
                    "status": 200,
                    "body": {
                        "events": [{"eventAction": "expiration", "eventDate": "2028-01-01T00:00:00Z"}],
                        "entities": [],
                    },
                },
            ]
            resolver = raiox_helpers.MapResolver({
                **raiox_helpers.phase_a_resolver().table,
                ("10.2.0.192.origin.asn.cymru.com", "TXT"): ["13335 | 192.0.2.0/24 | US | arin | 2020-01-01"],
                ("as13335.asn.cymru.com", "TXT"): ["13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"],
            })
            ctx = Ctx(
                domain="example.com",
                scan_dir=scan,
                cache=DomainCache(tmp_path / "cache", "example.com", ttl_hours=24, clock=raiox_helpers.clock),
                transport=raiox_helpers.MapTransport(routes),
                resolver=resolver,
                probes=raiox_helpers.FakeProbes(),
                catalog=load_catalog(),
                publisher=publisher_for(scan, "a", clock=raiox_helpers.clock),
                keys={"dehashed": raiox_helpers.SECRET_KEY},
                profile="quick",
                clock=raiox_helpers.clock,
            )
            doc = run_phase_a(ctx)
            self.assertIn("exposure_score", doc)
            self.assertIn(doc["exposure_score"]["grade"], {"A", "B", "C", "D", "F"})
            self.assertEqual(doc["threat_intel"]["ransomware"]["mentions"], 1)
            self.assertEqual(doc["threat_intel"]["stealers"]["employees"], 2)
            self.assertEqual(doc["infra"]["asns"][0]["asn"], "AS13335")
            score_only = compute_exposure_score(doc)
            self.assertEqual(score_only["score"], doc["exposure_score"]["score"])

    def test_eol_cloud_and_scan_diff_and_echo_report_parsers(self):
        eol = detect_eol_findings([{"url": "https://example.com", "technologies": ["PHP:7.4.3", "Nginx:1.18.0"]}], lang="en")
        self.assertEqual(len(eol), 2)
        self.assertEqual(eol[0]["source"], "eol")

        cands = bucket_candidates("example.com")
        self.assertIn("example-backup", cands)
        buckets = check_buckets("example.com", probe_fn=lambda u: 200 if "example-backup.s3" in u else 404)
        self.assertEqual(len(buckets), 1)
        self.assertEqual(buckets[0]["provider"], "AWS S3")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prev = root / "recon-example.com-2026-12-01-120000"
            cur = root / "recon-example.com-2026-12-09-120000"
            for d, started, subs, ports in (
                (prev, "2026-12-01T12:00:00Z", "example.com\n", "example.com:443\n"),
                (cur, "2026-12-09T12:00:00Z", "example.com\nnew.example.com\n", "example.com:443\nnew.example.com:22\n"),
            ):
                (d / "hosts").mkdir(parents=True)
                (d / "vulns").mkdir(parents=True)
                (d / "js").mkdir(parents=True)
                (d / "tls").mkdir(parents=True)
                (d / "urls").mkdir(parents=True)
                (d / "subdomains.txt").write_text(subs, encoding="utf-8")
                (d / "hosts" / "ports.txt").write_text(ports, encoding="utf-8")
                (d / "hosts" / "resolved.txt").write_text(subs, encoding="utf-8")
                (d / "hosts" / "alive.txt").write_text("https://example.com\n", encoding="utf-8")
                (d / "status.json").write_text(json.dumps({
                    "id": d.name,
                    "domain": "example.com",
                    "status": "completed",
                    "started_at": started,
                    "finished_at": started,
                    "modules": [],
                }), encoding="utf-8")
            (cur / "vulns" / "gitleaks.json").write_text(
                json.dumps([{"RuleID": "aws-access-token", "File": "app.js", "Secret": "AKIA1234567890ABCDEF"}]),
                encoding="utf-8",
            )
            (cur / "vulns" / "takeovers.json").write_text(
                json.dumps([{
                    "host": "old.example.com",
                    "cname": "x.github.io",
                    "provider": "GitHub Pages",
                    "severity": "critical",
                    "evidence": "GitHub",
                }]),
                encoding="utf-8",
            )
            diff = compute_scan_diff(cur)
            self.assertIsNotNone(diff)
            self.assertEqual(diff["new_subdomains"], ["new.example.com"])
            self.assertEqual(diff["new_ports"], ["new.example.com:22"])

            model = build_model(cur, "pt-BR", None, None, None)
            sources = {f["source"] for f in model["findings"]}
            self.assertIn("gitleaks", sources)
            self.assertIn("takeovers", sources)
            self.assertNotIn("AKIA1234567890ABCDEF", json.dumps(model))
            self.assertEqual(model["diff"]["new_subdomains"], ["new.example.com"])

    def test_diff_skips_quick_scans_for_presales_and_phase_b_scores_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            quick_dir = root / "recon-example.com-2026-12-08-120000"
            presales_dir = root / "recon-example.com-2026-12-09-120000"
            for d, prof, started in (
                (quick_dir, "quick", "2026-12-08T12:00:00Z"),
                (presales_dir, "presales", "2026-12-09T12:00:00Z"),
            ):
                (d / "hosts").mkdir(parents=True)
                (d / "subdomains.txt").write_text("example.com\n" if prof == "presales" else "", encoding="utf-8")
                (d / "status.json").write_text(json.dumps({
                    "id": d.name,
                    "domain": "example.com",
                    "profile": prof,
                    "status": "completed",
                    "started_at": started,
                    "finished_at": started,
                    "modules": [],
                }), encoding="utf-8")
            self.assertIsNone(compute_scan_diff(presales_dir))

        phase_b_doc = {
            "phase": "b",
            "http_headers": [{"url": "https://example.com/", "final_url": "https://example.com/", "present": {}}],
            "summary": {"severity": {"critical": 0, "high": 0, "medium": 2}},
            "email": {"spf": {"status": "ok"}, "dmarc": {"status": "ok"}, "dnssec": {"ds_present": True}},
            "post_quantum": {"indicator": "ready"},
        }
        scored = compute_exposure_score(phase_b_doc)
        self.assertEqual(scored["pillars"]["web_tls"], 65)
        self.assertEqual(scored["pillars"]["cve_exposure"], 90)

    def test_origin_bypass_sourcemaps_and_trufflehog_parsers(self):
        httpx_rows = [
            {
                "url": "https://example.com",
                "status_code": 200,
                "title": "Example Corp",
                "cdn": True,
                "cdn_name": "Cloudflare",
                "a": ["104.21.1.1"],
            }
        ]
        dns_rows = [{"host": "origin.example.com", "a": ["192.0.2.50"]}]
        ob = check_origin_bypass(
            httpx_rows,
            dns_rows,
            probe_fn=lambda ip, host, port: (200, "example corp") if ip == "192.0.2.50" else (403, ""),
        )
        self.assertEqual(len(ob), 1)
        self.assertEqual(ob[0]["origin_ip"], "192.0.2.50")

        with tempfile.TemporaryDirectory() as tmp:
            scan = Path(tmp) / "recon-example.com-2026-12-09-120000"
            for sub in ("hosts", "vulns", "js", "tls", "urls"):
                (scan / sub).mkdir(parents=True)
            (scan / "status.json").write_text(json.dumps({
                "id": scan.name, "domain": "example.com", "profile": "standard", "status": "completed", "modules": [],
            }), encoding="utf-8")
            (scan / "js" / "sourcemaps.txt").write_text("https://example.com/app.js.map\n", encoding="utf-8")
            (scan / "vulns" / "origin_bypass.json").write_text(json.dumps(ob), encoding="utf-8")
            (scan / "vulns" / "trufflehog.json").write_text(json.dumps([{
                "detector": "GitHub", "verified": True, "repo": "acme/web", "file": ".env", "secret": "ghp_secret1234567890",
            }]), encoding="utf-8")
            model = build_model(scan, "en", None, None, None)
            sources = {f["source"] for f in model["findings"]}
            self.assertIn("sourcemaps", sources)
            self.assertIn("origin_bypass", sources)
            self.assertIn("github_leaks", sources)
            self.assertNotIn("ghp_secret1234567890", json.dumps(model))


if __name__ == "__main__":
    unittest.main()
