#!/usr/bin/env python3
"""Testes de concorrência, ordenação determinística e alinhamento do workflow paralelo."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "report"))

import raiox_helpers  # noqa: E402
from raiox.collect import collect_internetdb, collect_pqc  # noqa: E402
from raiox.http import Response  # noqa: E402
from raiox.io import DomainCache  # noqa: E402
from raiox.phases import Ctx, load_catalog, publisher_for, run_phase_b  # noqa: E402


class _DelayedTransport:
    def __init__(self, base_transport, delay):
        self._base = base_transport
        self._delay = delay

    def request(self, method, url, headers=None, body=None, timeout=30):
        if "ssllabs" in url:
            time.sleep(self._delay)
        return self._base.request(method, url, headers, body, timeout)


class _DelayedProbes(raiox_helpers.FakeProbes):
    def __init__(self, delay):
        super().__init__()
        self._delay = delay

    def tls(self, host, port=443):
        time.sleep(self._delay)
        return super().tls(host, port)


class RaioxParallelTest(unittest.TestCase):
    def test_internetdb_and_pqc_preserve_input_order_under_jitter(self):
        class JitterTransport:
            def request(self, method, url, headers=None, body=None, timeout=30):
                if url.endswith("/192.0.2.1"):
                    time.sleep(0.08)
                    return Response(200, json.dumps({"ports": [80], "vulns": [], "hostnames": ["one"], "tags": []}).encode())
                time.sleep(0.01)
                return Response(200, json.dumps({"ports": [443], "vulns": [], "hostnames": ["two"], "tags": []}).encode())

        class JitterProbes(raiox_helpers.FakeProbes):
            def tls(self, host, port=443):
                time.sleep(0.08 if host.startswith("slow") else 0.01)
                return super().tls(host, port)

        with tempfile.TemporaryDirectory() as tmp:
            cache = DomainCache(Path(tmp), "example.com", ttl_hours=24, clock=raiox_helpers.clock)
            status, extra = collect_internetdb(["192.0.2.1", "192.0.2.2"], JitterTransport(), cache, limit=5)
            self.assertEqual(status, "ok")
            self.assertEqual([row["ip"] for row in extra["internetdb"]], ["192.0.2.1", "192.0.2.2"])

            st_pqc, pq_extra = collect_pqc(
                [
                    {"host": "slow.example.com", "port": 443, "kind": "tls"},
                    {"host": "fast.example.com", "port": 443, "kind": "tls"},
                ],
                JitterProbes(),
                load_catalog()["post_quantum"],
                cache,
            )
            self.assertEqual(st_pqc, "ok")
            self.assertEqual(
                [row["host"] for row in pq_extra["post_quantum"]["hosts"]],
                ["slow.example.com", "fast.example.com"],
            )

    def test_phase_b_merges_ssl_rsa_regardless_of_completion_order(self):
        for ssl_delay, tls_delay in ((0.08, 0.01), (0.01, 0.08)):
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                subprocess.check_call(
                    [sys.executable, str(ROOT / "tests" / "make_fixture.py"), str(tmp_path)],
                    stdout=subprocess.DEVNULL,
                )
                scan = tmp_path / "recon-example.com-2026-11-25-120000"
                routes, includes = raiox_helpers.phase_b_routes()
                base_transport = raiox_helpers.MapTransport(routes)

                def delayed_tls_runner(domain, delay=ssl_delay):
                    time.sleep(delay)
                    return "ok", {
                        "host": domain,
                        "port": "443",
                        "tls_version": "tls13",
                        "version-enum": ["TLS1.2", "TLS1.3"],
                        "cipher-enum": ["TLS_AES_128_GCM_SHA256"],
                    }

                ctx = Ctx(
                    domain="example.com",
                    scan_dir=scan,
                    cache=DomainCache(tmp_path / "cache", "example.com", ttl_hours=24, clock=raiox_helpers.clock),
                    transport=base_transport,
                    resolver=raiox_helpers.MapResolver(raiox_helpers.mail_table(includes)),
                    probes=_DelayedProbes(tls_delay),
                    catalog=load_catalog(),
                    publisher=publisher_for(scan, "b", clock=raiox_helpers.clock),
                    keys={"dehashed": raiox_helpers.SECRET_KEY},
                    profile="standard",
                    clock=raiox_helpers.clock,
                    lookalike_runner=lambda _d: ("missing", None),
                    tls_runner=delayed_tls_runner,
                )
                doc = run_phase_b(ctx)
                self.assertEqual(doc["status"], "complete")
                self.assertEqual(doc["ssl_diagnosis"]["assessment"]["grade"], "A+")
                self.assertGreaterEqual(len(doc["ssl_diagnosis"]["rsa"]), 1)
                self.assertEqual(doc["ssl_diagnosis"]["rsa"][0]["algorithm"], "RSA")
                self.assertFalse(list(scan.glob(".*.tmp")))

    def test_recon_subdomains_runs_sources_in_parallel_deterministically(self):
        if os.name == "nt":
            self.skipTest("recon.sh requer ambiente bash/Linux")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock = tmp_path / "mockbin"
            mock.mkdir()
            for name, out_line in (
                ("subfinder", "a.example.com"),
                ("findomain", "b.example.com"),
            ):
                script = mock / name
                script.write_text(f"#!/usr/bin/env bash\nsleep 0.4\necho '{out_line}'\n", encoding="utf-8")
                script.chmod(0o755)
            curl_mock = mock / "curl"
            curl_mock.write_text(
                "#!/usr/bin/env bash\n"
                "out=''\n"
                "while [[ $# -gt 0 ]]; do\n"
                "  if [[ \"$1\" == \"-o\" ]]; then out=\"$2\"; shift 2; else shift; fi\n"
                "done\n"
                "sleep 0.4\n"
                "printf '[{\"name_value\":\"c.example.com\"}]\\n' > \"$out\"\n",
                encoding="utf-8",
            )
            curl_mock.chmod(0o755)

            out_dir = tmp_path / "out"
            out_dir.mkdir()
            env = dict(os.environ)
            env["PATH"] = f"{mock}:{env.get('PATH', '')}"
            t0 = time.monotonic()
            subprocess.check_call(
                [
                    str(ROOT / "recon.sh"),
                    "-d",
                    "example.com",
                    "-m",
                    "subdomains",
                    "--raio-x",
                    "off",
                    "--format",
                    "none",
                    "--no-banner",
                    "-o",
                    str(out_dir),
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0, f"subdomains não rodou em paralelo ({elapsed:.2f}s)")
            scan_dir = next(out_dir.glob("recon-example.com-*"))
            subs = (scan_dir / "subdomains.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(subs, ["a.example.com", "b.example.com", "c.example.com", "example.com"])
            status = json.loads((scan_dir / "status.json").read_text(encoding="utf-8"))
            self.assertEqual(status["status"], "completed")
            self.assertIn("subfinder:1 findomain:1 crt.sh:1", status["modules"][0]["detail"])


if __name__ == "__main__":
    unittest.main()
