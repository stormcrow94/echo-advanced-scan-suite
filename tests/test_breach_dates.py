#!/usr/bin/env python3
"""Catálogo de datas: paginação, cache, 429 e o fallback do HIBP. Só mocks."""
from __future__ import annotations

import json
import sys
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import raiox_helpers  # noqa: E402
from raiox.breaches import PUBLICATION_NOTE, BreachCatalog, normalize_name
from raiox.http import Response


class ScriptedTransport:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def request(self, method, url, headers=None, body=None, timeout=30):
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {})})
        status, payload = self.responder(url, len(self.calls))
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return Response(status, raw)


class BreachDatesTest(unittest.TestCase):
    def test_pagination_cache_compilation_and_unknown(self):
        pages = {
            "page=1": {
                "next_page": True,
                "total": 2,
                "data_wells": [{"name": "Naz.API", "date": "2023-03-01", "description": "Stealer logs."}],
            },
            "page=2": {
                "next_page": False,
                "total": 2,
                "data_wells": [{"name": "Cit0day", "date": "2020-11-04", "description": "A combolist of credentials."}],
            },
        }

        def respond(url, _n):
            if "data-wells" in url:
                for key, body in pages.items():
                    if key in url:
                        return 200, body
            if "haveibeenpwned" in url:
                return 200, [{
                    "Name": "LinkedIn",
                    "Title": "LinkedIn",
                    "BreachDate": "2012-05-05",
                    "Description": "LinkedIn breach.",
                }]
            return 404, {}

        tmp = Path(self._tmpdir())
        clock = {"now": raiox_helpers.FIXED}
        transport = ScriptedTransport(respond)
        catalog = BreachCatalog(tmp, transport, api_key="TEST-KEY-DO-NOT-LEAK", clock=lambda: clock["now"], ttl_days=7)
        naz = catalog.lookup("naz.api")
        self.assertEqual(naz["date_source"], "dehashed")
        self.assertEqual(naz["breach_date"], "2023-03-01")
        self.assertEqual(naz["date_kind"], "publication")
        combo = catalog.lookup("CIT0DAY")
        self.assertEqual(combo["date_kind"], "publication")
        self.assertIn(PUBLICATION_NOTE, combo["description"])
        linked = catalog.lookup("LinkedIn")
        self.assertEqual(linked["date_source"], "hibp")
        self.assertEqual(linked["breach_date"], "2012-05-05")
        unknown = catalog.lookup("Mystery Dump")
        self.assertEqual(unknown["date_source"], "unknown")
        self.assertIsNone(unknown["breach_date"])
        self.assertEqual(unknown["description"], "Data desconhecida.")
        wells = [call for call in transport.calls if "data-wells" in call["url"]]
        self.assertEqual([call["url"] for call in wells], [
            "https://api.dehashed.com/data-wells?page=1&count=50",
            "https://api.dehashed.com/data-wells?page=2&count=50",
        ])
        self.assertEqual(wells[0]["headers"]["Dehashed-Api-Key"], "TEST-KEY-DO-NOT-LEAK")
        self.assertNotIn("Dehashed-Api-Key", transport.calls[-1]["headers"])
        stored = json.loads((tmp / "dehashed-data-wells.json").read_text(encoding="utf-8"))
        self.assertEqual(stored["schema_version"], "1.0")
        before = len(transport.calls)
        again = BreachCatalog(tmp, transport, api_key="TEST-KEY-DO-NOT-LEAK", clock=lambda: clock["now"], ttl_days=7)
        self.assertEqual(again.lookup("Naz.API")["breach_date"], "2023-03-01")
        self.assertEqual(len(transport.calls), before)
        clock["now"] = raiox_helpers.FIXED + timedelta(days=8)
        BreachCatalog(tmp, transport, api_key="TEST-KEY-DO-NOT-LEAK", clock=lambda: clock["now"], ttl_days=7).lookup("Naz.API")
        self.assertGreater(len(transport.calls), before)
        self.assertEqual(normalize_name("ALIEN TXTBASE"), normalize_name("alien-txtbase"))

    def test_429_backs_off_then_reads_the_page(self):
        state = {"wells": 0}
        sleeps = []

        def respond(url, _n):
            if "data-wells" in url:
                state["wells"] += 1
                if state["wells"] == 1:
                    return 429, {"error": "slow down"}
                return 200, {"next_page": False, "total": 1, "data_wells": [
                    {"name": "Collections", "date": "2021-01-02", "description": "Combo list."},
                ]}
            return 200, []

        tmp = Path(self._tmpdir())
        catalog = BreachCatalog(
            tmp, ScriptedTransport(respond), api_key="", clock=raiox_helpers.clock, sleep=sleeps.append, ttl_days=7,
        )
        found = catalog.lookup("Collections")
        self.assertEqual(sleeps, [1.0])
        self.assertEqual(found["date_kind"], "publication")
        self.assertEqual(found["date_source"], "dehashed")
        self.assertEqual(state["wells"], 2)

    def _tmpdir(self):
        import tempfile
        path = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(path, ignore_errors=True))
        return path


if __name__ == "__main__":
    unittest.main()
