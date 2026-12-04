#!/usr/bin/env python3
"""Cache do DeHashed: uma busca por domínio, senha mascarada, sem a chave no disco."""
from __future__ import annotations

import json
import os
import sys
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import raiox_helpers  # noqa: E402
from raiox.dehashed import DehashedClient, mask_password
from raiox.io import DomainCache


class DehashedCacheTest(unittest.TestCase):
    def setUp(self):
        os.environ.pop("DEHASHED_API_KEY", None)
        self.tmp = self._tmp()
        self.clock = {"now": raiox_helpers.FIXED}
        self.transport = raiox_helpers.MapTransport([
            {"method": "POST", "match": "api.dehashed.com", "status": 200,
             "body": raiox_helpers.dehashed_payload()},
        ])
        self.cache = DomainCache(self.tmp, "example.com", ttl_hours=24, clock=lambda: self.clock["now"])

    def _tmp(self):
        import tempfile
        path = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(path, ignore_errors=True))
        return __import__("pathlib").Path(path)

    def _client(self, api_key=raiox_helpers.SECRET_KEY, transport=None):
        return DehashedClient(
            transport or self.transport,
            self.cache,
            api_key=api_key,
            clock=lambda: self.clock["now"],
        )

    def test_one_search_then_cache_and_masks_password(self):
        first = self._client().search_domain("example.com")
        second = self._client().search_domain("example.com")
        self.assertEqual(first.requests, 1)
        self.assertFalse(first.cached)
        self.assertEqual(first.total, 2)
        self.assertEqual(second.requests, 0)
        self.assertTrue(second.cached)
        self.assertEqual(len(self.transport.calls), 1)
        body = json.loads(self.transport.calls[0]["body"].decode())
        self.assertEqual(body, {
            "query": "domain:example.com",
            "page": 1,
            "size": 100,
            "wildcard": False,
            "regex": False,
            "de_dupe": True,
        })
        self.assertEqual(self.transport.calls[0]["headers"]["Dehashed-Api-Key"], raiox_helpers.SECRET_KEY)
        self.assertEqual(len([call for call in self.transport.calls if "dehashed" in call["url"]]), 1)
        blob = json.dumps({"entries": second.entries}) + (self.tmp / "example.com" / "dehashed.json").read_text()
        raiox_helpers.assert_no_secrets(blob)
        self.assertEqual(second.entries[0]["password_masked"], mask_password(raiox_helpers.RAW_PASSWORD))
        self.assertNotIn("password", second.entries[0])
        self.assertTrue(second.entries[0]["has_hash"])
        self.assertNotIn(raiox_helpers.SECRET_KEY, blob)

    def test_missing_key_is_skipped(self):
        result = self._client(api_key="").search_domain("example.com")
        self.assertEqual(result.status, "skipped")
        self.assertEqual(result.requests, 0)
        self.assertEqual(self.transport.calls, [])
        self.assertFalse((self.tmp / "example.com" / "dehashed.json").exists())

    def test_http_errors_are_not_cached(self):
        for status, snippet in ((401, "401"), (403, "crédito"), (429, "429")):
            transport = raiox_helpers.MapTransport([
                {"method": "POST", "match": "api.dehashed.com", "status": status, "body": {"error": "nope"}},
            ])
            cache = DomainCache(self.tmp / str(status), "example.com", ttl_hours=24, clock=lambda: self.clock["now"])
            result = DehashedClient(transport, cache, api_key=raiox_helpers.SECRET_KEY).search_domain("example.com")
            self.assertEqual(result.status, "failed", status)
            self.assertIn(snippet, result.detail)
            self.assertFalse((self.tmp / str(status) / "example.com" / "dehashed.json").exists())
            self.assertNotIn(raiox_helpers.SECRET_KEY, result.detail)

    def test_expired_cache_searches_again(self):
        self._client().search_domain("example.com")
        self.assertEqual(len(self.transport.calls), 1)
        self.clock["now"] = raiox_helpers.FIXED + timedelta(hours=48)
        again = self._client().search_domain("example.com")
        self.assertFalse(again.cached)
        self.assertEqual(len(self.transport.calls), 2)

    def test_mask_short_passwords(self):
        self.assertEqual(mask_password(""), "")
        self.assertEqual(mask_password("ab"), "**")
        self.assertEqual(mask_password("abc"), "a*c")


if __name__ == "__main__":
    unittest.main()
