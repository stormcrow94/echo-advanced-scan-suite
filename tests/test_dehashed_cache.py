#!/usr/bin/env python3
"""Cache do DeHashed: duas buscas por domínio, senha mascarada, sem a chave no disco."""
from __future__ import annotations

import json
import os
import sys
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import raiox_helpers  # noqa: E402
from raiox.dehashed import DehashedClient, email_query, mask_password, mentions_query
from raiox.io import DomainCache


class DehashedCacheTest(unittest.TestCase):
    def setUp(self):
        os.environ.pop("DEHASHED_API_KEY", None)
        self.tmp = self._tmp()
        self.clock = {"now": raiox_helpers.FIXED}
        self.transport = raiox_helpers.MapTransport(raiox_helpers.dehashed_routes())
        self.cache = DomainCache(self.tmp, "example.com", ttl_hours=24, clock=lambda: self.clock["now"])

    def _tmp(self):
        import tempfile
        path = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(path, ignore_errors=True))
        return Path(path)

    def _client(self, api_key=raiox_helpers.SECRET_KEY, transport=None, cache=None):
        return DehashedClient(
            transport or self.transport,
            cache or self.cache,
            api_key=api_key,
            clock=lambda: self.clock["now"],
        )

    def test_two_searches_then_cache_and_masks_password(self):
        first = self._client().search_domain("example.com")
        second = self._client().search_domain("example.com")
        self.assertEqual(first.requests, 2)
        self.assertFalse(first.cached)
        self.assertEqual(first.total, 3)
        self.assertEqual(first.unique_emails, 3)
        self.assertEqual(first.mentions_total, 17999)
        self.assertEqual(second.requests, 0)
        self.assertTrue(second.cached)
        self.assertEqual(len(self.transport.calls), 2)
        email_body = json.loads(self.transport.calls[0]["body"].decode())
        mentions_body = json.loads(self.transport.calls[1]["body"].decode())
        self.assertEqual(email_body, {
            "query": email_query("example.com"),
            "page": 1,
            "size": 100,
            "wildcard": True,
            "regex": False,
            "de_dupe": True,
        })
        self.assertEqual(mentions_body["query"], mentions_query("example.com"))
        self.assertFalse(mentions_body["wildcard"])
        self.assertEqual(self.transport.calls[0]["headers"]["Dehashed-Api-Key"], raiox_helpers.SECRET_KEY)
        blob = json.dumps({"entries": second.entries, "mentions": second.mentions_total})
        blob += (self.tmp / "example.com" / "dehashed.json").read_text()
        raiox_helpers.assert_no_secrets(blob)
        self.assertEqual(second.entries[0]["password_masked"], mask_password(raiox_helpers.RAW_PASSWORD))
        self.assertNotIn("password", second.entries[0])
        self.assertTrue(all(item["email"].endswith("@example.com") for item in second.entries))

    def test_missing_key_is_skipped(self):
        result = self._client(api_key="").search_domain("example.com")
        self.assertEqual(result.status, "skipped")
        self.assertEqual(result.requests, 0)
        self.assertEqual(self.transport.calls, [])
        self.assertFalse((self.tmp / "example.com" / "dehashed.json").exists())

    def test_http_errors_on_the_email_search_are_not_cached(self):
        for status, snippet in ((401, "401"), (403, "crédito"), (429, "429")):
            transport = raiox_helpers.MapTransport([
                {"method": "POST", "match": "api.dehashed.com", "status": status, "body": {"error": "nope"}},
            ])
            cache = DomainCache(self.tmp / str(status), "example.com", ttl_hours=24, clock=lambda: self.clock["now"])
            result = DehashedClient(transport, cache, api_key=raiox_helpers.SECRET_KEY).search_domain("example.com")
            self.assertEqual(result.status, "failed", status)
            self.assertEqual(len(transport.calls), 1)
            self.assertIn(snippet, result.detail)
            self.assertFalse((self.tmp / str(status) / "example.com" / "dehashed.json").exists())
            self.assertNotIn(raiox_helpers.SECRET_KEY, result.detail)

    def test_mentions_failure_keeps_the_email_search(self):
        transport = raiox_helpers.MapTransport([
            {"method": "POST", "match": "api.dehashed.com", "body_has": "email:", "status": 200,
             "body": raiox_helpers.dehashed_email_payload()},
            {"method": "POST", "match": "api.dehashed.com", "body_has": "domain:", "status": 403,
             "body": {"error": "no credit"}},
        ])
        cache = DomainCache(self.tmp / "partial", "example.com", ttl_hours=24, clock=lambda: self.clock["now"])
        first = self._client(transport=transport, cache=cache).search_domain("example.com")
        self.assertEqual(first.status, "ok")
        self.assertEqual(first.requests, 2)
        self.assertEqual(first.unique_emails, 3)
        self.assertIsNone(first.mentions_total)
        self.assertIn("crédito", first.mentions_detail)
        stored = json.loads((self.tmp / "partial" / "example.com" / "dehashed.json").read_text())
        self.assertIn("email", stored["payload"])
        self.assertNotIn("mentions", stored["payload"])
        transport.routes[1] = {
            "method": "POST", "match": "api.dehashed.com", "body_has": "domain:", "status": 200,
            "body": raiox_helpers.dehashed_mentions_payload(),
        }
        before = len(transport.calls)
        second = self._client(transport=transport, cache=cache).search_domain("example.com")
        self.assertEqual(len(transport.calls) - before, 1)
        self.assertEqual(second.mentions_total, 17999)
        self.assertEqual(json.loads(transport.calls[-1]["body"].decode())["query"], "domain:example.com")

    def test_expired_cache_searches_again(self):
        self._client().search_domain("example.com")
        self.assertEqual(len(self.transport.calls), 2)
        self.clock["now"] = raiox_helpers.FIXED + timedelta(hours=48)
        again = self._client().search_domain("example.com")
        self.assertFalse(again.cached)
        self.assertEqual(len(self.transport.calls), 4)

    def test_mask_short_passwords(self):
        self.assertEqual(mask_password(""), "")
        self.assertEqual(mask_password("ab"), "**")
        self.assertEqual(mask_password("abc"), "a*c")


if __name__ == "__main__":
    unittest.main()
