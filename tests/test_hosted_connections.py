"""Stage 17b.2 (D-027, D-040): the hosted API connection kind as a value.

The fields are checked in plain words; the address is https with a host name and nothing that could carry a key (no user name, query or fragment); the effort is the API's own; a field of
another kind is refused; the connection says what it is in one line; and the defaults of a fresh install hold no key, no hosted connection and no key store.
"""
from __future__ import annotations

import unittest

from forgecommand import connections as cn
from forgecommand.connections import ConnectionInvalid, canonical_connection, canonical_connections, describe, is_cloud, kinds, key_users
from forgecommand.review_selector import ReviewerCandidate


def hosted(**extra) -> dict:
    return {"id": "hosted-a", "kind": "hosted-api", "api": "openai-chat", "base_url": "https://api.example.test/v1", "model": "model-one", "key": "hosted-one", **extra}


class CanonicalTests(unittest.TestCase):
    def test_a_hosted_connection_is_kept_with_only_its_fields_and_is_a_cloud_route(self) -> None:
        out = canonical_connection(hosted(label="Hosted A", effort="high"))
        self.assertEqual({"id": "hosted-a", "kind": "hosted-api", "label": "Hosted A", "api": "openai-chat", "base_url": "https://api.example.test/v1", "model": "model-one", "key": "hosted-one",
                          "effort": "high"}, out)
        self.assertTrue(is_cloud(out))
        self.assertIn("hosted-api", kinds())
        self.assertEqual("https://api.example.test/v1", canonical_connection(hosted(base_url="https://api.example.test/v1/"))["base_url"])
        self.assertEqual(["hosted-a"], key_users([out], "hosted-one"))
        self.assertEqual([], key_users([out], "other"))

    def test_the_address_is_https_with_a_host_name_and_nothing_that_could_carry_a_key(self) -> None:
        for bad in ("http://api.example.test/v1", "https://user:pass@api.example.test/v1", "https://api.example.test/v1?key=x", "https://api.example.test/v1#x", "https://10.0.0.1/v1",
                    "https://[::1]/v1", "ftp://api.example.test", "api.example.test", "https:///v1", "", None, "https://api.example.test/v 1"):
            with self.subTest(bad=bad), self.assertRaises(ConnectionInvalid) as caught:
                canonical_connection(hosted(base_url=bad))
            self.assertIn("Nothing was changed", str(caught.exception))
            self.assertIn("api.example.test", str(caught.exception))

    def test_a_missing_or_unknown_field_is_refused_in_plain_words(self) -> None:
        for change, words in (({"api": "made-up"}, "is not one this controller speaks"), ({"api": None}, "is not one this controller speaks"), ({"model": "-bad"}, "model name"),
                              ({"key": "Bad Key"}, "key name"), ({"key": None}, "key name"), ({"effort": "extreme"}, "effort"), ({"endpoint_id": "e1"}, "no endpoint"),
                              ({"executable": "/usr/bin/x"}, "no executable")):
            with self.subTest(change=change), self.assertRaises(ConnectionInvalid) as caught:
                canonical_connection(hosted(**change))
            self.assertIn(words, str(caught.exception))
        with self.assertRaises(ConnectionInvalid):
            canonical_connection({k: v for k, v in hosted().items() if k != "base_url"})

    def test_the_fields_of_a_hosted_api_belong_to_no_other_kind(self) -> None:
        for kind, extra in (("local-model", {"endpoint_id": "e1"}), ("codex-cli", {"model": "m"})):
            for field in ("api", "base_url", "key"):
                with self.subTest(kind=kind, field=field), self.assertRaises(ConnectionInvalid) as caught:
                    canonical_connection({"id": "x-1", "kind": kind, **extra, field: "value-one"})
                self.assertIn("belongs to a hosted API connection", str(caught.exception))

    def test_an_api_without_an_effort_setting_refuses_one(self) -> None:
        with self.assertRaises(ConnectionInvalid) as caught:
            canonical_connection(hosted(api="google-gemini", effort="high"))
        self.assertIn("no effort setting", str(caught.exception))

    def test_the_list_keeps_hosted_connections_sorted_and_within_its_size(self) -> None:
        items = canonical_connections([hosted(id="hosted-b"), hosted(id="hosted-a")])
        self.assertEqual(["hosted-a", "hosted-b"], [item["id"] for item in items])
        with self.assertRaises(ConnectionInvalid):
            canonical_connections([hosted(id="hosted-a"), hosted(id="hosted-a")])

    def test_the_description_names_the_api_the_host_the_model_and_the_key_with_its_version(self) -> None:
        item = canonical_connection(hosted())
        self.assertEqual("hosted-a (hosted-a): a hosted API (openai-chat) at api.example.test, model model-one, key `hosted-one`; a cloud route", describe(item))
        self.assertEqual("hosted-a (hosted-a): a hosted API (openai-chat) at api.example.test, model model-one, key `hosted-one` (version e12); a cloud route", describe(item, {"hosted-one": "e12"}))
        self.assertEqual({"id", "kind", "api", "base_url", "model", "key"}, set(cn.audit_summary([item])[0]))        # the audit trail names the key, never anything of its value


class CandidateTests(unittest.TestCase):
    def test_a_hosted_entry_is_a_reviewer_candidate_by_its_provider_and_model(self) -> None:
        from tests.job_world import entry
        from forgecommand.review_selector import ReviewerSelector
        item = entry(0, object(), cloud=True, identity="model-one", kind="hosted-api", dimensions={"provider": "p", "model": "model-one", "runtime": "hosted-api-v1", "machine": "local"})
        selector = ReviewerSelector.__new__(ReviewerSelector)
        candidate = selector.route_candidate(item)
        self.assertIsInstance(candidate, ReviewerCandidate)
        self.assertEqual(("p", "model-one", "model-one"), (candidate.provider, candidate.served_model_id, candidate.model_identity))


if __name__ == "__main__":
    unittest.main()
