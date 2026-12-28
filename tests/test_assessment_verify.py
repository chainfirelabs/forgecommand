"""FC-27.1 verification pass (tester): adversarial checks of the assessment connection against the frozen contract (FC-27-CONTRACT.md, R1 to R5).

Each test states the required behaviour.  A test that fails here is a gap in the product code, reported to the caller; nothing under ``src/`` is changed by this file.

* Key secrecy: the key is resolved after the version check, never sent to a version that was not accepted, and its value is not returned in an answer.
* Address rules: translated and embedded forms of a refused address (NAT64, SIIT, 6to4, IPv4-compatible) are refused, as the contract requires.
* Settings: ``target_id`` and ``callback_url`` are refused at any depth and in any case, and the client refuses them too.
* The fake TestSecurity listens on 127.0.0.1 only.
"""
from __future__ import annotations

import ipaddress
import unittest
from unittest.mock import patch

from forgecommand import assessment_client as client_module
from forgecommand import mcp_probe
from forgecommand import oidc
from forgecommand.assessment_client import AssessmentClient
from forgecommand.assessment_connections import AssessmentInvalid, canonical_connection
from forgecommand.https_client import Response as HttpResponse
from forgecommand.key_store import KeyUnavailable
from tests import fast_fixtures
from tests.fixtures import fake_testsecurity as fake
from tests.fixtures.fake_testsecurity import KEY, TARGET_ONE, FakeTestSecurity
from tests.test_assessment_client import CONFIG, ClientWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def fake_response(body: bytes) -> HttpResponse:
    return HttpResponse(200, {"content-type": "application/json"}, body)


class Recorder:
    """A key store stand-in that records every resolve; it refuses, so nothing is ever sent with a key."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []

    def resolve(self, name: str, *, host: str | None = None, purpose: str = "api") -> object:
        self.calls.append((name, host))
        raise KeyUnavailable("recorded by the verification test")


def _settings_entry(config: dict) -> dict:
    return {"id": "assess-one", "name": "Assessment one", "owner": "alex", "scope": "deployment", "url": "https://testsecurity.example.test/api", "auth_key": "ts-key",
            "targets": ["target-one"], "profiles": [{"name": "quick-scan", "config": config}], "status": "registered"}


class VerifyClientTests(ClientWorld):
    # ----------------------------------------------------------------------------- 2. key secrecy
    def test_the_key_is_not_resolved_when_the_version_is_not_accepted(self) -> None:
        """Criterion 3 and key rule: the key is resolved after the version check, so a service of another major version never gets a key read."""
        server = self.service(version="5.0.0")
        recorder = Recorder()
        client = AssessmentClient(self.db, recorder, self.entry(server.url(host="localhost")), cloud=self.access, resolver=self.resolver)
        answer = client.list_targets()
        self.assertEqual(client_module.VERSION_UNSUPPORTED, answer.code)
        self.assertEqual([], recorder.calls, "the key store was asked for the key before the version was accepted")
        self.assertEqual([], server.keyed_requests())

    def test_the_problem_text_of_a_refusal_does_not_return_the_key_value_when_a_service_echoes_it(self) -> None:
        """Contract R3, Secrets: nothing secret in any outcome.  ``looks_secret`` does not match the fixed test key, so the echoed value would pass through ``Answer.problems``."""
        problems = client_module._problems({"detail": f"the value {KEY} is not a valid option"})
        self.assertFalse(any(KEY in item for item in problems), f"the key value came back in the problems: {problems!r}")

    def test_a_configuration_naming_target_id_is_refused_by_the_client_at_any_depth(self) -> None:
        """Contract R1/R2: target_id and callback_url are not allowed in a config.  The client refuses them at the top level only; a nested one is sent."""
        server = self.service()
        client = self.client(server)
        nested = {"tool_configs": [{"tool_id": fake.TOOL_ONE, "config": {"target_id": TARGET_ONE}}]}
        with self.assertRaises(ValueError):
            client.submit_run(TARGET_ONE, nested, idempotency_key="step-0001")
        self.assertEqual([], [item for item in server.requests if item["method"] == "POST"])

    def test_a_key_is_never_sent_over_plain_http_to_a_private_address_that_is_not_this_machine(self) -> None:
        """Contract R3: a key over plain http is only for loopback.  The version request (no key) is answered by a stub, so nothing real is contacted; no keyed request may be made."""
        self.resolutions["private.example.test"] = ["10.20.30.40"]
        recorder = Recorder()
        sent: list[tuple[str, bool]] = []

        def stub(url: str, *, headers=None, **_: object) -> object:
            keyed = bool(headers and client_module.KEY_HEADER in headers)
            sent.append((url, keyed))
            if keyed:
                raise AssertionError("a keyed request was made over plain http to a non-loopback address")
            return fake_response(b'{"status": "healthy", "version": "2.1.0"}')

        client = AssessmentClient(self.db, recorder, self.entry("http://private.example.test:9/api"), cloud=self.access, resolver=self.resolver)
        with patch.object(client_module.http, "request", side_effect=stub):
            answer = client.list_targets()
        self.assertEqual(client_module.KEY_UNUSABLE, answer.code)
        self.assertEqual([], recorder.calls)
        self.assertFalse(any(keyed for _, keyed in sent))
        self.assertNotIn(KEY, answer.words)


class VerifyAddressTests(unittest.TestCase):
    """Contract R3, Network: the refused address classes, and the translated forms of them."""

    TRANSLATED = (
        "64:ff9b::a9fe:a9fe",          # NAT64 (RFC 6052) of 169.254.169.254: a translator delivers it to the metadata service
        "64:ff9b:1::a9fe:a9fe",        # NAT64 local-use prefix of 169.254.169.254
        "::ffff:0:a9fe:a9fe",          # SIIT translated form of 169.254.169.254
        "::a9fe:a9fe",                 # IPv4-compatible form of 169.254.169.254
        "2002:a9fe:a9fe::",            # 6to4 carrying 169.254.169.254
    )

    def test_the_translated_forms_of_a_link_local_address_are_refused_as_the_address_itself(self) -> None:
        for literal in self.TRANSLATED:
            with self.subTest(address=literal):
                with self.assertRaises(mcp_probe._Stop) as caught:
                    mcp_probe.classify("https://meta.example.test/api", resolver=lambda host, port, timeout, value=literal: [value])
                self.assertEqual(mcp_probe.ADDRESS_REFUSED, caught.exception.outcome)

    def test_the_repository_already_has_a_translation_aware_check_that_the_client_could_reuse(self) -> None:
        """The reuse target exists (oidc's embedded-address unwrapping) and refuses the same forms, so FC-27.1 need not invent one."""
        for literal in self.TRANSLATED:
            with self.subTest(address=literal):
                self.assertIsNotNone(oidc.refused_address(literal))

    def test_a_name_with_one_translated_metadata_address_among_others_is_refused_as_a_whole(self) -> None:
        with self.assertRaises(mcp_probe._Stop) as caught:
            mcp_probe.classify("https://meta.example.test/api", resolver=lambda host, port, timeout: ["203.0.113.9", "64:ff9b::a9fe:a9fe"])
        self.assertEqual(mcp_probe.ADDRESS_REFUSED, caught.exception.outcome)


class VerifySettingsTests(unittest.TestCase):
    """Contract R1: config rules at any depth, in any case; unknown fields; secrets not echoed."""

    def test_target_id_and_callback_url_are_refused_at_any_depth_and_in_any_case(self) -> None:
        cases = {
            "deep list and object": {"tool_configs": [{"tool_id": "t", "config": {"a": [{"b": {"c": {"Target_ID": "x"}}}]}}]},
            "upper case callback": {"tool_configs": [{"tool_id": "t", "config": {"CALLBACK_URL": "https://example.test/cb"}}]},
            "top level target": {"target_id": "x"},
            "in a list item": {"tool_configs": [{"tool_id": "t", "config": {}}, {"callback_url": "https://example.test/cb"}]},
        }
        for label, config in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(AssessmentInvalid):
                    canonical_connection(_settings_entry(config))

    def test_a_profile_config_with_a_secret_looking_value_is_refused_without_echoing_it(self) -> None:
        secret = "sk-abcdefghijklmnopqrstuvwxyz0123456789"
        with self.assertRaises(AssessmentInvalid) as caught:
            canonical_connection(_settings_entry({"tool_configs": [{"tool_id": "t", "config": {"note": secret}}]}))
        self.assertNotIn(secret, str(caught.exception))

    def test_a_secret_in_a_profile_key_name_is_refused_without_echoing_it(self) -> None:
        secret = "sk-abcdefghijklmnopqrstuvwxyz0123456789"
        with self.assertRaises(AssessmentInvalid) as caught:
            canonical_connection(_settings_entry({secret: "x"}))
        self.assertNotIn(secret, str(caught.exception))


class VerifyFakeTests(unittest.TestCase):
    """Contract R5: the fake answers on 127.0.0.1 only."""

    def test_the_fake_listens_on_the_loopback_address_only(self) -> None:
        server = FakeTestSecurity()
        try:
            self.assertEqual("127.0.0.1", server.server.server_address[0])
            self.assertTrue(ipaddress.ip_address(server.server.server_address[0]).is_loopback)
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
