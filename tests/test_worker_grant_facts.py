"""the facts of a machine's own telemetry grant in the controller's reply to its report (WorkerService.report) and the worker's strict parser (worker.grants).

* A granted machine's reply carries ``grants`` with one item whose keys are exactly the protocol's telemetryGrantFacts; the item validates against the schema.
* Another machine's grant is never returned; an expired or revoked grant, no grant, no settings, or an endpoint that cannot be resolved give no item (and the report still succeeds).
* The reply never holds the endpoint's URL or host, whatever is in the controller's configuration.
* The parser accepts what the controller sends and refuses an unknown or missing field, a wrong type, a bad port or limit, an over-long string and a bad time.
"""
from __future__ import annotations

import json
import unittest
from types import SimpleNamespace

from forgecommand.errors import ConfigurationError
from forgecommand.machine_ca import fingerprint_of
from forgecommand.worker.grants import GrantFacts, parse_grants
from forgecommand.worker_protocol import validate
from forgecommand.worker_service import WorkerService
from tests.worker_world import AuthorityWorld, good_report

MACHINE, OTHER = "example-machine", "other-machine"
GRANT = {"endpoint_id": "local-model", "actor": "admin", "admin": True, "reason": "read its memory pressure while qualifying a model"}
KEYS = {"name", "model_identity", "served_model_id", "context_capacity", "max_output_tokens", "port", "expires_at"}
URL = "http://192.0.2.7:8791/v1"


def endpoint(**changes):
    values = {"endpoint_id": "local-model", "url": URL, "model_identity": "example-provider/example-model", "served_model_id": "example-model", "context_capacity": 65536,
              "max_output_tokens": 8192}
    return SimpleNamespace(**{**values, **changes})


class Settings:
    """What WorkerService asks of the controller's settings: one endpoint by id."""

    def __init__(self, *endpoints) -> None:
        self.endpoints = {item.endpoint_id: item for item in endpoints}

    def endpoint(self, endpoint_id: str):
        if endpoint_id not in self.endpoints:
            raise ConfigurationError(f"unknown configured inference endpoint: {endpoint_id}")
        return self.endpoints[endpoint_id]


class FactsWorld(AuthorityWorld):
    def setUp(self) -> None:
        super().setUp()
        answer, _ = self.enroll(MACHINE)
        self.who = self.enrollment.authenticate(fingerprint_of(answer["certificate_pem"]))
        other, _ = self.enroll(OTHER)
        self.other = self.enrollment.authenticate(fingerprint_of(other["certificate_pem"]))
        self.service = self.make_service(Settings(endpoint()))

    def make_service(self, settings) -> WorkerService:
        return WorkerService(self.db, self.enrollment, self.state / "runtime", clock=lambda: self.now, settings=settings)

    def report(self, who=None, service=None) -> dict:
        return (service or self.service).report(who or self.who, good_report())


class ReplyTests(FactsWorld):
    def test_a_granted_machine_gets_exactly_the_facts_of_its_grant(self) -> None:
        grant = self.enrollment.grant_telemetry(MACHINE, **GRANT)
        answer = self.report()
        self.assertEqual(1, len(answer["grants"]))
        item = answer["grants"][0]
        self.assertEqual(KEYS, set(item))
        self.assertEqual({"name": "local-model", "model_identity": "example-provider/example-model", "served_model_id": "example-model", "context_capacity": 65536,
                          "max_output_tokens": 8192, "port": 8791, "expires_at": grant["expires_at"]}, item)
        validate("telemetryGrantFacts", item)
        self.assertEqual((GrantFacts(**item),), parse_grants(answer))

    def test_no_url_or_host_is_ever_in_the_reply(self) -> None:
        self.enrollment.grant_telemetry(MACHINE, **GRANT)
        text = json.dumps(self.report())
        for word in ("192.0.2.7", "http://", "/v1", "url", "host", "identity_sources"):
            self.assertNotIn(word, text)

    def test_another_machines_grant_is_never_returned(self) -> None:
        self.enrollment.grant_telemetry(OTHER, **GRANT)
        self.assertNotIn("grants", self.report(self.who))
        self.assertEqual(1, len(self.report(self.other)["grants"]))
        self.enrollment.grant_telemetry(MACHINE, **{**GRANT, "days": 7})
        mine = self.report(self.who)["grants"][0]["expires_at"]
        theirs = self.report(self.other)["grants"][0]["expires_at"]
        self.assertNotEqual(mine, theirs, "each machine gets its own grant's end")

    def test_no_grant_gives_no_item(self) -> None:
        answer = self.report()
        self.assertTrue(answer["recorded"])
        self.assertNotIn("grants", answer)
        self.assertEqual((), parse_grants(answer))

    def test_an_expired_or_revoked_grant_gives_no_item(self) -> None:
        self.enrollment.grant_telemetry(MACHINE, **{**GRANT, "days": 1})
        self.assertIn("grants", self.report())
        self.advance(days=1)
        self.assertNotIn("grants", self.report(), "expiry is judged on the controller's clock")
        self.enrollment.grant_telemetry(MACHINE, **GRANT)
        self.assertIn("grants", self.report())
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.assertNotIn("grants", self.report())

    def test_facts_that_cannot_be_resolved_give_no_item_and_do_not_fail_the_report(self) -> None:
        self.enrollment.grant_telemetry(MACHINE, **GRANT)
        for label, settings in (("no settings", None), ("endpoint gone", Settings()), ("no port", Settings(endpoint(url="http://192.0.2.7/v1"))),
                                ("bad port", Settings(endpoint(url="http://192.0.2.7:99999/v1"))), ("no output limit", Settings(endpoint(max_output_tokens=None))),
                                ("empty identity", Settings(endpoint(model_identity="")))):
            with self.subTest(label):
                answer = self.report(service=self.make_service(settings))
                self.assertTrue(answer["recorded"])
                self.assertNotIn("grants", answer)
        self.assertIn("telemetry_challenge", self.report(), "the challenge is unaffected")


def facts(**changes) -> dict:
    return {**{"name": "local-model", "model_identity": "example-provider/example-model", "served_model_id": "example-model", "context_capacity": 65536,
               "max_output_tokens": 8192, "port": 8791, "expires_at": "2026-12-08T12:00:00+00:00"}, **changes}


class ParserTests(unittest.TestCase):
    def test_a_good_item_is_accepted_and_the_schema_agrees(self) -> None:
        self.assertEqual((GrantFacts(**facts()),), parse_grants({"grants": [facts()]}))
        self.assertEqual((), parse_grants({"grants": []}))
        self.assertEqual((), parse_grants({"state": "APPROVED"}))
        validate("telemetryGrantFacts", facts())

    def test_unknown_and_missing_fields_are_refused(self) -> None:
        for label, item in (("url", facts(url=URL)), ("extra", facts(identity_sources={})), ("lowercase key", {**facts(), "Port": 1})):
            with self.subTest(label), self.assertRaisesRegex(ConfigurationError, "unknown"):
                parse_grants({"grants": [item]})
        for key in KEYS:
            with self.subTest(missing=key), self.assertRaisesRegex(ConfigurationError, "missing"):
                parse_grants({"grants": [{k: v for k, v in facts().items() if k != key}]})

    def test_wrong_types_and_shapes_are_refused(self) -> None:
        for answer in (None, [], {"grants": {}}, {"grants": "x"}, {"grants": [facts(), facts()]}, {"grants": [None]}, {"grants": ["x"]}, {"grants": None}):
            with self.subTest(answer=answer), self.assertRaises(ConfigurationError):
                parse_grants(answer)
        for key, value in (("name", 5), ("model_identity", 5), ("served_model_id", ["x"]), ("context_capacity", "65536"), ("max_output_tokens", 8192.0), ("port", "8791"),
                           ("expires_at", 5), ("context_capacity", True), ("port", True)):
            with self.subTest(key=key, value=value), self.assertRaises(ConfigurationError):
                parse_grants({"grants": [facts(**{key: value})]})

    def test_bad_ports_limits_strings_names_and_times_are_refused(self) -> None:
        bad = {"port": (0, -1, 65536), "context_capacity": (0, -5, 100_000_001), "max_output_tokens": (0, 100_000_001),
               "model_identity": ("", "  ", "x" * 501), "served_model_id": ("", "x" * 501), "name": ("", "-x", "a b", "x" * 129, "a/b"),
               "expires_at": ("", "tomorrow", "2026-12-08T12:00:00", "2026-13-08T12:00:00+00:00", "2026-12-08T12:00:00+00:00" + "0" * 20)}
        for key, values in bad.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(ConfigurationError):
                    parse_grants({"grants": [facts(**{key: value})]})
                with self.subTest(schema=key, value=value), self.assertRaises(Exception):
                    validate("telemetryGrantFacts", facts(**{key: value}))

    def test_the_limits_of_range_are_accepted(self) -> None:
        item = facts(port=65535, context_capacity=100_000_000, max_output_tokens=1, model_identity="x" * 500, expires_at="2026-12-08T12:00:00Z")
        self.assertEqual(65535, parse_grants({"grants": [item]})[0].port)
        validate("telemetryGrantFacts", item)


if __name__ == "__main__":
    unittest.main()
