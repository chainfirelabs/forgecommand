"""FC-43e1: ``fleet.prepare_change`` (a person holds a model server before changing its model).

* Execute: the hold is set (reason PREPARING_CHANGE, source person) with one SET event; a hold of any other reason is refused ALREADY_HELD with no event; an endpoint outside the active Fleet is refused.
* The Fleet read shows, per manifest endpoint, ``hold`` and ``running`` (0 and 1), and nothing else about the server.
* Cancel: ``fleet.release_hold`` with a matching fresh observation releases the person's hold.
* Both intents: a signed-in administrator without a scoped token is allowed; a device that belongs to no account (even with project-edit scopes) is refused; no credential is refused; a stale digest is refused.
Everything runs in a throwaway tree over a fake model server; no live root, port 8765, 8766 or 8000.
"""
from __future__ import annotations

import sqlite3
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import cli
from forgecommand.credentials import SESSION_TOKEN_PREFIX
from forgecommand.errors import ConductorError
from forgecommand.intents import DASHBOARD_ACTIONS, TOKEN_PRESETS, IntentAuthenticationError, IntentForbidden, IntentPreconditionFailed, IntentService, Principal
from forgecommand.queries import QueryService
from forgecommand.request_authority import INTENT_ACCESS
from forgecommand.endpoint_prepare import prepare_facts
from forgecommand.fleet_requalify import running_claims
from forgecommand.runtime.omp import LEGACY_ALIASES
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID
from tests.account_world import SharingWorld
from tests.test_fc43_hold import ENDPOINT, HoldWorld

INTENTS = ("fleet.prepare_change", "fleet.release_hold")


class PrepareWorld(HoldWorld):
    def setUp(self) -> None:
        super().setUp()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, transport_provider=lambda: "acp")
        self.service.release_hold_seams = self.mcs()
        self.state_dir = Path(self.controller.settings.database).parent

    def submit(self, intent: str, target: str = ENDPOINT, *, digest: str | None = None) -> dict:
        digest = digest or self.service.precondition(intent, target, {})["precondition_digest"]
        return cli._submit_local(self.service, self.state_dir, intent, target, {}, precondition=digest)

    def holds(self) -> list[tuple[str, str, str]]:
        with self.controller.db.transaction(immediate=False) as connection:
            return [tuple(row) for row in connection.execute("SELECT reason_code,source,released_at IS NOT NULL FROM endpoint_holds WHERE endpoint_id=?", (ENDPOINT,))]

    def start_work(self) -> None:
        """One running claim on the endpoint (the same stand-in the watch tests use: dispatch, then the capability claim a started step holds)."""
        receipt = self.dispatch("D")
        self.controller.refresh_capabilities()
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,machine_id,dimension_vector_json,capacity_policy_digest) "
                               "VALUES(?,?,?,?,1,'ACTIVE','2026-11-05T12:00:00+00:00','local',?,?)", ("claim-D", PANE_ADAPTER_ID + ":" + ENDPOINT, "D", receipt["attempt_id"], "{}", "0" * 64))

    def endpoint_read(self) -> dict:
        head = QueryService(self.controller.db.path).project("fleet", limit=50)["data"]["activation_head"]
        return next(item for item in head["endpoints"] if item["endpoint_id"] == ENDPOINT)


class PrepareChangeTests(PrepareWorld):
    def test_a_person_holds_the_endpoint_and_one_set_event_is_recorded(self) -> None:
        result = self.submit("fleet.prepare_change")
        self.assertEqual(("HELD", ENDPOINT, "PREPARING_CHANGE", 0), (result["status"], result["endpoint_id"], result["reason_code"], result["running"]))
        self.assertEqual([("PREPARING_CHANGE", "person", 0)], self.holds())
        events = self.hold_events()
        self.assertEqual(1, len(events))
        self.assertEqual(("SET", "person"), events[0][:2])
        self.assertTrue(events[0][2])      # a named actor

    def test_an_endpoint_already_held_for_any_reason_is_refused_with_its_words_and_no_event(self) -> None:
        self.hold_endpoint("MODEL_CHANGE_DETECTED", "watch")
        digest = self.service.precondition("fleet.prepare_change", ENDPOINT, {})["precondition_digest"]
        with self.assertRaises(ConductorError) as refused:
            self.submit("fleet.prepare_change", digest=digest)
        message = str(refused.exception)
        self.assertIn("ALREADY_HELD", message)
        self.assertIn("the model server's identity changed", message)
        self.assertEqual([("SET", "watch", "controller")], self.hold_events())
        self.assertEqual([("MODEL_CHANGE_DETECTED", "watch", 0)], self.holds())

    def test_an_endpoint_outside_the_active_fleet_is_refused_and_nothing_is_written(self) -> None:
        with self.assertRaises(ConductorError) as refused:
            self.submit("fleet.prepare_change", "not-in-the-fleet")
        self.assertIn("active Fleet does not include endpoint 'not-in-the-fleet'", str(refused.exception))
        self.assertIn("Nothing was changed", str(refused.exception))
        self.assertEqual([], self.hold_events())

    def test_the_fleet_read_shows_running_zero_and_one_and_the_hold(self) -> None:
        before = self.endpoint_read()
        self.assertEqual((None, 0), (before["hold"], before["running"]))
        self.start_work()
        self.assertEqual(1, self.endpoint_read()["running"])
        self.submit("fleet.prepare_change")
        after = self.endpoint_read()
        self.assertEqual(1, after["running"])
        self.assertEqual({"reason_code", "words", "source", "set_at"}, set(after["hold"]))
        self.assertEqual(("PREPARING_CHANGE", "person", "a person is preparing to change the model on it"), (after["hold"]["reason_code"], after["hold"]["source"], after["hold"]["words"]))
        self.assertNotIn("digest", " ".join(after))      # no digests or observation output among the endpoint's keys

    def test_running_counts_a_claim_under_either_pane_spelling_and_not_a_machine_claim(self) -> None:
        """The Fleet read, the prepare facts and the requalify drain count claims ``<adapter>:<endpoint>`` under both pane spellings.

        A claim ``...@<machine>`` runs on that machine's own model server, not on the server these counts guard, so they leave it out
        (a machine's server has its own hold key and end check).
        """
        self.start_work()
        for capability, machine, counted in ((f"{LEGACY_ALIASES[0]}:{ENDPOINT}", "local", 1), (f"{PANE_ADAPTER_ID}:{ENDPOINT}", "local", 1),
                                             (f"{PANE_ADAPTER_ID}:{ENDPOINT}@machine-one", "machine-one", 0)):
            with closing(sqlite3.connect(self.controller.db.path)) as connection:      # a raw connection: no capability row is needed under the other spellings
                connection.execute("UPDATE capability_claims SET capability_id=?,machine_id=? WHERE claim_id='claim-D'", (capability, machine))
                connection.commit()
            self.assertEqual(counted, self.endpoint_read()["running"], capability)
            self.assertEqual(counted, prepare_facts(self.controller.db, ENDPOINT)["running"], capability)
            self.assertEqual(counted, running_claims(self.controller.db, [ENDPOINT]), capability)
            self.assertEqual(counted, running_claims(self.controller.db, [ENDPOINT], machine_id=machine), capability)

    def test_the_digest_moves_when_the_hold_or_the_running_work_changes(self) -> None:
        first = self.service.precondition("fleet.prepare_change", ENDPOINT, {})["precondition_digest"]
        self.start_work()
        second = self.service.precondition("fleet.prepare_change", ENDPOINT, {})["precondition_digest"]
        self.assertNotEqual(first, second)
        self.submit("fleet.prepare_change", digest=second)
        self.assertNotEqual(second, self.service.precondition("fleet.prepare_change", ENDPOINT, {})["precondition_digest"])
        with self.assertRaises(IntentPreconditionFailed):
            self.submit("fleet.prepare_change", digest=first)

    def test_cancel_by_release_hold_with_a_matching_observation_releases_it(self) -> None:
        self.submit("fleet.prepare_change")
        result = self.submit("fleet.release_hold")
        self.assertEqual("RELEASED", result["status"])
        self.assertEqual([("PREPARING_CHANGE", "person", 1)], self.holds())
        self.assertEqual(["SET", "RELEASED"], [event[0] for event in self.hold_events()])
        self.assertIsNone(self.endpoint_read()["hold"])


class AuthorityTests(SharingWorld):
    def setUp(self) -> None:
        super().setUp()
        self.set_up_accounts()

    def envelope(self, intent: str, digest: str | None = None):
        return self.service.new_envelope(intent, ENDPOINT, {}, precondition_digest=digest)

    def test_both_intents_are_system_controls_for_a_person_and_dashboard_actions(self) -> None:
        for intent in INTENTS:
            with self.subTest(intent=intent):
                self.assertEqual(("system", None), INTENT_ACCESS[intent])
                self.assertTrue(self.service.specs[intent].human_only)
                self.assertEqual("fleet:requalify", self.service.specs[intent].scope)
                self.assertIn(intent, DASHBOARD_ACTIONS)

    def test_a_signed_in_administrator_without_a_scoped_token_is_allowed(self) -> None:
        self.token_principal("root-session", "human", "read")
        self.accounts.attach("root-session", "Root", actor="test")
        session = Principal("root-session", "human", frozenset(TOKEN_PRESETS["dashboard-actions"]), "token", SESSION_TOKEN_PREFIX + "abc123", "session")
        for intent in INTENTS:
            with self.subTest(intent=intent):
                self.service._authorize(session, self.envelope(intent), self.service.specs[intent])      # raises when refused

    def test_a_device_that_belongs_to_no_account_is_refused_even_with_edit_scopes(self) -> None:
        carol = self.principal("carol-phone")
        self.assertIn("task:cancel", carol.scopes)      # (the project-edit scopes the ordinary token carries)
        for intent in INTENTS:
            with self.subTest(intent=intent):
                with self.assertRaisesRegex(IntentForbidden, "changes the whole system"):
                    self.service._authorize(carol, self.envelope(intent), self.service.specs[intent])

    def test_no_credential_is_refused(self) -> None:
        with self.assertRaises(IntentAuthenticationError):
            self.tokens.authenticate(None)

    def test_a_stale_digest_is_refused_for_an_authorized_person(self) -> None:
        for intent in INTENTS:
            with self.subTest(intent=intent):
                with self.assertRaises(IntentPreconditionFailed):
                    self.service.submit(self.principal("root-phone"), self.envelope(intent, "a" * 64))


if __name__ == "__main__":
    unittest.main()
