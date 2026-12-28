"""FC-43d1: a person's signed-in session may use the Fleet requalify controls, and a failed or revoked check can be retried."""
from __future__ import annotations

import json
import os
import unittest
from datetime import timedelta
from unittest.mock import patch

from forgecommand import fleet_requalify as fr
from tests import fast_fixtures
from tests.password_world import GOOD, PasswordWorld
from tests.test_f053_fleet_coverage import LUNA, TwoModelWorld
from tests.test_f053_fleet_coverage import MissingRecordTests
from tests.test_admin_pages import run_node
from tests.test_fleet_admin_card import FLEET as ADMIN_FLEET_STUBS, NODE as ADMIN_NODE_HARNESS
from tests.test_fleet_requalify import FakeRun

FLEET_INTENTS = (("fleet.requalify", "fleet"), ("fleet.activate_requalified", "rj-" + "a" * 16), ("fleet.requalify_cancel", "rj-" + "a" * 16), ("fleet.release_hold", "example-endpoint"))


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class SessionDoorTests(PasswordWorld):
    def reading(self, person: str, intent: str, target: str) -> int:
        return self.get(f"/api/v1/intents/precondition?type={intent}&target={target}", self.people[person])[0]

    def test_a_signed_in_administrator_is_allowed_every_fleet_control(self) -> None:
        admin = self.use(self.sign_up("Alex", GOOD))
        for intent, target in FLEET_INTENTS:
            with self.subTest(intent=intent):
                self.assertEqual(200, self.reading(admin, intent, target))

    def test_a_signed_in_administrator_posting_a_fleet_control_passes_the_authority_check(self) -> None:
        admin = self.use(self.sign_up("Alex", GOOD))
        for intent, target in FLEET_INTENTS:
            with self.subTest(intent=intent):
                params = {"plan_digest": "a" * 64} if intent == "fleet.activate_requalified" else {}
                envelope = self.service.new_envelope(intent, target, params, idempotency_key="k-" + os.urandom(6).hex(), precondition_digest="a" * 64)
                status, _headers, body = self.post(envelope, self.people[admin])
                self.assertEqual((412, "precondition_failed"), (status, body["error"]), body)   # past the authority check, stopped only by the stale digest

    def test_the_actions_a_signed_in_administrators_session_is_served_draw_the_admin_fleet_button(self) -> None:
        """FC-31.9f (G4): no stubbed permission list.  The session the controller serves to a real signed-in administrator goes to the real Admin and Fleet scripts."""
        answer = self.sign_up("Alex", GOOD)
        status, _headers, session = self.get("/api/v1/session", answer["session"])
        self.assertEqual(200, status, session)
        self.assertTrue(session["admin"])
        self.assertIn("fleet.requalify", session["actions"])
        for code, label in (("RETRY_FAILED", "Requalify and activate"), ("FIRST_ACTIVATION", "Qualify and activate")):
            with self.subTest(code=code):
                seen = run_node(self, ADMIN_NODE_HARNESS + ADMIN_FLEET_STUBS + "(async()=>{const out={};\nALLOWED=" + json.dumps(session["actions"]) + ";"
                                "boot(ROUTES(RQ(ELIG('" + code + "',true,'Because.')),FLEETBODY));await sleep(120);"
                                "out.buttons=buttons(E('fleet-notice')).map(b=>b.textContent);out.notice=said_('fleet-notice');console.log(JSON.stringify(out));process.exit(0);})();", "admin.js")
                self.assertEqual([label], seen["buttons"], seen["notice"])

    def test_a_signed_in_person_whose_account_is_disabled_is_refused_every_fleet_control(self) -> None:
        self.use(self.sign_up("Alex", GOOD))
        reviewer = self.use(self.sign_up("team-reviewer", GOOD))
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        for intent, target in FLEET_INTENTS:
            with self.subTest(intent=intent):
                self.assertEqual(403, self.reading(reviewer, intent, target))


class RetryWorld(TwoModelWorld):
    """Fleet B (two models) is active; the second model's PASS is left out of the activation, as found live."""

    starting_point = MissingRecordTests.starting_point

    def failed_state(self) -> str:
        dropped = self.starting_point()
        self.store(self.rec(self.manifest, LUNA, "qual-luna-fail", result="FAIL", observed=self.now - timedelta(minutes=1)))
        return dropped

    def shown(self, dropped: str) -> dict:
        with self.snapshot_without(dropped):
            return self.assessment()

class RetryTests(RetryWorld):
    """A person retrying a check: failed or revoked evidence for the exact identity and role is eligible; anything unreadable still blocks."""

    def test_the_order_of_the_causes_one_button_can_fix(self) -> None:
        self.assertEqual((fr.MISSING, fr.RETRY_REVOKED, fr.RETRY_FAILED, fr.BUILD_MISMATCH, fr.EXPIRED, fr.EXPIRING, fr.FIRST_ACTIVATION), fr.ELIGIBLE_CAUSES)

    def test_a_failed_check_is_a_retry_and_says_so_in_plain_words(self) -> None:
        found = self.shown(self.failed_state())
        self.assertEqual((fr.RETRY_FAILED, True), (found["code"], found["eligible"]))
        self.assertEqual({LUNA: fr.RETRY_FAILED}, {entry["endpoint_id"]: entry["cause"] for entry in found["endpoints"] if entry["cause"] != fr.NOTHING_TO_DO})
        self.assertIn(f"The last qualification check of {LUNA} failed", found["reason"])
        self.assertIn("runs the full check again", found["reason"])
        self.assertIn("Nothing changes until you activate", found["reason"])
        self.assertEqual([], found["steps"])

    def test_a_revoked_record_is_a_retry_and_stays_revoked(self) -> None:
        dropped = self.starting_point()
        self.revoke_record(dropped)
        found = self.shown(dropped)
        self.assertEqual((fr.RETRY_REVOKED, True), (found["code"], found["eligible"]))
        self.assertIn(f"A qualification of {LUNA} was revoked", found["reason"])
        self.assertIn("runs the full check again", found["reason"])
        self.assertIn("stays revoked and is not deleted", found["reason"])
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM qualification_events WHERE record_id=? AND event_type='REVOKED'", (dropped,))))

    def test_a_revoked_record_wins_over_a_failure_and_both_are_eligible(self) -> None:
        dropped = self.failed_state()
        self.revoke_record(dropped)
        self.assertEqual((fr.RETRY_REVOKED, True), tuple(self.shown(dropped)[key] for key in ("code", "eligible")))

    def test_a_failure_followed_by_a_later_pass_is_not_a_retry(self) -> None:
        dropped = self.starting_point()   # qual-luna is a PASS observed five minutes ago
        self.store(self.rec(self.manifest, LUNA, "qual-luna-early-fail", result="FAIL", observed=self.now - timedelta(minutes=10)))
        found = self.shown(dropped)
        self.assertEqual((fr.MISSING, True), (found["code"], found["eligible"]))   # the newest result is a PASS, so it is the old "no record in the Fleet" case, not a retry
        whole = self.assessment()   # with that PASS in the snapshot nothing is wrong at all
        self.assertEqual((fr.NOTHING_TO_DO, False), (whole["code"], whole["eligible"]))

    def test_unreadable_evidence_stays_blocking(self) -> None:
        dropped = self.failed_state()
        real = fr._time

        def unreadable(value, name):
            if name == "observed_at":
                raise ValueError("a time that cannot be read")
            return real(value, name)
        with patch.object(fr, "_time", unreadable):
            found = self.shown(dropped)
        self.assertEqual((fr.NO_VALID_RECORD, False), (found["code"], found["eligible"]))
        self.assertTrue(found["steps"])

    def test_a_retry_for_a_model_with_an_unknown_service_unit_is_not_offered(self) -> None:
        dropped = self.failed_state()
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body.pop("qualification_service_units")
        path.write_text(json.dumps(body))
        found = self.shown(dropped)
        self.assertEqual((fr.SERVICE_UNIT_UNKNOWN, False), (found["code"], found["eligible"]))

    def test_the_digest_moves_when_the_cause_moves(self) -> None:
        dropped = self.failed_state()
        failed = self.shown(dropped)
        self.assertEqual(failed["digest"], self.shown(dropped)["digest"])
        self.revoke_record("qual-luna-fail")
        revoked = self.shown(dropped)
        self.assertEqual((fr.RETRY_FAILED, fr.RETRY_REVOKED), (failed["code"], revoked["code"]))
        self.assertNotEqual(failed["digest"], revoked["digest"], "a precondition bound to the failed reading goes stale once the cause is revoked")

    def test_the_job_started_on_a_retry_runs_and_a_fresh_pass_counts_only_after_activation(self) -> None:
        dropped = self.failed_state()
        before = self.head_event()
        with self.snapshot_without(dropped):
            requalifier = self.requalifier(FakeRun(self))
            started = requalifier.start("local:uid:1000")
            self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
            self.assertEqual(fr.RETRY_FAILED, self.job(started["job_id"])["cause"])
            self.assertEqual({LUNA}, {request.endpoint_id for request in self.run.requests if request.endpoint_id == LUNA})
            waiting = self.assessment()
        self.assertEqual(before, self.head_event(), "nothing was activated by the check")
        self.assertEqual((fr.MISSING, True), (waiting["code"], waiting["eligible"]), "a passing result that nobody activated does not clear the notice (the Fleet still holds no record for the model)")
        result = requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.ACTIVATED, result["state"])
        self.assertEqual((fr.NOTHING_TO_DO, False), tuple(self.assessment()[key] for key in ("code", "eligible")))
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM qualification_records WHERE qualification_id='qual-luna-fail'")), "the old failed evidence stays")


class RetryPolicyTests(RetryWorld):
    @staticmethod
    def policy_edit(policies: dict) -> None:
        for profile in policies["profiles"].values():
            profile["require_qualified_dispatch"] = True
            profile["min_qualification_kind"] = "STANDARD"   # (the QUICK suite one button runs is below the minimum)

    def test_a_retry_under_a_policy_minimum_above_the_quick_suite_is_the_policy_minimum(self) -> None:
        dropped = self.failed_state()
        found = self.shown(dropped)
        self.assertEqual((fr.POLICY_MINIMUM, False), (found["code"], found["eligible"]))


if __name__ == "__main__":
    unittest.main()
