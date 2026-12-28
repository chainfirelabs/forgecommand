"""P10-06: ``fleet.retry_activation``, the Admin page's "Try the activation again" after a failed or interrupted requalification.

The preview plans the activation from the recorded results; the apply plans again, refuses a changed digest, makes the event id itself and records the signed-in person.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from forgecommand import fleet_requalify as fr
from forgecommand import operator_commands as oc
from forgecommand.intents import IntentForbidden, IntentInvalid, IntentService, OperatorTokens, local_principal
from tests import fast_fixtures
from tests.test_fleet_requalify import Clock, RequalifyWorld
from tests.test_qualified_dispatch import ENDPOINT, iso

JOB = "rj-" + "a" * 16
OLD = "rj-" + "b" * 16


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class RetryWorld(RequalifyWorld):
    def setUp(self) -> None:
        super().setUp()
        self.clock = Clock()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, transport_provider=lambda: "acp")
        self.local = local_principal(Path(self.controller.settings.database).parent)
        self.service._requalifier_cache = self.requalifier(clock=self.clock)  # noqa: SLF001 - the test binds the service's requalifier and the retry id rule it pins
        self.activate({"expires": self.now + timedelta_days(20)})

    def insert_job(self, job_id: str = JOB, state: str = fr.FAILED, created: str | None = None, fleet_id: str = "fleet-one") -> str:
        now = created or iso(self.now)
        with self.controller.db.transaction() as connection:
            connection.execute(
                """INSERT INTO fleet_requalify_jobs(job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,dispatch_before_json,dispatch_changed_json,endpoints_json,message,created_at,updated_at,finished_at,trigger)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (job_id, state, fleet_id, self.manifest.digest, self.head_event(), "RETRY_FAILED", "someone", "{}", "[]", "[]", "It ended.", now, now, now, fr.ATTENDED))
        return job_id

    def preview(self, job_id: str = JOB, params: dict | None = None, principal=None) -> dict:
        return self.service.preview(principal or self.local, "fleet.retry_activation", job_id, {"reason": "retry", **(params or {})})

    def bound(self, job_id: str, params: dict, digest: str | None = None) -> dict:
        return self.service.new_envelope("fleet.retry_activation", job_id, params, precondition_digest=digest or self.service.precondition_digest("fleet.retry_activation", job_id, params))

    def send(self, job_id: str = JOB, reason: str = "the model server is back", digest: str | None = None, principal=None) -> dict:
        planned = self.preview(job_id)["preview"]["plan_digest"] if digest is None else digest
        return self.service.submit(principal or self.local, self.bound(job_id, {"plan_digest": planned, "reason": reason}))


def timedelta_days(days: int):
    from datetime import timedelta
    return timedelta(days=days)


class PreviewTests(RetryWorld):
    def test_the_preview_plans_from_the_recorded_results_and_names_the_fleet_models_and_digest(self) -> None:
        self.insert_job()
        shown = self.preview()
        preview = shown["preview"]
        self.assertIsNone(preview["blocked"])
        self.assertRegex(preview["plan_digest"], r"^[0-9a-f]{64}$")
        text = " ".join(preview["changes"])
        self.assertIn("Fleet fleet-one", text)
        self.assertIn(ENDPOINT, text)
        self.assertIn("expires", text)
        self.assertIn(preview["plan_digest"], text)
        planned = self.controller.plan_fleet_activation(fleet_id="fleet-one", confirmation_ids=["confirm-" + fr.FleetRequalifier._retry_run_id(JOB, self.head_event())])  # noqa: SLF001 - the test binds the service's requalifier and the retry id rule it pins
        self.assertEqual(planned["plan_digest"], preview["plan_digest"])      # the controller's own planner, from its records
        self.assertEqual("Activate Fleet fleet-one", preview["confirm_label"])

    def test_a_job_that_is_not_failed_or_interrupted_is_blocked(self) -> None:
        for index, state in enumerate((fr.NEEDS_PERSON, fr.DECLINED, fr.CANCELED)):
            with self.subTest(state=state):
                job_id = "rj-" + f"{index + 1:016x}"
                self.insert_job(job_id, state=state, created=iso(self.now + timedelta_days(index + 1)))      # each is the newest in its turn (a job is never changed once it has ended)
                blocked = self.preview(job_id)["preview"]["blocked"]
                self.assertIn("not failed or interrupted", blocked)
                self.assertIn("Next:", blocked)

    def test_only_the_newest_job_can_be_retried(self) -> None:
        self.insert_job(OLD, created=iso(self.now - timedelta_days(1)))
        self.insert_job(JOB)
        self.assertIsNone(self.preview(JOB)["preview"]["blocked"])
        blocked = self.preview(OLD)["preview"]["blocked"]
        self.assertIn("newer requalification", blocked)
        self.assertIn("Next:", blocked)

    def test_an_unknown_job_and_a_bad_target_are_refused(self) -> None:
        self.assertIn("No requalification", self.preview(JOB)["preview"]["blocked"])
        with self.assertRaises(IntentInvalid):
            self.preview("not-a-job")

    def test_a_plan_that_needs_a_workstation_confirmation_is_blocked_with_the_exact_commands(self) -> None:
        self.insert_job()
        original = self.controller.fleet_required_confirmation_types
        self.controller.fleet_required_confirmation_types = lambda plan: ["FLEET_ACTIVATION", "LAN_HTTP_DATA_BOUNDARY"]
        try:
            preview = self.preview()["preview"]
        finally:
            self.controller.fleet_required_confirmation_types = original
        blocked = preview["blocked"]
        self.assertIn("LAN_HTTP_DATA_BOUNDARY", blocked)
        base = "confirm-" + fr.FleetRequalifier._retry_run_id(JOB, self.head_event())  # noqa: SLF001 - the test binds the service's requalifier and the retry id rule it pins
        self.assertIn(f"forgecommand fleet plan-activate --fleet-id fleet-one --confirm-id {base} --confirm-id {base}-lan-http-data-boundary", blocked)
        self.assertIn("forgecommand fleet confirm-activation --confirmation-id", blocked)
        self.assertIn("--confirmation-type LAN_HTTP_DATA_BOUNDARY", blocked)
        self.assertEqual([], oc.placeholder_tokens(blocked), blocked)
        self.assertEqual(self.head_event(), self.head_event())
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM fleet_activation_events")))      # a preview writes nothing


class ApplyTests(RetryWorld):
    def test_apply_activates_once_with_the_person_as_actor_and_the_reason(self) -> None:
        self.insert_job()
        before = self.head_event()
        event_id = "activate-" + fr.FleetRequalifier._retry_run_id(JOB, before)  # noqa: SLF001 - the test binds the service's requalifier and the retry id rule it pins
        done = self.send(reason="  the model server is back  ")
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual(event_id, done["result"]["event_id"])
        self.assertNotEqual(before, self.head_event())
        row = self.controller.db.query("SELECT payload_json FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")[0]
        event = json.loads(row["payload_json"])
        self.assertEqual((event_id, "the model server is back"), (event["event_id"], event["reason"]))
        self.assertEqual(re.sub(r"[^A-Za-z0-9._-]", "-", self.local.principal_id), event["actor"])
        self.assertEqual(2, len(self.controller.db.query("SELECT 1 FROM fleet_activation_events")))
        # the same question again: the head moved, so what was shown is no longer true, and nothing more is written
        again = self.send(digest="0" * 64)
        self.assertEqual("FAILED", again["outcome"])
        self.assertEqual(2, len(self.controller.db.query("SELECT 1 FROM fleet_activation_events")))
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='FLEET_REQUALIFY_RETRY_ACTIVATED'"))

    def test_a_job_already_retried_is_shown_done_and_a_second_retry_writes_nothing(self) -> None:
        self.insert_job()
        self.assertEqual("SUCCEEDED", self.send()["outcome"])
        blocked = self.preview()["preview"]["blocked"]
        self.assertIn("already tried again", blocked)
        self.assertNotIn("collision", blocked)
        again = self.send(digest="0" * 64)
        self.assertEqual("FAILED", again["outcome"])
        self.assertIn("already tried again", again["error"]["message"])
        self.assertEqual(2, len(self.controller.db.query("SELECT 1 FROM fleet_activation_events")))

    def test_a_stale_plan_digest_is_refused_in_plain_words(self) -> None:
        self.insert_job()
        before = self.head_event()
        done = self.send(digest="f" * 64)
        self.assertEqual("FAILED", done["outcome"])
        self.assertIn("changed while you were looking", done["error"]["message"])
        self.assertIn("Next:", done["error"]["message"])
        self.assertEqual(before, self.head_event())

    def test_the_results_moving_after_the_preview_is_a_412_and_nothing_is_activated(self) -> None:
        from forgecommand.intents import IntentPreconditionFailed
        self.insert_job()
        shown = self.preview()
        digest = shown["precondition_digest"]
        self.insert_job("rj-" + "c" * 16, state=fr.INTERRUPTED, created=iso(self.now + timedelta_days(1)))      # a newer job appeared while the person looked
        before = self.head_event()
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.bound(JOB, {"plan_digest": shown["preview"]["plan_digest"], "reason": "retry"}, digest=digest))
        self.assertEqual(before, self.head_event())

    def test_a_job_that_is_not_failed_or_interrupted_or_not_newest_is_refused(self) -> None:
        self.insert_job(OLD, created=iso(self.now - timedelta_days(1)))
        self.insert_job(JOB, state=fr.DECLINED)
        before = self.head_event()
        for job_id, words in ((JOB, "not failed or interrupted"), (OLD, "newer requalification")):
            with self.subTest(job=job_id):
                done = self.send(job_id, digest="a" * 64)
                self.assertEqual("FAILED", done["outcome"])
                self.assertIn(words, done["error"]["message"])
        self.assertEqual(before, self.head_event())

    def test_a_plan_that_needs_a_workstation_confirmation_is_refused_by_the_apply(self) -> None:
        self.insert_job()
        digest = self.preview()["preview"]["plan_digest"]
        self.controller.fleet_required_confirmation_types = lambda plan: ["FLEET_ACTIVATION", "PROFILE_CHANGE"]
        before = self.head_event()
        done = self.send(digest=digest)
        self.assertEqual("FAILED", done["outcome"])
        self.assertIn("only at the workstation", done["error"]["message"])
        self.assertEqual(before, self.head_event())

    def test_the_reason_and_digest_are_required(self) -> None:
        self.insert_job()
        for params in ({"plan_digest": "a" * 64}, {"plan_digest": "a" * 64, "reason": "  "}, {"plan_digest": "a" * 64, "reason": "x" * 501}, {"plan_digest": "short", "reason": "r"},
                       {"plan_digest": "a" * 64, "reason": "r", "actor": "someone-else"}):
            with self.subTest(params=params), self.assertRaises(IntentInvalid):
                self.service.submit(self.local, self.service.new_envelope("fleet.retry_activation", JOB, params, precondition_digest="a" * 64))


class AuthorityTests(RetryWorld):
    def test_the_intent_is_registered_like_its_siblings(self) -> None:
        from forgecommand import request_authority
        from forgecommand.intents import DASHBOARD_ACTIONS
        spec = self.service.specs["fleet.retry_activation"]
        sibling = self.service.specs["fleet.activate_requalified"]
        self.assertEqual((sibling.scope, sibling.human_only, sibling.admin), (spec.scope, spec.human_only, spec.admin))
        self.assertEqual(("fleet:requalify", True), (spec.scope, spec.human_only))
        self.assertEqual(request_authority.INTENT_ACCESS["fleet.activate_requalified"], request_authority.INTENT_ACCESS["fleet.retry_activation"])
        self.assertIn("fleet.retry_activation", DASHBOARD_ACTIONS)
        schema = (Path(__file__).resolve().parents[1] / "src/forgecommand/schemas/controller-intent-v1.schema.json").read_text()
        self.assertIn("fleet.retry_activation", schema)

    def test_a_principal_without_fleet_requalify_is_refused_by_the_server(self) -> None:
        self.insert_job()
        tokens = OperatorTokens(self.controller.db)
        issued = tokens.issue(principal_id="viewer", kind="human", scopes=["read"], expires_in_seconds=3600, actor="tester")
        viewer = tokens.authenticate(f"Bearer {issued['token']}")
        with self.assertRaises(IntentForbidden):
            self.preview(principal=viewer)
        before = self.head_event()
        with self.assertRaises(IntentForbidden):
            self.service.submit(viewer, self.bound(JOB, {"plan_digest": "a" * 64, "reason": "r"}, digest="a" * 64))
        self.assertEqual(before, self.head_event())

    def test_a_non_human_principal_is_refused(self) -> None:
        self.insert_job()
        tokens = OperatorTokens(self.controller.db)
        issued = tokens.issue(principal_id="robot", kind="automation", scopes=["read", "fleet:requalify"], expires_in_seconds=3600, actor="tester")
        robot = tokens.authenticate(f"Bearer {issued['token']}")
        with self.assertRaises(IntentForbidden):
            self.preview(principal=robot)
        with self.assertRaises(IntentForbidden):
            self.service.submit(robot, self.bound(JOB, {"plan_digest": "a" * 64, "reason": "r"}, digest="a" * 64))


if __name__ == "__main__":
    unittest.main()
