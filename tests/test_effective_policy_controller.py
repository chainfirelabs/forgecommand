"""Stage 11A: effective policy wired into claims, retries, review, integration, and publication."""
from __future__ import annotations

import json
import sqlite3
import unittest
from datetime import UTC, datetime
from unittest.mock import Mock

from forgecommand.controller import Controller
from forgecommand.errors import ConductorError
from forgecommand.failures import FailureClass
from forgecommand.profiles import EffectivePolicy, effective_policy_for
from forgecommand.states import TaskState
from forgecommand.structured_agents import StructuredReview
from tests.review_world import ReviewWorld
from tests.test_capacity import CapacityFixture, pool
from tests.test_machine_dispatch import REPOSITORY
from tests.test_profiles import operating
import tests.test_slice7_receipts as receipts
from tests.environment_advance_fixture import reload_controller
from tests import fast_fixtures, policy_helpers
from tests.job_world import LegacyReviewRouter


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OperatingProfileHelpers:
    """Writes an operating profile into the live policy body and points the test repository's profile at it."""

    def profile_name(self) -> str:
        return self.controller._repository_policy_profile(REPOSITORY)

    def use_operating(self, profile_id: str = "tight-v1", **sections) -> None:
        body = self.controller.policy_body
        body.setdefault("operating_profiles", {})[profile_id] = operating(profile_id, **sections)
        body["profiles"][self.profile_name()]["operating_profile"] = profile_id

    def clear_operating(self) -> None:
        self.controller.policy_body["profiles"][self.profile_name()].pop("operating_profile", None)

    def recorded(self, digest: str) -> EffectivePolicy:
        row = self.controller.db.query("SELECT payload_json FROM effective_policies WHERE digest=?", (digest,))[0]
        return EffectivePolicy.from_payload(json.loads(row["payload_json"]))

    def attempt_digest(self, attempt_id: str) -> str | None:
        return self.controller.db.query("SELECT effective_policy_digest FROM attempts WHERE attempt_id=?", (attempt_id,))[0][0]


class ClaimEligibilityTests(OperatingProfileHelpers, CapacityFixture):
    def setUp(self) -> None:
        super().setUp()
        self.onboard()

    def capability_row(self):
        return self.controller.db.query("SELECT model_identity,runtime_adapter,machine_id FROM worker_capabilities WHERE machine_id='remote-one'")[0]

    def test_identity_overlay_changes_nothing_and_the_attempt_records_a_policy(self) -> None:
        receipt = self.dispatch_next("plain")
        digest = self.attempt_digest(receipt["attempt_id"])
        self.assertEqual(64, len(digest))
        self.assertEqual(effective_policy_for(self.controller.policy_body, self.profile_name()).digest, digest)
        self.assertIsNone(self.recorded(digest).operating_profile_id)
        self.assertEqual(1, len(self.claims()))

    def test_allowlists_are_checked_against_the_claim_dimension_vector(self) -> None:
        row = self.capability_row()
        self.use_operating(allowlists={"machine": ["remote-one"], "runtime": [row["runtime_adapter"]], "model": [row["model_identity"]]})
        receipt = self.dispatch_next("allowed")
        self.assertEqual(["remote-one"], list(self.recorded(self.attempt_digest(receipt["attempt_id"])).allowlists["machine"]))
        stored = json.loads(self.claims()[0]["dimension_vector_json"])["dimensions"]
        self.assertEqual("remote-one", stored["machine"])
        for dimension, allowed in (("machine", ["elsewhere"]), ("runtime", ["no-such-runtime"]), ("model", ["no-such-model"]), ("provider", ["no-such-provider"]), ("machine", [])):
            with self.subTest(dimension=dimension, allowed=allowed):
                self.use_operating(allowlists={dimension: allowed})
                task_id = self.task(f"denied-{dimension}-{len(allowed)}")
                with self.assertRaisesRegex(ConductorError, "operating_profile_denied.*(No claim was made|Pick an allowed)") as caught:
                    self.controller.dispatch_task(task_id)
                self.assertIn(dimension, str(caught.exception))
                self.assertEqual(1, len(self.claims()), "a refused claim creates no claim")
                self.assertEqual([], self.controller.db.query("SELECT * FROM workers WHERE worker_id LIKE ?", (f"%{task_id}%",)))

    def test_an_invalid_operating_policy_refuses_new_claims_and_attempts_with_a_plain_reason(self) -> None:
        receipt = self.dispatch_next("before")
        attempts_before = len(self.controller.db.query("SELECT 1 FROM attempts"))
        profile = self.controller.policy_body["profiles"][self.profile_name()]
        cases = {
            "unknown profile key": lambda: profile.update(bogus_flag=True),
            "dangling operating reference": lambda: profile.update(operating_profile="ghost-v1"),
            "unknown operating key": lambda: (self.use_operating(), self.controller.policy_body["operating_profiles"]["tight-v1"].update(secret_switch=True)),
            "wrong flag type": lambda: profile.update(workers_can_push="no"),
        }
        for label, break_it in cases.items():
            with self.subTest(label):
                snapshot = json.loads(json.dumps(self.controller.policy_body))
                break_it()
                task_id = self.task("refused-" + label.split()[0] + str(len(label)))
                with self.assertRaisesRegex(ConductorError, "operating_profile_invalid.*No new work is claimed"):
                    self.controller.dispatch_task(task_id)
                self.assertEqual(attempts_before, len(self.controller.db.query("SELECT 1 FROM attempts")), "no attempt was created")
                self.assertEqual(1, len(self.claims()))
                self.controller.policy_body.clear()
                self.controller.policy_body.update(snapshot)
                self.controller.policy.profiles = self.controller.policy_body["profiles"]
                profile = self.controller.policy_body["profiles"][self.profile_name()]
        self.assertIsNotNone(receipt)

    def test_overlay_capacity_pools_add_to_the_capacity_policy(self) -> None:
        self.use_operating(capacity_pools=[pool("operating-machine-cap", selector={"machine": ["remote-one"]}, limit=1)])
        self.dispatch_next("first")
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:operating-machine-cap"):
            self.dispatch_next("second")
        self.assertEqual(1, len(self.claims()))
        self.clear_operating()
        self.dispatch_next("third")  # the capacity policy file itself never changed

    def test_a_pool_id_that_clashes_with_the_capacity_policy_refuses(self) -> None:
        self.set_policy({"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "p", "pools": [pool("shared", limit=9)]})
        self.use_operating(capacity_pools=[pool("shared", limit=1)])
        with self.assertRaisesRegex(ConductorError, "operating_profile_invalid.*repeats capacity pool"):
            self.dispatch_next("clash")

    def test_limits_cap_the_task_packet_but_never_raise_it(self) -> None:
        self.use_operating(limits={"runtime_limit_seconds": 120, "turn_limit": 7, "context_limit": 4096, "attempt_limit": 2})
        receipt = self.dispatch_next("limited")
        packet = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0][0])
        self.assertEqual((120, 7, 4096, 2), (packet["runtime_limit"], packet["turn_limit"], packet["context_limit_or_equivalent"], packet["attempt_limit"]))
        self.use_operating(limits={"runtime_limit_seconds": 99999, "turn_limit": 99999, "context_limit": 10**9, "attempt_limit": 99})
        other = self.dispatch_next("not-raised")
        packet = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE attempt_id=?", (other["attempt_id"],))[0][0])
        self.assertEqual((3600, 20, 65536, 3), (packet["runtime_limit"], packet["turn_limit"], packet["context_limit_or_equivalent"], packet["attempt_limit"]))

    def test_an_attempt_limit_cap_stops_a_second_attempt(self) -> None:
        self.use_operating(limits={"attempt_limit": 1})
        task_id = self.task("one-shot")
        first = self.controller.create_attempt(task_id)
        with self.controller.db.transaction() as connection:      # the first attempt really started and ended; a step that never started would not count
            connection.execute("UPDATE attempts SET status='FAILED',started_at=? WHERE attempt_id=?", ("2026-11-18T00:00:00+00:00", first["attempt_id"]))
        with self.assertRaisesRegex(ConductorError, "attempt limit reached"):
            self.controller.create_attempt(task_id)


class RecordedPolicyTests(OperatingProfileHelpers, ReviewWorld):
    def now(self) -> datetime:
        return datetime.now(UTC)

    def router(self) -> Mock:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview("PASS", "bounded review", (), ()), "CODEX", "gpt-5.6-sol")
        self.controller.review_router = router
        return router

    def record_failure(self, receipt: dict, failure_class: FailureClass = FailureClass.TIMEOUT) -> dict:
        with self.db.transaction() as connection:
            return self.controller._record_failure_in_transaction(
                connection, task_id=receipt["task_id"], attempt_id=receipt["attempt_id"], failure_class=failure_class, reason="test", observed=self.now())

    def test_recorded_policy_is_identical_across_rows_and_survives_a_configuration_change(self) -> None:
        self.set_policy([self.rule("det", "DETERMINISTIC_ONLY")])
        self.use_operating(review={"minimum_mode": "DETERMINISTIC_ONLY"}, retry={"TIMEOUT": {"max_retries": 5}})
        receipt = self.candidate_attempt()
        digest = self.attempt_digest(receipt["attempt_id"])
        original = effective_policy_for(self.controller.policy_body, self.profile_name())
        self.assertEqual(original.digest, digest)
        # The operator now rewrites the configuration: a different profile, different retry caps.
        self.use_operating("other-v1", retry={"TIMEOUT": {"max_retries": 0}}, requirements={"human_approval": True})
        replacement = effective_policy_for(self.controller.policy_body, self.profile_name())
        self.assertNotEqual(original.digest, replacement.digest)
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        retry = self.record_failure(receipt)
        self.assertEqual(digest, self.decision_row(receipt["attempt_id"])["effective_policy_digest"])
        self.assertEqual(digest, retry["effective_policy_digest"])
        self.assertEqual("RETRY", retry["action"], "the retry cap came from the recorded policy, not today's configuration")
        # The old digest is still in the ledger, unchanged, next to any later one.
        self.assertEqual(original.payload_json(), self.db.query("SELECT payload_json FROM effective_policies WHERE digest=?", (digest,))[0][0])
        later = self.candidate_attempt("later-task")
        later_digest = self.attempt_digest(later["attempt_id"])
        self.assertEqual(replacement.digest, later_digest)
        self.assertEqual({digest, later_digest}, {row[0] for row in self.db.query("SELECT digest FROM effective_policies WHERE digest IN (?,?)", (digest, later_digest))})
        self.assertEqual("FAIL", self.record_failure(later)["action"], "the later attempt carries the later, tighter cap")

    def test_review_rule_is_raised_to_the_operating_profile_minimum(self) -> None:
        self.set_policy([self.rule("det", "DETERMINISTIC_ONLY")])
        self.use_operating(review={"minimum_mode": "CROSS_MODEL"})
        receipt = self.candidate_attempt()
        self.router()  # a primary reviewer from a different provider and model
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("PASS", outcome["outcome"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("CROSS_MODEL", "det+floor", "MODEL_DISTINCT"), (decision["mode"], decision["rule_id"], decision["independence_basis"]))
        self.assertEqual(self.attempt_digest(receipt["attempt_id"]), decision["effective_policy_digest"])

    def test_without_an_overlay_the_rule_is_unchanged(self) -> None:
        self.set_policy([self.rule("det", "DETERMINISTIC_ONLY")])
        receipt = self.candidate_attempt()
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("DETERMINISTIC_ONLY", "det"), (decision["mode"], decision["rule_id"]))
        self.assertEqual(self.attempt_digest(receipt["attempt_id"]), decision["effective_policy_digest"])

    def test_an_overlay_can_withdraw_but_never_grant_the_no_model_permission(self) -> None:
        match = {"risk": ["LOW"], "max_changed_files": 2, "max_changed_bytes": 4096}
        self.set_policy([self.rule("tiny", "NO_MODEL_REVIEW", match=match)], permit_no_model_review=True)
        self.use_operating(permissions={"allow_no_model_review": False})
        receipt = self.candidate_attempt(path="docs/feature.md")
        self.controller.run_automated_review(receipt["attempt_id"])
        self.assertIn("does not permit skipping model review", self.decision_row(receipt["attempt_id"])["findings_json"])
        self.set_policy([self.rule("tiny", "NO_MODEL_REVIEW", match=match)])
        self.controller.policy_body["profiles"][self.profile_name()].pop("allow_no_model_review")
        self.use_operating("grant-v1", permissions={"allow_no_model_review": True})
        other = self.candidate_attempt("grant-task", path="docs/feature.md")
        self.controller.run_automated_review(other["attempt_id"])
        self.assertIn("does not permit skipping model review", self.decision_row(other["attempt_id"])["findings_json"])

    def test_retry_overlay_tightens_the_decision(self) -> None:
        loose = self.candidate_attempt("loose-task")
        self.assertEqual("RETRY", self.record_failure(loose)["action"])
        self.use_operating(retry={"TIMEOUT": {"max_retries": 0}})
        tight = self.candidate_attempt("tight-task")
        decision = self.record_failure(tight)
        self.assertEqual(("FAIL", self.attempt_digest(tight["attempt_id"])), (decision["action"], decision["effective_policy_digest"]))
        self.assertIn("retry budget exhausted", decision["reason"])

    def test_untrusted_policy_never_retries_on_its_own(self) -> None:
        receipt = self.candidate_attempt()
        with self.db.transaction() as connection:  # a pre-schema-37 attempt has no recorded policy
            connection.execute("UPDATE attempts SET effective_policy_digest=NULL WHERE attempt_id=?", (receipt["attempt_id"],))
        self.controller.policy_body["profiles"][self.profile_name()]["bogus"] = True
        decision = self.record_failure(receipt)
        self.assertEqual(("APPROVAL_REQUIRED", 1, None), (decision["action"], decision["approval_required"], decision["effective_policy_digest"]))
        self.assertIn("operating policy cannot be trusted", decision["reason"])

    def test_a_legacy_attempt_is_adopted_under_todays_composition_once(self) -> None:
        receipt = self.candidate_attempt()
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET effective_policy_digest=NULL WHERE attempt_id=?", (receipt["attempt_id"],))
        decision = self.record_failure(receipt)
        expected = effective_policy_for(self.controller.policy_body, self.profile_name()).digest
        self.assertEqual(expected, decision["effective_policy_digest"])
        self.assertEqual(expected, self.attempt_digest(receipt["attempt_id"]))

    def test_a_tampered_policy_ledger_is_refused_when_the_database_is_opened(self) -> None:
        self.set_policy([self.rule("det", "DETERMINISTIC_ONLY")])
        receipt = self.candidate_attempt()
        digest = self.attempt_digest(receipt["attempt_id"])
        connection = sqlite3.connect(self.db.path)
        try:
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE name='effective_policies_immutable_update'").fetchone()[0]
            connection.execute("DROP TRIGGER effective_policies_immutable_update")
            connection.execute("UPDATE effective_policies SET payload_json='{}' WHERE digest=?", (digest,))
            connection.execute(trigger)
            connection.commit()
        finally:
            connection.close()
        with self.assertRaises(Exception):  # the open-time replay already refuses a tampered ledger
            self.controller.run_automated_review(receipt["attempt_id"])

    def test_integration_job_carries_the_attempt_policy(self) -> None:
        self.set_policy([self.rule("det", "DETERMINISTIC_ONLY")])
        self.use_operating(requirements={"simulation_required": True})
        receipt = self.candidate_attempt()
        digest = self.attempt_digest(receipt["attempt_id"])
        self.controller.run_automated_review(receipt["attempt_id"])
        self.use_operating("changed-v1")
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        # A person's approval through the approval path (it names the attempt approved; REL-01: a bare move by a person is not a review).  In SHADOW a
        # HUMAN_APPROVAL_REQUIRED approval only records, so the decision is taken from PUBLICATION_REVIEW_REQUIRED, where it moves the task on.
        self.controller.transition(receipt["task_id"], TaskState.PUBLICATION_REVIEW_REQUIRED, actor="controller", reason="test publication review")
        self.controller.review_task(receipt["task_id"], "approve", "test approval", actor="operator")
        result = self.controller.integrate_task(receipt["task_id"])
        self.assertIn(result["outcome"], {"SIMULATED", "VERIFIED_NO_CHANGE"})
        job = self.db.query("SELECT effective_policy_digest FROM integration_jobs WHERE task_id=?", (receipt["task_id"],))[0]
        self.assertEqual(digest, job["effective_policy_digest"])
        self.assertEqual(digest, self.decision_row(receipt["attempt_id"])["effective_policy_digest"])


class PublicationGateTests(unittest.TestCase):
    """The environment path: attempt, integration job, and publication intent share one recorded policy."""

    def setUp(self) -> None:
        # The fixture's other tests stay in their own module; only its helpers are reused.
        self.base = receipts.SliceSevenReceiptTests("test_real_observer_verifies_only_registered_local_bare_authority")
        self.base.setUp()
        self.addCleanup(self.base.tearDown)
        self.addCleanup(self.base.doCleanups)  # the fixture registers patches as cleanups of its own TestCase

    @property
    def controller(self) -> Controller:
        return self.base.controller

    def _reload_with(self, operating_profile: dict | None) -> None:
        name = self.controller.db.query("SELECT policy_profile FROM repositories")[0][0]

        def edit(body: dict) -> None:
            if operating_profile is not None:
                body["operating_profiles"] = {operating_profile["profile_id"]: operating_profile}
                body["profiles"][name]["operating_profile"] = operating_profile["profile_id"]
        policy_helpers.change_policies(self.controller.db, edit)               # (the controller's own version of the policies is what counts, not the file)
        self.base.controller = reload_controller(self.base.controller_root)

    def test_attempt_integration_job_and_publication_intent_share_one_policy_after_a_config_change(self) -> None:
        self._reload_with(operating("publish-v1", limits={"runtime_limit_seconds": 1800}, requirements={"simulation_required": True}))
        _execution, intent = self.base._approved()
        attempt = self.controller.db.query("SELECT attempt_id,effective_policy_digest,task_packet_json FROM attempts")[0]
        digest = attempt["effective_policy_digest"]
        self.assertEqual(64, len(digest))
        self.assertEqual(1800, json.loads(attempt["task_packet_json"])["runtime_limit"])
        jobs = self.controller.db.query("SELECT effective_policy_digest FROM integration_jobs")
        intents = self.controller.db.query("SELECT effective_policy_digest FROM environment_publication_intents WHERE intent_id=?", (intent,))
        self.assertEqual([digest], [row[0] for row in jobs])
        self.assertEqual([digest], [row[0] for row in intents])
        recorded = EffectivePolicy.from_payload(json.loads(self.controller.db.query("SELECT payload_json FROM effective_policies WHERE digest=?", (digest,))[0][0]))
        self.assertEqual("publish-v1", recorded.operating_profile_id)
        self._reload_with(None)  # a later configuration without the profile does not rewrite the record
        self.assertEqual(digest, self.controller.db.query("SELECT effective_policy_digest FROM environment_publication_intents WHERE intent_id=?", (intent,))[0][0])
        self.assertEqual(digest, self.controller.db.query("SELECT effective_policy_digest FROM attempts")[0][0])

    def test_publication_approval_is_refused_when_the_operating_profile_forbids_publication(self) -> None:
        self._reload_with(operating("no-publish-v1", permissions={"publish": False}))
        with self.assertRaisesRegex(ConductorError, "publication approval refused: the operating profile 'no-publish-v1' does not permit publication"):
            self.base._approved()
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_publication_intents"))
        self.assertEqual([], self.controller.db.query("SELECT * FROM manual_publication_records"))


if __name__ == "__main__":
    unittest.main()
