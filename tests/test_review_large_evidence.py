"""F-085: a change whose diff is a few kilobytes must reach automated review, and a controller failure after verification must reach a person.

Live evidence: a verified candidate (a few KB of diff) was "rejected" with "contract text exceeds bound" at the start of automated review, and the task then stayed
in AUTOMATED_REVIEW with a retry decision that could never apply.  These tests drive the real review pipeline on real Git candidates."""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import attention
from forgecommand.controller import Controller
from forgecommand.database import utc_now
from forgecommand.environment_contracts import MAX_ITEMS, MAX_TEXT, canonical_json_bytes
from forgecommand.errors import ConfigurationError
from forgecommand.failures import FailureClass
from forgecommand.review_policy import MAX_EVIDENCE_ITEMS, MAX_EVIDENCE_TEXT, canonical_evidence_bytes
from forgecommand.assistant_invocations import REQUEST_MAX_ITEMS, REQUEST_MAX_TEXT
from forgecommand.states import TaskState
from tests import fast_fixtures
from tests.review_world import ReviewWorld
from tests.job_world import LegacyReviewRouter
from forgecommand.structured_agents import StructuredReview
from unittest.mock import Mock


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PassingReviewWorld(ReviewWorld):
    def pass_router(self, identity: str = "gpt-5.6-sol", mode: str = "CODEX") -> Mock:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview("PASS", "reviewed bounded patch", (), ()), mode, identity)
        self.controller.review_router = router
        return router


def six_kilobytes() -> str:
    return "".join(f"VALUE_{index} = {index}  # a line long enough to make the diff a few kilobytes\n" for index in range(80))


class BoundTests(unittest.TestCase):
    def test_the_contract_bounds_are_unchanged_and_the_evidence_bounds_cover_the_controllers_own_preview(self) -> None:
        for refused in ("x" * (MAX_TEXT + 1), ["a"] * (MAX_ITEMS + 1)):
            with self.subTest(type(refused).__name__), self.assertRaises(ConfigurationError):
                canonical_json_bytes({"value": refused})
        self.assertEqual(b'{"value":"' + b"x" * MAX_TEXT + b'"}', canonical_json_bytes({"value": "x" * MAX_TEXT}))
        # The same bytes for anything that fits both bounds, so every existing digest is unchanged.
        sample = {"a": ["b", 1, None], "c": {"d": "é"}}
        self.assertEqual(canonical_json_bytes(sample), canonical_evidence_bytes(sample))
        self.assertGreaterEqual(MAX_EVIDENCE_TEXT, Controller.MAX_REVIEW_DIFF_PREVIEW_BYTES)
        self.assertGreaterEqual(REQUEST_MAX_TEXT, Controller.MAX_REVIEW_DIFF_PREVIEW_BYTES)
        self.assertGreater(MAX_EVIDENCE_ITEMS, MAX_ITEMS)
        self.assertGreater(REQUEST_MAX_ITEMS, MAX_ITEMS)
        with self.assertRaisesRegex(ConfigurationError, "text exceeds bound"):
            canonical_evidence_bytes({"preview": "x" * (MAX_EVIDENCE_TEXT + 1)})
        with self.assertRaisesRegex(ConfigurationError, "byte bound"):
            canonical_evidence_bytes({"files": ["f" * 4000] * 100})   # the total byte bound still applies


class LargeDiffReviewTests(PassingReviewWorld):

    def packet_preview(self, receipt: dict) -> dict:
        row = self.controller._automated_review_context(receipt["attempt_id"])
        return self.controller._review_evidence(row)[1]["candidate_diff"]

    def test_a_six_kilobyte_diff_gets_through_automated_review(self) -> None:
        receipt = self.candidate_attempt(content=six_kilobytes())
        diff = self.packet_preview(receipt)
        self.assertGreater(len(diff["preview"]), MAX_TEXT)   # the case the generic contract bound refused
        self.assertFalse(diff["truncated"])
        router = self.pass_router()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("PASS", outcome["outcome"])
        self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.task_state(receipt["task_id"]))
        self.assertEqual(1, router.legacy.call_count)
        self.assertEqual("PASS", self.decision_row(receipt["attempt_id"])["decision"])

    def test_a_diff_over_the_preview_bound_is_cut_at_the_bound_and_still_reviewed(self) -> None:
        receipt = self.candidate_attempt(content=six_kilobytes() * 6)
        diff = self.packet_preview(receipt)
        self.assertTrue(diff["truncated"])
        self.assertLessEqual(len(diff["preview"].encode()), Controller.MAX_REVIEW_DIFF_PREVIEW_BYTES)
        self.pass_router()
        self.assertEqual("PASS", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])

    def test_evidence_too_large_for_the_packet_goes_to_a_person_without_raising(self) -> None:
        receipt = self.candidate_attempt()
        self.pass_router()
        row = self.controller._automated_review_context(receipt["attempt_id"])
        executor, evidence = self.controller._review_evidence(row)
        huge = dict(evidence, changed_files=[f"src/{'d' * 400}/{index}.py" for index in range(900)])
        with patch.object(Controller, "_review_evidence", return_value=(executor, huge)):
            outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        self.assertIn("bound", self.decision_row(receipt["attempt_id"])["findings_json"])



class LargeDiffAdapterReviewTests(ReviewWorld):
    def test_a_six_kilobyte_diff_gets_through_an_enabled_reviewer_adapter(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL")])
        self.enable_reviewer("peer")
        receipt = self.candidate_attempt(content=six_kilobytes())
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("PASS", outcome["outcome"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("PASS", "MODEL_DISTINCT"), (decision["decision"], decision["independence_basis"]))
        received = json.loads(self.review_log.read_text(encoding="utf-8").splitlines()[0])
        self.assertIn("candidate_diff", received["evidence_keys"])


class StuckWorld(PassingReviewWorld):
    """A verified candidate waiting for automated review, and the exact state the live task was left in."""

    def reject_like_the_live_controller(self, receipt: dict) -> None:
        """What the pre-fix ``_reject_result_artifact`` recorded for a task already in AUTOMATED_REVIEW: RESULT_REJECTED everywhere except the task state."""
        with self.db.transaction() as connection:
            connection.execute("UPDATE workers SET state='FAILED' WHERE worker_id=?", (f"worker-{receipt['attempt_id']}",))
            connection.execute("UPDATE worktrees SET state='RESULT_REJECTED' WHERE attempt_id=?", (receipt["attempt_id"],))
            connection.execute("UPDATE attempts SET status='RESULT_REJECTED' WHERE attempt_id=?", (receipt["attempt_id"],))
            self.db.audit(connection, actor="controller", event_type="RESULT_REJECTED", reason="structured result rejected: contract text exceeds bound",
                          controller_version="test", policy_version=self.controller.policy.version, repository_id="example/forgecommand",
                          task_id=receipt["task_id"], attempt_id=receipt["attempt_id"], details={"result_path": "x", "acp_ownership_released": True})
        self.controller.record_failure(task_id=receipt["task_id"], attempt_id=receipt["attempt_id"],
                                       failure_class=FailureClass.FAILED_DETERMINISTIC_CHECK, reason="contract text exceeds bound")

    def stuck(self, **kwargs) -> dict:
        receipt = self.candidate_attempt(**kwargs)
        self.reject_like_the_live_controller(receipt)
        return receipt

    def facts(self, receipt: dict) -> dict:
        attempt = self.db.query("SELECT status FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["status"]
        retry = [row["status"] for row in self.db.query("SELECT status FROM retry_decisions WHERE attempt_id=? ORDER BY created_at", (receipt["attempt_id"],))]
        events = [row["event_type"] for row in self.db.query(
            "SELECT event_type FROM audit_events WHERE attempt_id=? AND event_type IN ('RESULT_REJECTED','AUTOMATED_REVIEW_RESUMED','AUTOMATED_REVIEW_UNAVAILABLE') ORDER BY audit_id",
            (receipt["attempt_id"],))]
        return {"task": self.task_state(receipt["task_id"]), "attempt": attempt, "retry": retry, "events": events}

    def approval_card(self, task_id: str) -> attention.AttentionItem:
        with self.db.transaction(immediate=False) as connection:
            items = attention.collect(connection, self.controller.settings, registry=self.controller.registry, git=self.controller.git)
        return next(item for item in items if item.subject == task_id)



class ControllerFailureAfterVerificationTests(StuckWorld):
    def attempt_row(self, receipt: dict) -> dict:
        lease = self.db.query("SELECT lease_id,worker_id FROM leases WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        return {"attempt_id": receipt["attempt_id"], "task_id": receipt["task_id"], "repository_id": "example/forgecommand", "lease_id": lease["lease_id"],
                "worker_id": lease["worker_id"], "runtime_kind": "pane", "result_path": "unused"}

    def test_a_packaging_failure_after_verification_sends_the_verified_change_to_a_person_not_to_rejection(self) -> None:
        receipt = self.candidate_attempt()
        self.pass_router()
        worktree = self.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],))[0]["worktree_path"]
        with patch.object(Controller, "_review_evidence", side_effect=RuntimeError("the evidence store ran out of room")):
            with self.assertRaises(RuntimeError) as raised:
                self.controller.continue_automated_pipeline(receipt["attempt_id"])
        self.controller._reject_result_artifact(self.attempt_row(receipt), raised.exception)   # what reconcile_runtime does with the exception
        facts = self.facts(receipt)
        self.assertEqual({"task": TaskState.HUMAN_APPROVAL_REQUIRED, "attempt": "SUCCESS", "retry": [], "events": ["AUTOMATED_REVIEW_UNAVAILABLE"]}, facts)
        # Nothing was rejected and nothing was removed.
        self.assertEqual("VERIFIED", self.db.query("SELECT state FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],))[0]["state"])
        self.assertTrue(__import__("pathlib").Path(worktree).is_dir())
        self.assertEqual("VERIFIED", json.loads(self.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["verification_json"])["status"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ESCALATE", "INTERNAL_CONTROLLER_FAILURE", 1), (decision["decision"], decision["failure_class"], decision["human_gated"]))
        # The person sees plain words: what happened, why it matters, and what to do.
        item = self.approval_card(receipt["task_id"])
        self.assertEqual("independent review could not decide and left it to you", dict(item.facts)["Reviewer"])
        reasons = dict(item.evidence)["Reviewer's reasons (the reviewer's words)"]
        for words in ("passed its checks", "could not finish preparing it for automated review", "Nothing was rejected", "approve or reject it yourself"):
            self.assertIn(words, reasons)
        self.assertEqual({"a", "w", "r", "c"}, {choice.key for choice in item.choices})      # (FC-33.2: Approve with direction is offered wherever Approve is, to a person who may also steer)

    def test_a_failure_before_the_change_was_verified_is_still_a_rejected_result(self) -> None:
        receipt = self.dispatch_unverified()
        row = self.attempt_row(receipt)
        self.controller._reject_result_artifact(row, RuntimeError("the result could not be read"))
        self.assertEqual("RESULT_REJECTED", self.db.query("SELECT status FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["status"])
        self.assertEqual(TaskState.REWORK, self.task_state(receipt["task_id"]))

    def dispatch_unverified(self) -> dict:
        receipt = self.controller_tests.dispatch_run_owned(task_id="unverified-task", path="feature.txt")
        return receipt

    def test_the_pipeline_failure_during_recovery_also_reaches_a_person(self) -> None:
        receipt = self.candidate_attempt()
        self.pass_router()
        with patch.object(Controller, "_review_evidence", side_effect=RuntimeError("the evidence store ran out of room")):
            self.controller.recover()
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        self.assertEqual("SUCCESS", self.facts(receipt)["attempt"])
        self.controller.recover()   # nothing further happens once a person has it
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE attempt_id=? AND event_type='AUTOMATED_REVIEW_UNAVAILABLE'", (receipt["attempt_id"],))))


class StuckTaskRecoveryTests(StuckWorld):
    def test_the_live_stuck_sequence_is_recovered_once_and_the_review_runs(self) -> None:
        receipt = self.stuck(content=six_kilobytes())
        before = self.facts(receipt)
        self.assertEqual({"task": TaskState.AUTOMATED_REVIEW, "attempt": "RESULT_REJECTED", "retry": ["PENDING"], "events": ["RESULT_REJECTED"]}, before)
        self.pass_router()
        first = self.controller.recover()
        self.assertEqual([{"task_id": receipt["task_id"], "outcome": "REVIEW_RESUMED"}], first["review_recovered"])
        after = self.facts(receipt)
        self.assertEqual({"task": TaskState.READY_FOR_INTEGRATION, "attempt": "SUCCESS", "retry": ["SUPERSEDED"],
                          "events": ["RESULT_REJECTED", "AUTOMATED_REVIEW_RESUMED"]}, after)
        self.assertEqual("PASS", self.decision_row(receipt["attempt_id"])["decision"])
        self.assertEqual("VERIFIED", self.db.query("SELECT state FROM worktrees WHERE attempt_id=?", (receipt["attempt_id"],))[0]["state"])
        self.assertEqual("VERIFIED", self.db.query("SELECT state FROM workers WHERE worker_id=?", (f"worker-{receipt['attempt_id']}",))[0]["state"])
        resumed = self.db.query("SELECT details_json FROM audit_events WHERE event_type='AUTOMATED_REVIEW_RESUMED'")
        self.assertEqual(1, len(resumed))
        self.assertIsNotNone(json.loads(resumed[0]["details_json"])["superseded_rejection_audit_id"])
        # A second start changes nothing, and the superseded retry never applies.
        second = self.controller.recover()
        self.assertEqual([], second["review_recovered"])
        self.assertEqual(after, self.facts(receipt))
        self.assertEqual([], self.controller.apply_due_retries(now="2999-01-01T00:00:00+00:00"))
        self.assertEqual(1, self.pass_router_calls())

    def pass_router_calls(self) -> int:
        return self.controller.review_router.legacy.call_count

    def test_a_recovered_task_whose_review_still_fails_reaches_a_person(self) -> None:
        receipt = self.stuck()
        self.pass_router()
        with patch.object(Controller, "_review_evidence", side_effect=RuntimeError("the evidence store ran out of room")):
            outcome = self.controller.recover()
        self.assertEqual("REVIEW_RESUMED", outcome["review_recovered"][0]["outcome"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        self.assertEqual("SUCCESS", self.facts(receipt)["attempt"])

    def test_a_stuck_task_whose_candidate_can_no_longer_be_shown_intact_goes_back_for_another_attempt(self) -> None:
        receipt = self.stuck()
        self.pass_router()
        with self.db.transaction() as connection:
            connection.execute("UPDATE branches SET head_sha=? WHERE attempt_id=?", ("0" * 40, receipt["attempt_id"]))
        outcome = self.controller.recover()
        self.assertEqual([{"task_id": receipt["task_id"], "outcome": "REWORK"}], outcome["review_recovered"])
        self.assertEqual({"task": TaskState.REWORK, "attempt": "RESULT_REJECTED", "retry": ["PENDING"], "events": ["RESULT_REJECTED", "AUTOMATED_REVIEW_UNAVAILABLE"]},
                         self.facts(receipt))
        self.assertEqual(0, self.controller.review_router.legacy.call_count)
        self.assertEqual([], self.controller.recover()["review_recovered"])

    def test_tasks_that_were_not_rejected_or_already_have_a_review_are_left_alone(self) -> None:
        waiting = self.candidate_attempt(task_id="waiting-task")
        reviewed = self.stuck()
        self.pass_router()
        self.controller.run_automated_review(waiting["attempt_id"])
        self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.task_state(waiting["task_id"]))
        with self.db.transaction() as connection:   # the stuck task already has a review in progress or recorded: recovery must not supersede anything
            connection.execute("INSERT INTO automated_reviews(review_id,schema_version,plan_id,task_id,attempt_id,base_sha,candidate_sha,executor_model_identity,mode,request_digest,status,created_at) "
                               "SELECT 'rev-existing','1.0',pn.plan_id,a.task_id,a.attempt_id,a.base_sha,a.result_commit_sha,'x','LOCAL_ONLY','d','BLOCKED',? "
                               "FROM attempts a JOIN plan_nodes pn ON pn.task_id=a.task_id WHERE a.attempt_id=?", (utc_now(), reviewed["attempt_id"]))
        self.assertEqual([], self.controller.recover()["review_recovered"])
        self.assertEqual("RESULT_REJECTED", self.facts(reviewed)["attempt"])


if __name__ == "__main__":
    unittest.main()
