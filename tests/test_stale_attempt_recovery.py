"""REL-01: recovery and the review pipeline act only on a task's current attempt.

After a retry the older attempt's review row, packet and verification are history.  A restart must never apply an older attempt's PASS or REWORK
to the newer attempt, and integration must not take a newer attempt that was never reviewed."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from forgecommand.errors import ConductorError
from forgecommand.packets import atomic_write_json
from forgecommand.states import TaskState
from tests import fast_fixtures
from tests.review_world import ReviewWorld
from tests import test_review_policy as policy_tests


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StaleAttemptRecoveryTests(ReviewWorld):
    pass_router = policy_tests.LegacyEquivalenceReviewTests.pass_router

    def second_attempt(self, first: dict, content: str = "VALUE = 2\n") -> dict:
        """Send attempt 1's task back for a retry and bring attempt 2's result in, without verifying it."""
        task = first["task_id"]
        if self.task_state(task) != TaskState.QUEUED:
            for target, why in ((TaskState.INTEGRATING, "integration started"), (TaskState.REWORK, "post-integration checks failed"), (TaskState.QUEUED, "retry")):
                self.controller.transition(task, target, actor="controller", reason=why)
        self.controller.refresh_ready()
        second = self.controller.dispatch_task(task)
        path, packet, _wt, _sha = self.controller_tests.commit_candidate(second, "feature.txt", content)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        return second

    def review_rows(self, task_id: str) -> dict:
        return {(r["attempt_id"]): r["decision"] for r in self.db.query("SELECT attempt_id,decision FROM automated_reviews WHERE task_id=?", (task_id,))}

    def test_recover_does_not_replay_an_old_rework_onto_the_new_attempt(self) -> None:
        first = self.candidate_attempt()
        task = first["task_id"]
        self.pass_router(decision="REWORK")
        self.controller.run_automated_review(first["attempt_id"])
        second = self.second_attempt(first)
        self.controller.verify_attempt(second["attempt_id"])
        router = self.pass_router(decision="PASS")
        self.controller.recover()
        rows = self.review_rows(task)
        self.assertEqual(1, router.legacy.call_count, "the reviewer is asked about attempt 2")
        self.assertEqual("PASS", rows.get(second["attempt_id"]), "attempt 2 has a review of its own")
        self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.task_state(task))

    def test_recover_does_not_apply_an_old_pass_to_an_unreviewed_attempt(self) -> None:
        first = self.candidate_attempt()
        task = first["task_id"]
        self.pass_router(decision="PASS")
        self.controller.run_automated_review(first["attempt_id"])
        second = self.second_attempt(first, "VALUE = 2  # never reviewed\n")
        self.controller.verify_attempt(second["attempt_id"])
        router = self.pass_router(decision="REWORK")
        self.controller.recover()
        rows = self.review_rows(task)
        self.assertEqual(1, router.legacy.call_count, "the reviewer is asked about attempt 2")
        self.assertEqual("REWORK", rows.get(second["attempt_id"]), "attempt 1's PASS is not taken for attempt 2")
        self.assertNotEqual(TaskState.READY_FOR_INTEGRATION, self.task_state(task))

    def test_stale_attempt_is_not_eligible_for_review_or_continuation(self) -> None:
        first = self.candidate_attempt()
        task = first["task_id"]
        self.pass_router(decision="PASS")
        self.controller.run_automated_review(first["attempt_id"])
        second = self.second_attempt(first)
        self.controller.verify_attempt(second["attempt_id"])
        before = self.task_state(task)
        self.assertEqual("NOT_ELIGIBLE", self.controller.run_automated_review(first["attempt_id"])["outcome"])
        self.assertEqual("NOT_ELIGIBLE", self.controller.continue_automated_pipeline(first["attempt_id"])["outcome"])
        self.assertEqual(before, self.task_state(task))

    def test_verify_attempt_refuses_a_superseded_attempt(self) -> None:
        first = self.candidate_attempt()
        task = first["task_id"]
        self.pass_router(decision="PASS")
        self.controller.run_automated_review(first["attempt_id"])
        second = self.second_attempt(first)
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(task))
        with self.assertRaises(ConductorError):
            self.controller.verify_attempt(first["attempt_id"])
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(task))
        self.assertIsNone(self.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (second["attempt_id"],))[0]["verification_json"])

    def test_integrate_refuses_a_newer_attempt_without_a_review_of_its_own(self) -> None:
        first = self.candidate_attempt()
        task = first["task_id"]
        self.pass_router(decision="PASS")
        self.controller.run_automated_review(first["attempt_id"])
        second = self.second_attempt(first, "VALUE = 2  # never reviewed\n")
        self.controller.verify_attempt(second["attempt_id"])
        with self.db.transaction() as connection:    # what the stale replay used to do
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.READY_FOR_INTEGRATION, task))
        with self.assertRaises(ConductorError) as caught:
            self.controller.integrate_task(task)
        self.assertIn("review", str(caught.exception))


    # ---- R1-REL01-R: what counts as a review of THIS attempt, what happens after a refusal, and how a review is shown

    def unreviewed_second_attempt_ready(self) -> tuple[str, dict, dict]:
        """Attempt 1 passed review; attempt 2 is verified, never reviewed, and (as the stale replay used to leave it) READY_FOR_INTEGRATION."""
        first = self.candidate_attempt()
        task = first["task_id"]
        self.pass_router(decision="PASS")
        self.controller.run_automated_review(first["attempt_id"])
        second = self.second_attempt(first, "VALUE = 2  # never reviewed\n")
        self.controller.verify_attempt(second["attempt_id"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.READY_FOR_INTEGRATION, task))
        return task, first, second

    def test_a_persons_move_that_is_not_an_approval_does_not_count_as_a_review(self) -> None:
        task, _first, second = self.unreviewed_second_attempt_ready()
        # A person's last move is a resume after a controller fault (INTEGRATING -> READY_FOR_INTEGRATION), not an approval of attempt 2.
        self.controller.transition(task, TaskState.INTEGRATING, actor="controller", reason="integration started")
        self.controller.transition(task, TaskState.READY_FOR_INTEGRATION, actor="operator", reason="resume after a controller fault")
        with self.assertRaises(ConductorError) as caught:
            self.controller.integrate_task(task)
        self.assertIn("no automated review of its own", str(caught.exception))
        self.assertFalse(self.db.query("SELECT 1 FROM integration_jobs WHERE attempt_id=?", (second["attempt_id"],)), "nothing was integrated")

    def test_a_persons_approval_of_this_attempt_counts(self) -> None:
        first = self.candidate_attempt()
        task = first["task_id"]
        self.pass_router(decision="PASS")
        self.controller.run_automated_review(first["attempt_id"])
        second = self.second_attempt(first)
        self.controller.verify_attempt(second["attempt_id"])
        self.pass_router(decision="ESCALATE")
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(second["attempt_id"])["outcome"])
        self.controller.transition(task, TaskState.PUBLICATION_REVIEW_REQUIRED, actor="controller", reason="publication review")
        self.controller.review_task(task, "approve", "looked at attempt 2", actor="operator")
        self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.task_state(task))
        try:
            self.controller.integrate_task(task)
        except ConductorError as exc:
            self.assertNotIn("no automated review of its own", str(exc))
        self.assertTrue(self.db.query("SELECT 1 FROM integration_jobs WHERE attempt_id=?", (second["attempt_id"],)), "the approved attempt goes on to integration")

    def test_maintenance_tick_sends_an_unreviewed_attempt_to_a_person_once(self) -> None:
        from forgecommand.service import run_maintenance_cycle
        task, _first, second = self.unreviewed_second_attempt_ready()
        run_maintenance_cycle(self.controller)
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(task), "the refused task is not left in READY_FOR_INTEGRATION")
        moves = self.db.query("SELECT actor,reason FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' AND json_extract(details_json,'$.to')='HUMAN_APPROVAL_REQUIRED'", (task,))
        self.assertEqual(1, len(moves))
        self.assertEqual("controller", moves[0]["actor"])
        self.assertIn("never reviewed", moves[0]["reason"])
        run_maintenance_cycle(self.controller)
        again = self.db.query("SELECT COUNT(*) n FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' AND json_extract(details_json,'$.to')='HUMAN_APPROVAL_REQUIRED'", (task,))
        self.assertEqual(1, again[0]["n"], "one audit row, not one per tick")
        self.assertFalse(self.db.query("SELECT 1 FROM integration_jobs WHERE attempt_id=?", (second["attempt_id"],)))

    def test_verify_attempt_rechecks_the_current_attempt_inside_its_write(self) -> None:
        receipt = self.controller_tests.dispatch_run_owned(task_id="race-task", path="feature.txt")
        path, packet, _wt, _sha = self.controller_tests.commit_candidate(receipt, "feature.txt", "VALUE = 1\n")
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        task = receipt["task_id"]
        seam = "_release_acp_result_ownership_for_verification"      # called after verify_attempt's first read, before its first write
        original = getattr(self.controller, seam)

        def retried_meanwhile(attempt_id: str) -> None:
            original(attempt_id)
            with self.db.transaction() as connection:       # a concurrent `task retry` bumps the task's attempt after the first read
                connection.execute("UPDATE tasks SET current_attempt=current_attempt+1 WHERE task_id=?", (task,))
        with patch.object(self.controller, seam, side_effect=retried_meanwhile), self.assertRaises(ConductorError):
            self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual(TaskState.RESULT_PENDING, self.task_state(task))
        self.assertIsNone(self.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["verification_json"])

    def test_trace_names_the_attempt_each_review_belongs_to(self) -> None:
        from forgecommand.render import render
        from forgecommand.trace import trace_task
        first = self.candidate_attempt()
        task = first["task_id"]
        self.pass_router(decision="PASS")
        self.controller.run_automated_review(first["attempt_id"])
        second = self.second_attempt(first)
        self.controller.verify_attempt(second["attempt_id"])
        with self.db.transaction(immediate=False) as connection:
            result = trace_task(connection, task, settings=self.controller.settings)
        lines = render(("trace",), result)
        self.assertIn("- review of attempt 1: pass", lines)
        self.assertNotIn("- review of attempt 2", lines)
        self.assertEqual("NOT_ELIGIBLE", self.controller.run_automated_review(first["attempt_id"])["outcome"])


if __name__ == "__main__":
    unittest.main()
