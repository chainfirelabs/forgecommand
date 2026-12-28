"""Stage 17b.3b repair cycle, area 1 (F-092): stored attempts, no-change steps, approval outside SHADOW, and the waiting words.

B2: a stored CREATED attempt is never reused on dependencies that changed since it was prepared (approval withdrawn, mode changed).
S1: a step with no change that was built on approved work the main branch lacks is not auto-accepted.
S2: outside SHADOW, a step built on approved-but-unmerged work cannot be approved first.
S3, S12: the waiting words never promise a start that cannot happen.
"""
from __future__ import annotations

import json
import unittest
from dataclasses import replace
from pathlib import Path

from forgecommand.errors import ConductorError
from forgecommand.packets import atomic_write_json
from tests.test_shadow_dependents import ShadowDependentsWorld, setUpModule  # noqa: F401


class StaleAttemptTests(ShadowDependentsWorld):
    def prepared(self) -> str:
        self.add("A")
        self.add("B", after=["A"])
        candidate = self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.approve("A")
        self.assertEqual(["B"], self.controller.refresh_ready())
        self.assertEqual(candidate, self.controller.create_attempt("B")["base_sha"])
        return candidate

    def test_b2_a_stored_attempt_is_not_reused_after_the_approval_was_withdrawn(self) -> None:
        self.prepared()
        self.controller.review_task("A", "reject", "Needs another pass")
        with self.assertRaisesRegex(ConductorError, "was not started"):
            self.controller.create_attempt("B")
        self.assertEqual("QUEUED", self.state("B"), "the step waits again")
        self.assertEqual(["CANCELED"], [row["status"] for row in self.db.query("SELECT status FROM attempts WHERE task_id='B'")])
        self.assertNotIn("B", self.controller.refresh_ready(), "and it does not become ready on the rejected change")      # (A itself is queued again: HO-WEB-15)
        self.assertIn("A", " ".join(item["task_id"] for item in self.reason("B")["blockers"]))

    def test_b2_a_stored_attempt_is_not_reused_after_the_rollout_left_shadow(self) -> None:
        self.prepared()
        self.controller.settings = replace(self.controller.settings, rollout_mode="LIVE")
        with self.assertRaisesRegex(ConductorError, "was not started"):
            self.controller.create_attempt("B")
        self.assertEqual("QUEUED", self.state("B"))

    def test_b2_the_readiness_pass_takes_a_ready_step_back_when_its_approval_is_withdrawn(self) -> None:
        self.prepared()
        self.controller.review_task("A", "reject", "Needs another pass")
        self.controller.refresh_ready()
        self.assertEqual("QUEUED", self.state("B"))
        audit = self.db.query("SELECT reason FROM audit_events WHERE task_id='B' AND event_type='TASK_STATE_CHANGED' ORDER BY audit_id DESC LIMIT 1")[0]["reason"]
        self.assertIn("the step was not started", audit)

    def test_b2_a_stored_attempt_that_still_holds_is_reused(self) -> None:
        candidate = self.prepared()
        again = self.controller.create_attempt("B")
        self.assertEqual(candidate, again["base_sha"])
        self.assertEqual("READY", self.state("B"))


class NoChangeStepTests(ShadowDependentsWorld):
    def finish_without_change(self, task_id: str) -> dict:
        """Dispatch the step with a fake runtime, let its worker report that nothing needed to change, verify it and run the controller's isolated integration."""
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        self.controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        receipt = self.controller.dispatch_task(task_id)
        attempt = self.db.query("SELECT base_sha,result_path,task_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        packet = json.loads(attempt["task_packet_json"])["result_template"]
        packet.update(schema_version="1.0", task_id=task_id, attempt_id=receipt["attempt_id"], dispatch_id=receipt["dispatch_id"], status="NO_CHANGE", base_sha=attempt["base_sha"],
                      result_commit_sha=attempt["base_sha"], summary="fixture", completed_at="2026-01-01T00:00:01+00:00")
        for name in ("changed_files", "tests_run", "checks_run", "blockers", "assumptions", "warnings"):
            packet[name] = []
        packet.update(test_results={}, check_results={}, resource_usage={})
        atomic_write_json(Path(attempt["result_path"]), packet)
        self.controller.ingest_result(Path(attempt["result_path"]))
        self.controller.verify_attempt(receipt["attempt_id"])
        return self.controller.integrate_task(task_id)

    def test_s1_a_no_change_step_built_on_unmerged_approved_work_is_not_auto_accepted(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        self.add("C", after=["B"])
        candidate = self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.approve("A")
        self.controller.refresh_ready()
        result = self.finish_without_change("B")
        self.assertEqual("VERIFIED_NO_CHANGE", result["outcome"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state("B"), "a person accepts it: the main branch does not hold the approved work it was built on")
        self.assertIsNone(self.db.query("SELECT accepted_sha FROM dependencies WHERE task_id='C'")[0]["accepted_sha"], "the approved work does not drop out of the chain")
        job = self.db.query("SELECT verification_json FROM integration_jobs WHERE task_id='B'")[0]
        self.assertIn("built_on_unmerged_work", json.dumps(json.loads(job["verification_json"])["human_gate"]))
        self.assertNotEqual(candidate, self.main())

    def test_s1_a_no_change_step_on_the_main_branch_is_still_accepted(self) -> None:
        self.add("B")
        result = self.finish_without_change("B")
        self.assertEqual("VERIFIED_NO_CHANGE", result["outcome"])
        self.assertEqual("ACCEPTED", self.state("B"))


class ApprovalOutsideShadowTests(ShadowDependentsWorld):
    ROLLOUT = "SHADOW"

    def test_s2_outside_shadow_a_step_built_on_unmerged_work_cannot_be_approved_first(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        candidate = self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.approve("A")
        self.controller.refresh_ready()
        self.controller.create_attempt("B")
        # B finishes its work on top of A's approved commit and waits at its own decision
        second = self.commit_on_side_branch("agent/B/attempt-1", {"b.txt": "from B\n"}, start=candidate)
        with self.db.transaction() as connection:
            attempt = connection.execute("SELECT attempt_id FROM attempts WHERE task_id='B'").fetchone()[0]
            connection.execute("UPDATE attempts SET result_commit_sha=?, status='VERIFIED' WHERE attempt_id=?", (second, attempt))
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id='B'")
        self.controller.settings = replace(self.controller.settings, rollout_mode="LIVE")
        repository = self.controller.registry.get("example/forgecommand")
        with self.db.transaction(immediate=False) as connection:
            refusal = self.controller._unmerged_base_refusal(connection, "B", repository)
        self.assertIn("A", refusal)
        self.assertIn("does not hold yet", refusal)
        self.assertIn("Approve and merge the earlier step first", refusal)
        self.git("merge", "-q", "--ff-only", candidate)   # the earlier work is taken into the main branch first
        with self.db.transaction(immediate=False) as connection:
            self.assertIsNone(self.controller._unmerged_base_refusal(connection, "B", repository))


class ApprovalCardTests(ShadowDependentsWorld):
    def test_s13_the_approval_card_says_the_branch_also_holds_the_earlier_approved_steps(self) -> None:
        from forgecommand import attention
        self.add("A")
        self.add("B", after=["A"])
        self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.approve("A")
        self.controller.refresh_ready()
        self.controller.create_attempt("B")
        with self.db.transaction(immediate=False) as connection:
            summary = attention.approval_summary(connection, self.controller.settings, "B")
        self.assertIn("also holds their work", summary["built_on_words"])
        item = attention._approval_item({**summary, "task_id": "B", "goal": "Step B", "repository_id": "r", "risk": "LOW", "files_total": 0, "approving": "x", "rejecting": "y"})
        self.assertEqual("Builds on earlier steps", item.evidence[0][0])
        self.assertIn("Step A", item.evidence[0][1])
        with self.db.transaction(immediate=False) as connection:
            plain = attention.approval_summary(connection, self.controller.settings, "A")
        self.assertIsNone(plain["built_on_words"], "a step that started from the main branch has no such note")

    def test_the_title_of_an_earlier_step_in_the_note_is_bounded_and_redacted(self) -> None:
        from forgecommand import dependency_state
        self.add("A")
        self.add("B", after=["A"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET objective=? WHERE task_id='A'", ("Rotate the key sk-" + "a" * 40 + " " + "long " * 60,))
        self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.approve("A")
        self.controller.refresh_ready()
        self.controller.create_attempt("B")
        with self.db.transaction(immediate=False) as connection:
            title = dependency_state.built_on(connection, "B")[0]["title"]
        self.assertLessEqual(len(title), 80)
        self.assertNotIn("a" * 40, title)


class WaitingWordsTests(ShadowDependentsWorld):
    def test_s3_a_publication_review_never_promises_a_start_on_approval(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.db_set("A", "PUBLICATION_REVIEW_REQUIRED")
        words = self.reason("B")["words"]
        self.assertNotIn("as soon as you approve", words)
        self.assertIn("accepted", words)

    def test_s3_a_decision_in_shadow_mode_still_says_approving_starts_it(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.assertIn("as soon as you approve", self.reason("B")["words"])

    def test_s12_a_step_waiting_for_a_running_step_in_shadow_mode_does_not_promise_acceptance(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        words = self.reason("B")["words"]
        self.assertNotIn("once they are accepted", words)
        self.assertIn("you have approved it", words)

    def db_set(self, task_id: str, state: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))


if __name__ == "__main__":
    unittest.main()
