"""P6-02 part 3b: restart recovery and the tick start and collect an environment node's required checks as background jobs.

Fakes only: the Slice-6 environment fixture (ACP launch faked), a held thread starter and a patched ``run_checks`` seam.  No port is opened.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.check_runs import CheckRunService
from forgecommand.verification import CheckResult, command_of
from tests.check_sandbox_double import passthrough_check_argv  # noqa: F401  (the fixture installs it)
from tests import fast_fixtures
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests.test_check_jobs_p6_02 import Held


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def passing(worktree, commands, **kwargs):
    return [CheckResult(command_of(command), True, 0, "") for command in commands]


def failing(worktree, commands, **kwargs):
    return [CheckResult(command_of(command), False, 1, "boom") for command in commands]


class EnvironmentCheckJobTests(EnvironmentAdvanceFixture):
    def _changed_result(self) -> str:
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        self.held = Held()
        self.controller._check_runs = CheckRunService(lambda: self.controller, start_thread=self.held)
        self.controller.environment_review_runner = lambda request: {"decision": "PASS", "summary": "approved", "findings": [], "rework_instructions": []}
        return execution_id

    def state(self) -> str:
        return self.controller.db.query("SELECT state FROM tasks")[0]["state"]

    def events(self) -> list[str]:
        return [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")]

    def start_job_by_recover(self) -> tuple[str, list[str]]:
        execution_id = self._changed_result()
        before = self.events()
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("recovery must not run checks inline")), \
                patch("forgecommand.check_runs.run_checks", side_effect=passing):
            report = self.controller.recover()
        self.assertEqual("VERIFYING_CODE", self.state())
        self.assertEqual(before, self.events())      # no node or event change for the waiting node
        self.assertEqual(1, len(self.held.work))
        self.assertEqual([], [e for e in report.get("environment_deferred", [])])
        return execution_id, before

    def test_recover_starts_a_job_and_runs_no_check_inline(self) -> None:
        self.start_job_by_recover()

    def test_saga_reports_checking_without_state_change(self) -> None:
        execution_id = self._changed_result()
        before = self.events()
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("no inline check")):
            nodes = self.controller.environment_advance(execution_id, checks="job", _allow_launch=False)
        self.assertEqual("CHECKING", nodes[0]["pending_gate"])
        self.assertEqual(before, self.events())

    def test_sweep_collects_a_pass_and_the_saga_continues(self) -> None:
        execution_id, _ = self.start_job_by_recover()
        with patch("forgecommand.check_runs.run_checks", side_effect=passing):
            self.held.run()
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect must not re-run")):
            self.assertEqual([], self.controller.advance_verifications())      # the generic sweep leaves an environment task alone
            self.assertEqual("VERIFYING_CODE", self.state())
            self.assertEqual([execution_id], self.controller.advance_environment_checks())
        self.assertIn("REVIEW_PASSED", self.events())      # the saga reviewed the collected candidate and went on to the isolated integration
        self.assertEqual("INTEGRATING", self.state())
        self.assertNotIn("NODE_VERIFIED_CHANGED", self.events())

    def test_sweep_alone_collects_a_finished_job(self) -> None:
        execution_id, _ = self.start_job_by_recover()
        with patch("forgecommand.check_runs.run_checks", side_effect=passing):
            self.held.run()
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect must not re-run")):
            self.assertEqual([execution_id], self.controller.advance_environment_checks())
        self.assertIn("REVIEW_PASSED", self.events())

    def test_sweep_collects_a_failure_into_environment_failure_handling(self) -> None:
        execution_id, _ = self.start_job_by_recover()
        with patch("forgecommand.check_runs.run_checks", side_effect=failing):
            self.held.run()
        self.assertEqual([], self.controller.advance_verifications())
        self.assertEqual("VERIFYING_CODE", self.state())
        self.controller.advance_environment_checks()
        self.assertIn("REPAIR_GRANTED", self.events())
        self.assertNotIn("NODE_VERIFIED_CHANGED", self.events())
        self.assertEqual("QUEUED", self.state())

    def test_a_crashed_job_never_passes(self) -> None:
        execution_id, _ = self.start_job_by_recover()      # the thread never ran: its work is lost
        self.held.work.clear()
        self.controller._check_runs = CheckRunService(lambda: self.controller, start_thread=self.held)      # a restarted process has no live thread
        self.controller.advance_environment_checks()
        self.assertNotIn("NODE_VERIFIED_CHANGED", self.events())
        self.assertEqual("VERIFYING_CODE", self.state())
        self.assertEqual(1, len(self.held.work))      # a new job was started, nothing was passed

    def test_environment_task_has_no_automated_review_pipeline(self) -> None:
        self.start_job_by_recover()
        attempt = self.controller.db.query("SELECT attempt_id FROM attempts")[0]["attempt_id"]
        self.assertFalse(self.controller._needs_automated_review(attempt))

    def test_integration_check_job_is_collected_by_the_sweep(self) -> None:
        execution_id, _ = self.start_job_by_recover()
        with patch("forgecommand.check_runs.run_checks", side_effect=passing):
            self.held.run()
            self.controller.advance_environment_checks()      # collects verification, reviews, starts the integration job
            self.assertEqual("INTEGRATING", self.state())
            self.assertEqual(1, len(self.held.work))
            self.assertNotIn("NODE_VERIFIED_CHANGED", self.events())
            self.held.run()
            with patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect must not re-run")):
                self.assertEqual([execution_id], self.controller.advance_environment_checks())
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())
        self.assertIn("NODE_VERIFIED_CHANGED", self.events())

    def test_failed_integration_check_goes_to_environment_failure_handling(self) -> None:
        execution_id, _ = self.start_job_by_recover()
        with patch("forgecommand.check_runs.run_checks", side_effect=passing):
            self.held.run()
            self.controller.advance_environment_checks()
        self.assertEqual("INTEGRATING", self.state())
        with patch("forgecommand.check_runs.run_checks", side_effect=failing):
            self.held.run()
        self.controller.advance_environment_checks()
        self.assertIn("REPAIR_GRANTED", self.events())
        self.assertNotIn("NODE_VERIFIED_CHANGED", self.events())

    def test_cli_environment_advance_stays_inline(self) -> None:
        execution_id = self._changed_result()
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(a) or passing(*a, **k)):
            nodes = self.controller.environment_advance(execution_id)      # the CLI call: no checks argument
        self.assertTrue(calls)
        self.assertNotEqual("CHECKING", nodes[0].get("pending_gate"))
        self.assertEqual([], self.held.work)

    def test_sweep_is_skipped_in_emergency_stop(self) -> None:
        self._changed_result()
        with patch.object(self.controller, "_metadata_flag", side_effect=lambda name: name == "emergency_stop"):
            self.assertEqual([], self.controller.advance_environment_checks())
        with patch.object(self.controller, "_metadata_flag", return_value=True):
            self.assertEqual([], self.controller.advance_environment_checks())

    def test_paused_sweep_collects_verification_but_starts_no_integration_job(self) -> None:
        # ECO-D-071 S6: a pause stops dispatch, not verification; the node waits at READY_FOR_INTEGRATION (no failure) and proceeds after the resume.
        execution_id, _ = self.start_job_by_recover()
        with patch("forgecommand.check_runs.run_checks", side_effect=passing):
            self.held.run()
        before = self.events()
        with patch.object(self.controller, "_metadata_flag", side_effect=lambda name: name == "paused"), \
                patch.object(self.controller, "record_row_fault", side_effect=AssertionError("a pause is not a fault")):
            self.assertEqual([execution_id], self.controller.advance_environment_checks())
        self.assertEqual("READY_FOR_INTEGRATION", self.state())      # collected, and left there
        self.assertEqual(before, self.events())
        self.assertNotIn("REPAIR_GRANTED", self.events())
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM integration_jobs"))
        self.assertEqual([], self.held.work)
        # resumed: the next pass of the CLI/recovery path drives it on; the sweep itself only drives nodes that hold a check job, so use the saga call
        with patch("forgecommand.check_runs.run_checks", side_effect=passing):
            self.controller.environment_advance(execution_id, checks="job", _allow_launch=False)
            self.assertEqual("INTEGRATING", self.state())
            self.assertEqual(1, len(self.held.work))
            self.held.run()
            self.controller.advance_environment_checks()
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())

    def test_paused_sweep_collects_a_finished_integration_job(self) -> None:
        execution_id, _ = self.start_job_by_recover()
        with patch("forgecommand.check_runs.run_checks", side_effect=passing):
            self.held.run()
            self.controller.advance_environment_checks()
            self.assertEqual("INTEGRATING", self.state())
            self.held.run()
            with patch.object(self.controller, "_metadata_flag", side_effect=lambda name: name == "paused"), \
                    patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect must not re-run")):
                self.assertEqual([execution_id], self.controller.advance_environment_checks())
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())
        self.assertIn("NODE_VERIFIED_CHANGED", self.events())

    def _assert_node_without_job_is_left_alone(self, state: str) -> None:
        self._changed_result()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=?", (state,))
        before = self.events()
        reviews: list = []
        with patch.object(self.controller, "_review_environment_candidate", side_effect=lambda *a, **k: reviews.append(a)), \
                patch.object(self.controller, "environment_advance", side_effect=AssertionError("the sweep must not drive the saga")):
            self.assertEqual([], self.controller.advance_environment_checks())
            self.assertEqual([], self.controller.advance_verifications())
            self.assertEqual([], self.controller.advance_integrations())
        self.assertEqual([], reviews)
        self.assertEqual(before, self.events())
        self.assertEqual(state, self.state())

    def test_rework_node_without_a_check_job_is_not_advanced_by_the_sweep(self) -> None:
        self._assert_node_without_job_is_left_alone("REWORK")

    def test_ready_node_without_a_check_job_is_not_advanced_by_the_sweep(self) -> None:
        self._assert_node_without_job_is_left_alone("READY_FOR_INTEGRATION")

    def test_finished_verification_job_is_advanced_exactly_once(self) -> None:
        execution_id, _ = self.start_job_by_recover()
        with patch("forgecommand.check_runs.run_checks", side_effect=passing):
            self.held.run()
        self.assertEqual([], self.controller.advance_verifications())
        self.assertEqual("VERIFYING_CODE", self.state())
        self.assertEqual([execution_id], self.controller.advance_environment_checks())
        after = self.events()
        self.assertEqual(1, after.count("REVIEW_PASSED"))
        self.assertEqual("INTEGRATING", self.state())
        self.assertEqual(1, len(self.held.work))      # the integration job is the only new work
        # a second pass: the integration job is still running, so it only looks again (CHECKING) and changes nothing
        self.assertEqual([execution_id], self.controller.advance_environment_checks())
        self.assertEqual(after, self.events())
        self.assertEqual(1, len(self.held.work))

    def test_finished_integration_job_is_advanced_exactly_once(self) -> None:
        execution_id, _ = self.start_job_by_recover()
        with patch("forgecommand.check_runs.run_checks", side_effect=passing):
            self.held.run()
            self.controller.advance_environment_checks()
            self.assertEqual("INTEGRATING", self.state())
            self.held.run()
            self.assertEqual([], self.controller.advance_integrations())      # the generic sweep leaves it alone
            self.assertEqual("INTEGRATING", self.state())
            self.assertNotIn("NODE_VERIFIED_CHANGED", self.events())
            self.assertEqual([execution_id], self.controller.advance_environment_checks())
        after = self.events()
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())
        self.assertEqual(1, after.count("NODE_VERIFIED_CHANGED"))
        self.assertEqual([], self.controller.advance_environment_checks())      # nothing left to collect
        self.assertEqual([], self.controller.advance_integrations())
        self.assertEqual(after, self.events())


if __name__ == "__main__":
    unittest.main()
