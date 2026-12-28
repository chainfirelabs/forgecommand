"""FC-M2P2-SANDBOX-UNAVAIL: when the controller's check sandbox cannot run, verification stops the task plainly (BLOCKED, Retry offered) instead of sending good work to rework."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import check_runs, states, stopped_work, verification
from forgecommand.verification import CheckResult, run_checks
from tests import fast_fixtures
from tests import test_controller as controller_tests

HEALTHY_ENDPOINT = patch("forgecommand.controller.endpoint_healthy", return_value=True)
HEADLINE = "Checks could not run: the check sandbox is unavailable on this controller"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ResultMarking(unittest.TestCase):
    """Only the sandbox paths set the marker; a refusal of the check's program and a missing executable keep their old meaning."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.worktree = Path(self.temp.name)

    def test_the_marker_is_set_by_the_sandbox_paths(self) -> None:
        with patch.object(verification, "BWRAP_EXECUTABLE", str(self.worktree / "no-bwrap")):
            results = run_checks(self.worktree, ["true"])
        self.assertEqual([(False, 126, True)], [(r.passed, r.returncode, r.sandbox_unavailable) for r in results])

    def test_a_broken_job_backend_configuration_is_marked(self) -> None:
        from forgecommand import check_jobs
        with patch.dict(os.environ, {check_jobs.CONFIG_ENV: "{broken"}):
            results = run_checks(self.worktree, ["true"])
        self.assertEqual([(False, 126, True)], [(r.passed, r.returncode, r.sandbox_unavailable) for r in results])

    def test_a_real_failing_check_is_not_marked(self) -> None:
        def fake_run(argv, **kwargs):
            return verification.subprocess.CompletedProcess(argv, 1, stdout="1 failed\n", stderr="")
        with patch.object(verification.subprocess, "run", fake_run):
            results = run_checks(self.worktree, ["pytest"], argv_factory=lambda command, worktree: ["/usr/bin/true"])
        self.assertEqual([(False, 1, False)], [(r.passed, r.returncode, r.sandbox_unavailable) for r in results])

    def test_bubblewrap_refusing_to_start_is_marked_but_a_check_that_merely_fails_is_not(self) -> None:
        def refuse(argv, **kwargs):
            return verification.subprocess.CompletedProcess(argv, 1, stdout="", stderr="bwrap: setting up uid map: Permission denied\n")
        with patch.object(verification.subprocess, "run", refuse):
            results = run_checks(self.worktree, ["true"], argv_factory=lambda command, worktree: ["/usr/bin/true"])
        self.assertTrue(results[0].sandbox_unavailable)

    def test_a_check_that_prints_bwrap_itself_is_not_marked_when_the_sandbox_starts(self) -> None:
        # The check's own stderr can start with "bwrap:"; only a failing fresh probe makes it a sandbox stop.
        def fake_run(argv, **kwargs):
            return verification.subprocess.CompletedProcess(argv, 1, stdout="", stderr="bwrap: pretend\n")
        with patch.object(verification.subprocess, "run", fake_run), patch.object(verification, "probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")):
            results = run_checks(self.worktree, ["true"], argv_factory=lambda command, worktree: ["/usr/bin/true"])
        self.assertEqual((False, 1, False), (results[0].passed, results[0].returncode, results[0].sandbox_unavailable))

    def test_a_missing_executable_is_not_marked(self) -> None:
        def missing(argv, **kwargs):
            raise FileNotFoundError(2, "no such file", "/nope")
        with patch.object(verification.subprocess, "run", missing):
            results = run_checks(self.worktree, ["true"], argv_factory=lambda command, worktree: ["/nope"])
        self.assertEqual((False, 126, False), (results[0].passed, results[0].returncode, results[0].sandbox_unavailable))

    def test_a_program_refusal_is_not_marked(self) -> None:
        from forgecommand import check_program_rules
        refused = check_program_rules.Refused("not allowed")
        with patch.object(check_program_rules, "resolve_and_inspect", return_value=refused):
            results = run_checks(self.worktree, [verification.CatalogCheck("catalog/check", ("/bin/x",))], argv_factory=lambda command, worktree: ["/usr/bin/true"])
        self.assertEqual((False, 126, False), (results[0].passed, results[0].returncode, results[0].sandbox_unavailable))

    def test_the_marker_survives_a_stored_check_job_result(self) -> None:
        marked = CheckResult("true", False, 126, "controller check sandbox unavailable: x", sandbox_unavailable=True)
        plain = CheckResult("true", False, 1, "boom")
        self.assertEqual([marked], check_runs._decode([check_runs._encode(marked)]))  # noqa: SLF001 - the test inspects private state
        self.assertEqual([plain], check_runs._decode([check_runs._encode(plain)]))  # noqa: SLF001 - the test inspects private state
        self.assertNotIn("sandbox_unavailable", check_runs._encode(plain))  # noqa: SLF001 - the test inspects private state

    def test_the_detail_is_the_short_cause(self) -> None:
        self.assertEqual("bubblewrap is not installed at /usr/bin/bwrap", verification.sandbox_unavailable_detail(
            [CheckResult("true", False, 126, "controller check sandbox unavailable: bubblewrap is not installed at /usr/bin/bwrap", sandbox_unavailable=True)]))
        self.assertIsNone(verification.sandbox_unavailable_detail([CheckResult("true", False, 1, "boom")]))


class VerificationOutcome(unittest.TestCase):
    dispatch = controller_tests.ControllerTests.dispatch
    result_packet = controller_tests.ControllerTests.result_packet
    _changed_candidate = controller_tests.ControllerTests._changed_candidate  # noqa: SLF001 - the test inspects private state

    def setUp(self) -> None:
        controller_tests.ControllerTests.setUp(self)
        self.addCleanup(self.temp.cleanup)

    def row(self, sql: str, args: tuple = ()):
        return self.controller.db.query(sql, args)

    def state(self, task_id: str) -> str:
        return str(self.row("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    @HEALTHY_ENDPOINT
    def test_an_unavailable_sandbox_blocks_the_task_and_does_not_judge_the_work(self, _health) -> None:
        receipt = self._changed_candidate("no-sandbox", required_checks=["true"])
        down = [CheckResult("true", False, 126, "controller check sandbox unavailable: bubblewrap is not installed at /usr/bin/bwrap", sandbox_unavailable=True)]
        with patch("forgecommand.controller.run_checks", return_value=down):
            outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual("BLOCKED", outcome["outcome"])
        self.assertEqual("BLOCKED", self.state("no-sandbox"))
        self.assertTrue(outcome["reason"].startswith(HEADLINE))
        self.assertIn("bubblewrap is not installed", outcome["reason"])
        self.assertIn("The work itself was not judged. Run `forgecommand doctor` and look at sandbox.controller_checks; after fixing it, choose Retry.", outcome["reason"])
        # the audit row and the transition carry the same words; nothing was recorded as a failure, so nothing retries by itself
        events = self.row("SELECT reason,details_json FROM audit_events WHERE event_type='CHECK_SANDBOX_UNAVAILABLE' AND task_id=?", ("no-sandbox",))
        self.assertEqual(1, len(events))
        self.assertEqual(outcome["reason"], events[0]["reason"])
        moved = self.row("SELECT reason FROM audit_events WHERE event_type='TASK_STATE_CHANGED' AND task_id=? ORDER BY audit_id DESC LIMIT 1", ("no-sandbox",))
        self.assertTrue(moved[0]["reason"].startswith(HEADLINE))
        self.assertEqual([], self.row("SELECT 1 FROM retry_decisions WHERE attempt_id=?", (receipt["attempt_id"],)))
        # the evidence is kept, and it is not a pass
        evidence = json.loads(self.row("SELECT verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["verification_json"])
        self.assertEqual("FAILED", evidence["status"])
        self.assertIn("sandbox unavailable", evidence["checks"][0]["output"])
        # Retry is offered (and Cancel); the stopped-work view says plainly what happened
        self.assertIn("retry", [item["action"] for item in states.legal_operator_actions("BLOCKED", "SHADOW")])
        with self.controller.db.transaction(immediate=False) as connection:
            shown = stopped_work.describe(connection, "no-sandbox")
        self.assertEqual(stopped_work.TEMPORARY, shown["cause"])
        self.assertEqual("The check sandbox is unavailable", shown["cause_label"])
        self.assertIn("check sandbox is unavailable", shown["what"])
        self.assertTrue(any("forgecommand doctor" in line for line in shown["help"]))

    @HEALTHY_ENDPOINT
    def test_a_real_failing_check_still_goes_to_rework(self, _health) -> None:
        receipt = self._changed_candidate("bad-code", required_checks=["false"])
        with patch("forgecommand.controller.run_checks", return_value=[CheckResult("false", False, 1, "1 failed")]):
            outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertEqual("REWORK", self.state("bad-code"))
        self.assertIn("required checks failed", outcome["reason"])
        self.assertEqual([], self.row("SELECT 1 FROM audit_events WHERE event_type='CHECK_SANDBOX_UNAVAILABLE'"))
        self.assertEqual(1, len(self.row("SELECT 1 FROM retry_decisions WHERE attempt_id=?", (receipt["attempt_id"],))))

    @HEALTHY_ENDPOINT
    def test_a_program_refusal_still_goes_to_rework(self, _health) -> None:
        receipt = self._changed_candidate("refused-program", required_checks=["true"])
        refused = [CheckResult("true", False, 126, "controller check sandbox unavailable: the check program is not allowed")]      # (not marked: it is the program, not the sandbox)
        with patch("forgecommand.controller.run_checks", return_value=refused):
            outcome = self.controller.verify_attempt(receipt["attempt_id"])
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertEqual("REWORK", self.state("refused-program"))
        self.assertEqual([], self.row("SELECT 1 FROM audit_events WHERE event_type='CHECK_SANDBOX_UNAVAILABLE'"))


if __name__ == "__main__":
    unittest.main()
