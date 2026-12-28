"""P6-02 part 3: the post-integration required checks run as a controller-owned background job, off the execution lock.

The job writes evidence only (into the integration job's own row); the tick collects it under the lock and trusts it only for the same job, the same integration worktree head, the same
integration head and the same checks, on the task's current attempt with the job still RUNNING.  Fakes only: a throwaway controller root, a held thread starter and a patched
``run_checks`` (except the stop tests, which run a real ``sleep`` through the sandbox-free argv seam).  Nothing here reaches a live controller or the network.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import verification
from forgecommand.check_runs import CheckRunService
from forgecommand.errors import ConductorError
from forgecommand.verification import CheckResult
from tests import fast_fixtures
from tests.test_check_jobs_p6_02 import Held, PASS
import tests.test_controller as controller_tests
from forgecommand.packets import atomic_write_json


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class IntegrationCheckJobTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = controller_tests.ControllerTests("test_configuration_sync_is_idempotent_but_persists_real_changes")
        self.base.setUp()
        self.addCleanup(self.base.tearDown)
        self.controller = self.base.controller
        self.db = self.controller.db
        health = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        health.start()
        self.addCleanup(health.stop)
        self.held = Held()
        self.install(self.held)
        self.receipt = self.base.dispatch(task_id="D", required_checks=["true"])
        path, packet, _, self.candidate = self.base.commit_candidate(self.receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(self.receipt["attempt_id"])
        self.assertEqual("READY_FOR_INTEGRATION", self.state())

    def install(self, starter) -> CheckRunService:
        self.service = CheckRunService(lambda: self.controller, start_thread=starter)
        self.controller._check_runs = self.service
        return self.service

    def integrate(self, task_id: str = "D") -> dict:
        return self.controller.integrate_task(task_id, checks="job")

    def state(self, task_id: str = "D") -> str:
        return self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"]

    def row(self):
        return self.db.query("SELECT * FROM integration_jobs WHERE task_id='D' ORDER BY created_at DESC,rowid DESC LIMIT 1")[0]

    def evidence(self) -> dict:
        return json.loads(self.row()["verification_json"])

    def worktree(self) -> Path:
        return Path(self.row()["worktree_path"])

    def tamper(self, **changes) -> None:
        body = self.evidence()
        body["check_job"].update(changes)
        with self.db.transaction() as connection:
            connection.execute("UPDATE integration_jobs SET verification_json=? WHERE integration_job_id=?", (json.dumps(body), self.row()["integration_job_id"]))

    def start_and_finish(self, calls: list) -> dict:
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            self.assertEqual("CHECKING", self.integrate()["outcome"])
            self.held.run()
        return self.evidence()["check_job"]

    def test_a_finished_job_is_collected_and_integration_completes(self) -> None:
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            started = self.integrate()
            self.assertEqual("CHECKING", started["outcome"])
            self.assertEqual(("INTEGRATING", "RUNNING"), (self.state(), self.row()["status"]))     # the writer slot is held for the whole job
            job = self.evidence()["check_job"]
            self.assertEqual(self.row()["expected_head_sha"], job["integration_head"])
            self.assertEqual(subprocess.check_output(["git", "-C", str(self.worktree()), "rev-parse", "HEAD"], text=True).strip(), job["head_sha"])
            self.assertEqual(self.row()["integration_job_id"], started["integration_job_id"])
            self.held.run()
        self.assertEqual(("DONE", 1), (self.evidence()["check_job"]["state"], len(calls)))
        self.assertIn("stop", calls[0])
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect must not re-run the checks")):
            outcome = self.integrate()
        self.assertEqual("SIMULATED", outcome["outcome"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())
        self.assertEqual("SIMULATED", self.row()["status"])
        self.assertEqual([{"command": "true", "passed": True, "returncode": 0}], outcome["checks"])

    def test_while_the_job_runs_the_checks_are_not_started_twice(self) -> None:
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            self.assertEqual("CHECKING", self.integrate()["outcome"])
            first = self.evidence()["check_job"]["id"]
            self.assertEqual("CHECKING", self.integrate()["outcome"])
            self.assertEqual(first, self.evidence()["check_job"]["id"])
            self.held.run()
        self.assertEqual(1, len(calls))
        self.assertEqual(("INTEGRATING", "RUNNING"), (self.state(), self.row()["status"]))

    def assert_discarded_and_rerun(self, **tampering) -> None:
        calls: list = []
        job = self.start_and_finish(calls)
        self.tamper(**tampering)
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            outcome = self.integrate()
        self.assertEqual("CHECKING", outcome["outcome"])
        self.assertEqual("INTEGRATING", self.state())
        self.assertNotEqual(job["id"], self.evidence()["check_job"]["id"])
        self.assertEqual("RUNNING", self.evidence()["check_job"]["state"])
        self.assertEqual("RUNNING", self.row()["status"])

    def test_a_result_for_a_different_integration_head_is_not_trusted(self) -> None:
        self.assert_discarded_and_rerun(integration_head="0" * 40)

    def test_a_result_for_a_different_worktree_head_is_not_trusted(self) -> None:
        self.assert_discarded_and_rerun(head_sha="1" * 40)

    def test_a_result_for_changed_checks_is_not_trusted(self) -> None:
        self.assert_discarded_and_rerun(checks_digest="f" * 64)

    def test_a_result_that_cannot_be_read_is_not_trusted(self) -> None:
        self.assert_discarded_and_rerun(results="garbage")

    def test_a_dirty_integration_worktree_is_never_passed(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        (self.worktree() / "stray.txt").write_text("not committed\n", encoding="utf-8")
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("a dirty worktree must not reach the checks")):
            outcome = self.integrate()
        self.assertNotIn(outcome["outcome"], {"SIMULATED", "CHECKING"})
        self.assertEqual("FAILED", self.row()["status"])
        self.assertNotEqual("HUMAN_APPROVAL_REQUIRED", self.state())

    def test_an_extra_commit_in_the_integration_worktree_is_never_passed(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        (self.worktree() / "extra.txt").write_text("extra\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.worktree()), "add", "extra.txt"], check=True)
        subprocess.run(["git", "-C", str(self.worktree()), "commit", "-qm", "extra"], check=True)
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("a moved head must not reach the checks")):
            outcome = self.integrate()
        self.assertNotIn(outcome["outcome"], {"SIMULATED", "CHECKING"})
        self.assertEqual("FAILED", self.row()["status"])

    def test_a_result_for_a_non_current_attempt_is_not_used(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET current_attempt=current_attempt+1 WHERE task_id='D'")
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("no job may run for a non-current attempt")):
            outcome = self.integrate()
        self.assertEqual("CHECKING", outcome["outcome"])
        self.assertEqual(("INTEGRATING", "RUNNING"), (self.state(), self.row()["status"]))

    def test_an_abandoned_job_is_never_collected(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        with self.db.transaction() as connection:
            connection.execute("UPDATE integration_jobs SET status='ABANDONED' WHERE task_id='D'")
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("an abandoned job is not run or collected")):
            with self.assertRaises(ConductorError):
                self.integrate()
        self.assertNotEqual("HUMAN_APPROVAL_REQUIRED", self.state())

    def test_a_restart_with_a_running_job_starts_a_new_job_and_the_old_one_cannot_write(self) -> None:
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            self.integrate()
            old_id = self.evidence()["check_job"]["id"]
            old_work = list(self.held.work)
            self.held.work.clear()
            restarted = self.install(self.held)              # a new process: a new instance, no live threads
            self.assertNotEqual(restarted.instance, self.evidence()["check_job"]["controller_instance"])
            self.assertEqual("CHECKING", self.integrate()["outcome"])
            new_id = self.evidence()["check_job"]["id"]
            self.assertNotEqual(old_id, new_id)
            for work in old_work:       # the old thread finishes late
                work()
            self.assertEqual(("RUNNING", new_id), (self.evidence()["check_job"]["state"], self.evidence()["check_job"]["id"]))
            self.held.run()
        self.assertEqual("DONE", self.evidence()["check_job"]["state"])

    def test_a_result_written_before_a_crash_is_collected_after_the_restart(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        self.install(self.held)
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("a finished result is collected, not re-run")):
            self.assertEqual("SIMULATED", self.integrate()["outcome"])

    def test_a_job_past_its_bound_fails_in_plain_words(self) -> None:
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.integrate()
            self.tamper(started_at=(datetime.now(UTC) - timedelta(hours=3)).isoformat())
            self.service._acquired[self.evidence()["check_job"]["id"]] = datetime.now(UTC) - timedelta(hours=3)       # (the held thread never ran: say the job got its slot 3 hours ago)
            outcome = self.integrate()
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertIn("the checks did not finish in time", outcome["reason"])
        self.assertEqual("FAILED", self.row()["status"])
        self.assertEqual("TIMEOUT", self.db.query("SELECT failure_class FROM retry_decisions WHERE attempt_id=?", (self.receipt["attempt_id"],))[0]["failure_class"])

    def test_a_failed_check_is_a_deterministic_failure(self) -> None:
        bad = [CheckResult("true", False, 1, "boom")]
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: bad):
            self.integrate()
            self.held.run()
            outcome = self.integrate()
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertIn("post-integration checks failed: true", outcome["reason"])

    def test_the_writer_guard_holds_for_the_whole_job(self) -> None:
        self.base.verified_candidate("E", "other.txt", "other\n")
        self.assertEqual("READY_FOR_INTEGRATION", self.state("E"))
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.assertEqual("CHECKING", self.integrate()["outcome"])
            with self.assertRaises(ConductorError) as caught:
                self.integrate("E")
            self.assertIn("integration writer is busy", str(caught.exception))
            deferred = self.controller.integrate_ready()
            self.assertEqual([("E", "INTEGRATION_DEFERRED")], [(item["task_id"], item["outcome"]) for item in deferred])
            self.assertEqual("READY_FOR_INTEGRATION", self.state("E"))
            self.held.run()
            self.assertEqual("INTEGRATING", self.state())
            self.assertEqual("SIMULATED", self.integrate()["outcome"])
        self.assertEqual("SIMULATED", self.controller.integrate_ready()[0]["outcome"])       # the slot is free again (E declares no checks, so no job)

    def test_the_tick_hands_the_checks_to_the_job_and_the_sweep_collects_them(self) -> None:
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            results = self.controller.integrate_ready()
            self.assertEqual(["CHECKING"], [item["outcome"] for item in results])
            self.assertEqual([], self.controller.advance_integrations())       # still running: nothing to collect
            self.held.run()
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect only")):
            self.assertEqual(["D"], self.controller.advance_integrations())
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())
        self.assertEqual(1, len(calls))

    def flags(self, *names: str):
        return patch.object(self.controller, "_metadata_flag", side_effect=lambda name: name in names)

    def test_the_sweep_collects_a_finished_job_while_paused(self) -> None:
        # ECO-D-071 S6: a pause stops dispatch, not verification; the finished job is collected and the writer slot is freed.
        calls: list = []
        self.start_and_finish(calls)
        with self.flags("paused"), patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect only")):
            self.assertEqual(["D"], self.controller.advance_integrations())
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())
        self.assertEqual("SIMULATED", self.row()["status"])
        self.assertEqual([], self.db.query("SELECT 1 FROM integration_jobs WHERE status IN ('QUEUED','RUNNING','RECONCILING')"))

    def test_paused_integrate_ready_starts_no_job_and_a_fresh_call_still_refuses(self) -> None:
        with self.flags("paused"):
            self.assertEqual([], self.controller.integrate_ready())
            with self.assertRaises(ConductorError) as caught:
                self.integrate()
            self.assertIn("integration disabled by persistent controller switch", str(caught.exception))
        self.assertEqual("READY_FOR_INTEGRATION", self.state())
        self.assertEqual([], self.db.query("SELECT 1 FROM integration_jobs"))
        self.assertEqual([], self.held.work)

    def test_paused_resume_waits_on_a_running_job_and_starts_nothing(self) -> None:
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.assertEqual("CHECKING", self.integrate()["outcome"])
        with self.flags("paused"):
            self.assertEqual([], self.controller.advance_integrations())
        self.assertEqual("INTEGRATING", self.state())
        self.assertEqual(1, len(self.held.work))

    def test_paused_resume_does_not_restart_a_lost_job(self) -> None:
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.integrate()
            self.held.work.clear()
            self.install(self.held)                                  # restart: the live thread is gone
            with self.flags("paused"):
                self.assertEqual([], self.controller.advance_integrations())
                self.assertEqual("CHECKING", self.integrate()["outcome"])
            self.assertEqual([], self.held.work)
            self.assertEqual("INTEGRATING", self.state())
            self.assertEqual("RUNNING", self.row()["status"])
            self.controller.advance_integrations()                   # after the resume the job is started again
        self.assertEqual(1, len(self.held.work))

    def test_paused_inline_resume_is_refused(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        with self.flags("paused"), self.assertRaises(ConductorError):
            self.controller.integrate_task("D")                      # inline checks would be new work
        self.assertEqual("INTEGRATING", self.state())

    def test_emergency_stop_collects_nothing(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        with self.flags("emergency_stop"):
            self.assertEqual([], self.controller.advance_integrations())
            with self.assertRaises(ConductorError):
                self.integrate()
        with self.flags("paused", "emergency_stop"):
            self.assertEqual([], self.controller.advance_integrations())
        self.assertEqual("INTEGRATING", self.state())

    def test_recovery_starts_a_job_instead_of_running_the_checks_under_the_lock(self) -> None:
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.integrate()
            old_work = list(self.held.work)
            self.held.work.clear()
            self.install(self.held)                                  # restart
            recovered = self.controller.recover()
        self.assertEqual(["CHECKING"], [item["outcome"] for item in recovered["integration_reconciled"]])
        self.assertEqual("RUNNING", self.evidence()["check_job"]["state"])
        self.assertEqual(1, len(self.held.work))
        self.assertEqual(1, len(old_work))

    def test_the_command_line_stays_inline(self) -> None:
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            outcome = self.controller.integrate_task("D")            # the command line's call
        self.assertEqual("SIMULATED", outcome["outcome"])
        self.assertEqual([{}], calls)
        self.assertNotIn("check_job", self.evidence())

    def test_the_command_line_sweep_stays_inline(self) -> None:
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            outcome = self.controller.integrate_ready(checks="inline")
        self.assertEqual(["SIMULATED"], [item["outcome"] for item in outcome])
        self.assertEqual([{}], calls)

    def test_no_required_checks_starts_no_job(self) -> None:
        with patch.object(self.controller, "_environment_immutable_required_checks", return_value=[]), \
             patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: []) as runner:
            with self.db.transaction() as connection:
                connection.execute("UPDATE tasks SET required_checks_json='[]' WHERE task_id='D'")
            outcome = self.integrate()
        self.assertEqual("SIMULATED", outcome["outcome"])
        self.assertEqual(1, runner.call_count)
        self.assertNotIn("check_job", self.evidence())

    def test_an_attempt_and_its_integration_job_never_collide_in_the_service(self) -> None:
        self.integrate()
        job_id = self.row()["integration_job_id"]
        self.assertFalse(self.service.stop_attempt(job_id))
        self.assertFalse(self.service.stop_integration(self.receipt["attempt_id"]))
        self.assertTrue(self.service.stop_integration(job_id))

    def real_job(self):
        marker = Path(self.base.temp.name) / "check.pid"
        real = CheckRunService(lambda: self.controller)           # real daemon threads
        self.controller._check_runs = real
        argv = lambda command, worktree: ["/bin/sh", "-c", f"echo $$ > {marker}; exec sleep 60"]   # noqa: E731
        patches = [patch.object(verification, "check_argv_factory", argv), patch.object(verification, "_job_backend", return_value=None)]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        self.assertEqual("CHECKING", self.integrate()["outcome"])
        deadline = time.time() + 10
        while not marker.exists() and time.time() < deadline:
            time.sleep(0.05)
        pid = int(marker.read_text().strip())
        os.kill(pid, 0)                                           # running
        return pid

    def assert_gone(self, pid: int) -> None:
        for _ in range(60):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.05)
        self.fail("the check process was still running")

    def test_cancel_stops_the_check_process_and_closes_the_job(self) -> None:
        pid = self.real_job()
        self.controller.cancel_task("D")
        self.assert_gone(pid)
        self.assertEqual("CANCELED", self.state())
        self.assertEqual("ABANDONED", self.row()["status"])
        self.assertNotIn("check_job", self.evidence())

    def test_abandoning_an_orphaned_job_stops_the_check_process(self) -> None:
        pid = self.real_job()
        with self.db.transaction() as connection:       # the task left INTEGRATING by some other route
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id='D'")
        self.assertEqual([self.row()["integration_job_id"]], self.controller._abandon_orphaned_integration_jobs())
        self.assert_gone(pid)

    def test_a_failure_of_the_job_stops_the_check_process(self) -> None:
        pid = self.real_job()
        (self.worktree() / "stray.txt").write_text("dirty\n", encoding="utf-8")
        outcome = self.integrate()                                 # the dirty worktree fails the job before any result is used
        self.assertNotIn(outcome["outcome"], {"SIMULATED", "CHECKING"})
        self.assert_gone(pid)

    def test_a_state_edge_out_of_integrating_signals_the_job(self) -> None:
        self.integrate()
        job_id = self.row()["integration_job_id"]
        event = self.service._inflight[self.service._by_attempt[f"integration:{job_id}"]]
        self.controller.transition("D", "CANCEL_REQUESTED", actor="human", reason="test")
        self.assertTrue(event.is_set())


class MissingWorktreeWords(unittest.TestCase):
    def test_the_refusal_names_the_branch_and_the_command_to_run_next(self) -> None:
        import forgecommand.integration as integration
        source = Path(integration.__file__).read_text(encoding="utf-8")
        self.assertNotIn("manual recovery required", source)
        self.assertNotIn("branch -D", source)
        self.assertIn("worktree add {worktree} {branch}", source)
        self.assertIn("run `forgecommand integrate {task_id}` again", source)


if __name__ == "__main__":
    unittest.main()

    # ECO-D-071 S4: a check result is for the head it ran on; if the default branch moved, it is discarded and the next pass integrates on the new head.
    def advance_default_branch(self) -> str:
        repo = self.db.query("SELECT local_checkout,default_branch FROM repositories")[0]
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.test"}
        checkout, ref = repo["local_checkout"], f"refs/heads/{repo['default_branch']}"
        tree = subprocess.check_output(["git", "-C", checkout, "rev-parse", f"{ref}^{{tree}}"], text=True).strip()
        old = subprocess.check_output(["git", "-C", checkout, "rev-parse", ref], text=True).strip()
        new = subprocess.check_output(["git", "-C", checkout, "commit-tree", tree, "-p", old, "-m", "main moved"], text=True, env=env).strip()
        subprocess.run(["git", "-C", checkout, "update-ref", ref, new, old], check=True)
        return new

    def moved_close_job_path(self) -> dict:
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.assertEqual("CHECKING", self.integrate()["outcome"])
            self.held.run()
            self.advance_default_branch()
            return self.integrate()

    def assert_head_moved_close(self, outcome: dict) -> None:
        self.assertEqual("READY_FOR_INTEGRATION", outcome["outcome"])
        self.assertTrue(outcome["controller_fault"])
        self.assertFalse(outcome["alert"])
        self.assertIn("the main branch moved during the joining checks", outcome["reason"])
        self.assertEqual("FAILED", self.row()["status"])
        self.assertTrue(self.evidence()["head_moved"])
        self.assertEqual("READY_FOR_INTEGRATION", self.state())
        self.assertEqual(1, self.db.query("SELECT COUNT(*) n FROM attempts WHERE task_id='D'")[0]["n"])

    def test_s4_a_moved_head_discards_the_job_result_and_the_next_pass_integrates_on_the_new_head(self) -> None:
        self.assert_head_moved_close(self.moved_close_job_path())
        new_head = subprocess.check_output(["git", "-C", self.db.query("SELECT local_checkout FROM repositories")[0]["local_checkout"], "rev-parse", "HEAD"], text=True).strip()
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.assertEqual("CHECKING", self.controller.integrate_ready()[0]["outcome"])
            self.assertEqual(new_head, self.row()["expected_head_sha"])
            self.held.run()
            self.assertEqual("SIMULATED", self.integrate()["outcome"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())

    def test_s4_a_moved_head_discards_an_inline_result_too(self) -> None:
        def move(*a, **k):
            self.advance_default_branch()
            return PASS
        with patch("forgecommand.controller.run_checks", side_effect=move):
            outcome = self.controller.integrate_task("D", checks="inline")
        self.assert_head_moved_close(outcome)
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.assertEqual("SIMULATED", self.controller.integrate_task("D", checks="inline")["outcome"])

    def test_s4_three_moved_heads_in_a_row_do_not_raise_the_alert(self) -> None:
        for _ in range(3):
            def move(*a, **k):
                self.advance_default_branch()
                return PASS
            with patch("forgecommand.controller.run_checks", side_effect=move):
                self.assert_head_moved_close(self.controller.integrate_task("D", checks="inline"))
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.assertEqual("SIMULATED", self.controller.integrate_ready(checks="inline")[0]["outcome"])

    def test_s4_the_fault_streak_skips_moved_heads_but_counts_real_faults(self) -> None:
        from forgecommand.integration import controller_fault_streak
        attempt = self.receipt["attempt_id"]
        def add(n: int, body: dict, status: str = "FAILED") -> None:
            with self.db.transaction() as connection:
                connection.execute(
                    "INSERT INTO integration_jobs (integration_job_id,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,status,created_at,branch_name,worktree_path,verification_json) "
                    "SELECT ?,repository_id,task_id,attempt_id,candidate_sha,expected_head_sha,?,?,branch_name,worktree_path,? FROM integration_jobs WHERE task_id='D' LIMIT 1",
                    (f"streak-{n}", status, f"2099-01-01T00:00:{n:02d}+00:00", json.dumps(body)))
        self.integrate()       # a RUNNING seed row for the copy below
        fault, moved = {"controller_fault": True}, {"controller_fault": True, "head_moved": True}
        for n, body in enumerate([fault, moved, moved, fault, moved, fault], start=1):
            add(n, body)
        self.assertEqual(3, controller_fault_streak(self.db.query, attempt))
        add(7, {"error": "a failed check"})
        self.assertEqual(0, controller_fault_streak(self.db.query, attempt))
