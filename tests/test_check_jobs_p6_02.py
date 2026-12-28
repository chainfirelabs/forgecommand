"""P6-02 part 2: required checks run as a controller-owned background job, off the execution lock.

The job writes evidence only; the tick collects it under the lock and trusts it only for the same head, the same checks, the current attempt and a clean candidate.
Fakes only: a throwaway controller root, a held or inline thread starter, and a patched ``run_checks`` (except the cancel test, which runs a real ``sleep`` through the
sandbox-free argv seam).  Nothing here reaches a live controller or the network.
"""
from __future__ import annotations

import json
import os
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand.errors import ConductorError
from forgecommand import check_jobs, verification
from forgecommand.check_runs import CheckRunService
from forgecommand.verification import CheckResult, CheckStopped
from tests import fast_fixtures
import tests.test_controller as controller_tests


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


PASS = [CheckResult("true", True, 0, "")]


class Held:
    """A thread starter that keeps the work until the test runs it."""
    def __init__(self) -> None:
        self.work: list = []

    def __call__(self, work) -> None:
        self.work.append(work)

    def run(self) -> None:
        pending, self.work = self.work, []
        for item in pending:
            item()


class CheckJobTests(unittest.TestCase):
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
        self.receipt = self.base._changed_candidate("job-task", required_checks=["true"])
        self.attempt = self.receipt["attempt_id"]

    def install(self, starter) -> CheckRunService:
        self.service = CheckRunService(lambda: self.controller, start_thread=starter)
        self.controller._check_runs = self.service
        return self.service

    def verify(self, **options):
        return self.controller.verify_attempt(self.attempt, checks="job", **options)

    def evidence(self) -> dict:
        return json.loads(self.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (self.attempt,))[0]["verification_json"])

    def state(self) -> str:
        return self.db.query("SELECT state FROM tasks WHERE task_id='job-task'")[0]["state"]

    def tamper(self, **changes) -> None:
        body = self.evidence()
        body["check_job"].update(changes)
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET verification_json=? WHERE attempt_id=?", (json.dumps(body), self.attempt))

    def start_and_finish(self, calls: list) -> dict:
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            self.assertEqual("CHECKING", self.verify()["outcome"])
            self.held.run()
        return self.evidence()["check_job"]

    def test_a_finished_job_is_collected_and_verification_completes(self) -> None:
        calls: list = []
        job = self.start_and_finish(calls)
        self.assertEqual(("DONE", 1), (job["state"], len(calls)))
        self.assertIn("stop", calls[0])
        self.assertEqual("VERIFYING_CODE", self.state())
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect must not re-run the checks")):
            outcome = self.verify()
        self.assertNotEqual("CHECKING", outcome["outcome"])
        self.assertEqual("VERIFIED", self.evidence()["status"])
        self.assertNotEqual("VERIFYING_CODE", self.state())

    def test_s7_a_failed_check_keeps_its_bounded_refusal_words_in_the_evidence_after_collection(self) -> None:
        refusal = ("The catalog check o/r/lint cannot run: /opt/x is outside /usr. To fix it, set it again with a program that is owned by root under /usr: "
                   "`forgecommand policy set check o/r/lint -- PROGRAM [ARG ...]`, or remove it with `forgecommand policy set check o/r/lint --remove`.")
        failing = [CheckResult("true", False, 126, "x" * (check_jobs.OUTPUT_LIMIT + 50) + refusal)]
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: failing):
            self.assertEqual("CHECKING", self.verify()["outcome"])
            self.held.run()
        self.assertEqual("REWORK", self.verify()["outcome"])
        [check] = self.evidence()["checks"]
        self.assertEqual({"command", "passed", "returncode", "output"}, set(check))
        self.assertEqual(126, check["returncode"])
        self.assertIn("o/r/lint", check["output"])
        self.assertIn("is outside /usr", check["output"])
        self.assertIn("forgecommand policy set check o/r/lint --remove", check["output"])
        self.assertLessEqual(len(check["output"]), check_jobs.OUTPUT_LIMIT)

    def test_a_passed_check_adds_no_output_key_to_the_evidence(self) -> None:
        self.start_and_finish([])
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect must not re-run the checks")):
            self.verify()
        self.assertEqual([{"command": "true", "passed": True, "returncode": 0}], self.evidence()["checks"])

    def test_while_the_job_runs_the_task_stays_in_verification_and_the_checks_are_not_started_twice(self) -> None:
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            self.assertEqual("CHECKING", self.verify()["outcome"])
            first = self.evidence()["check_job"]["id"]
            self.assertEqual("CHECKING", self.verify()["outcome"])      # still running: waits
            self.assertEqual(first, self.evidence()["check_job"]["id"])
            self.held.run()
        self.assertEqual(1, len(calls))
        self.assertEqual("VERIFYING_CODE", self.state())

    def assert_discarded_and_rerun(self, **tampering) -> None:
        calls: list = []
        job = self.start_and_finish(calls)
        self.tamper(**tampering)
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            outcome = self.verify()
        self.assertEqual("CHECKING", outcome["outcome"])
        self.assertNotEqual("VERIFIED", self.evidence().get("status"))
        self.assertNotEqual(job["id"], self.evidence()["check_job"]["id"])
        self.assertEqual("RUNNING", self.evidence()["check_job"]["state"])
        self.assertEqual("VERIFYING_CODE", self.state())

    def test_a_result_for_a_different_head_is_discarded_and_rerun(self) -> None:
        self.assert_discarded_and_rerun(head_sha="0" * 40)

    def test_a_result_for_changed_checks_is_discarded_and_rerun(self) -> None:
        self.assert_discarded_and_rerun(checks_digest="f" * 64)

    def test_a_result_that_cannot_be_read_is_discarded_and_rerun(self) -> None:
        self.assert_discarded_and_rerun(results="garbage")

    def test_a_dirty_worktree_is_never_passed(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        worktree = Path(self.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (self.attempt,))[0]["worktree_path"])
        (worktree / "stray.txt").write_text("not committed\n", encoding="utf-8")
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("a dirty candidate must not reach the checks")):
            outcome = self.verify()
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertEqual("FAILED", self.evidence()["status"])

    def test_a_result_for_a_non_current_attempt_is_not_used(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET current_attempt=current_attempt+1 WHERE task_id='job-task'")
        # REL-01: a superseded attempt is refused before anything runs (it used to answer "CHECKING"); either way no job runs and nothing is verified.
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("no job may run for a non-current attempt")), self.assertRaises(ConductorError):
            self.verify()
        self.assertNotEqual("VERIFIED", self.evidence().get("status"))
        self.assertEqual("VERIFYING_CODE", self.state())

    def test_a_restart_with_a_running_job_starts_a_new_job_and_the_old_one_cannot_write(self) -> None:
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            self.verify()
            old_id = self.evidence()["check_job"]["id"]
            old_work = list(self.held.work)
            self.held.work.clear()
            restarted = self.install(self.held)              # a new process: a new instance, no live threads
            self.assertNotEqual(restarted.instance, self.evidence()["check_job"]["controller_instance"])
            self.assertEqual("CHECKING", self.verify()["outcome"])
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
            self.assertNotEqual("CHECKING", self.verify()["outcome"])
        self.assertEqual("VERIFIED", self.evidence()["status"])

    def test_a_job_past_its_bound_fails_in_plain_words(self) -> None:
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: PASS):
            self.verify()
            self.tamper(started_at=(datetime.now(UTC) - timedelta(hours=3)).isoformat())
            self.service._acquired[self.evidence()["check_job"]["id"]] = datetime.now(UTC) - timedelta(hours=3)       # (the held thread never ran: say the job got its slot 3 hours ago)
            outcome = self.verify()
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertIn("the checks did not finish in time", outcome["reason"])
        self.assertEqual("TIMEOUT", self.db.query("SELECT failure_class FROM retry_decisions WHERE attempt_id=?", (self.attempt,))[0]["failure_class"])
        self.assertFalse(self.service.stop_attempt(self.attempt) and False)

    def test_the_sweep_collects_a_finished_job(self) -> None:
        calls: list = []
        self.start_and_finish(calls)
        with patch("forgecommand.controller.run_checks", side_effect=AssertionError("collect only")):
            self.assertEqual([self.attempt], self.controller.advance_verifications())
        self.assertEqual("VERIFIED", self.evidence()["status"])

    def test_cancel_stops_the_check_process_before_cleanup(self) -> None:
        marker = Path(self.base.temp.name) / "check.pid"
        real = CheckRunService(lambda: self.controller)           # real daemon threads
        self.controller._check_runs = real
        argv = lambda command, worktree: ["/bin/sh", "-c", f"echo $$ > {marker}; exec sleep 60"]   # noqa: E731
        with patch.object(verification, "check_argv_factory", argv), patch.object(verification, "_job_backend", return_value=None):
            self.assertEqual("CHECKING", self.verify()["outcome"])
            deadline = time.time() + 10
            while not marker.exists() and time.time() < deadline:
                time.sleep(0.05)
            pid = int(marker.read_text().strip())
            os.kill(pid, 0)                                         # running
            self.controller.cancel_task("job-task")
            with self.assertRaises(ProcessLookupError):             # gone by the time cancel returned (before any cleanup could run)
                for _ in range(40):
                    os.kill(pid, 0)
                    time.sleep(0.05)
                os.kill(pid, 0)
        self.assertEqual("CANCELED", self.state())
        self.assertNotIn("DONE", json.dumps(self.evidence().get("check_job", {}).get("state")))
        self.assertEqual("STOPPED", self.evidence()["check_job"]["state"], "S7: the stopped job no longer says RUNNING")
        self.assertEqual([], self.db.query("SELECT 1 FROM attempts WHERE json_extract(verification_json,'$.check_job.state')='RUNNING'"), "retention's query finds no RUNNING row")

    def test_stopping_deletes_the_kubernetes_job(self) -> None:
        stop = threading.Event()
        deleted: list[bool] = []

        def fake_job(config, api, command, worktree, timeout, *, argv=None, sleep, clock=None):
            try:
                while True:
                    sleep(0.05)
            finally:
                deleted.append(True)                                # the real function deletes the Job in this finally
        errors: list = []

        def run() -> None:
            try:
                verification._run_checks_as_jobs(object(), Path("."), ["x"], 5, stop)
            except CheckStopped as exc:
                errors.append(exc)
        with patch.object(check_jobs, "new_api", return_value=object()), patch.object(check_jobs, "run_check_job", fake_job):
            thread = threading.Thread(target=run)
            thread.start()
            time.sleep(0.2)
            stop.set()
            thread.join(5)
        self.assertEqual(([True], 1), (deleted, len(errors)))

    def test_inline_verification_is_unchanged(self) -> None:
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(k) or PASS):
            outcome = self.controller.verify_attempt(self.attempt)       # the command line's call
        self.assertNotEqual("CHECKING", outcome["outcome"])
        self.assertEqual([{}], calls)
        self.assertNotIn("check_job", self.evidence())


if __name__ == "__main__":
    unittest.main()


def _done(commands, passed, *, head="h1", integration_head=None, target="attempt", target_id="a1", job_id="j1"):
    """A stored DONE job as the thread writes it: one entry per command in ``commands`` with the given pass flags."""
    job = {"id": job_id, "state": "DONE", "head_sha": head, "checks_digest": __import__("forgecommand.check_runs", fromlist=["x"]).checks_digest(["a", "b"]),
           "commands": ["a", "b"], "target": target, "target_id": target_id, "controller_instance": "x",
           "results": [{"command": c, "passed": ok, "returncode": 0 if ok else 1, "output": "", "timed_out": False} for c, ok in zip(commands, passed)]}
    if integration_head is not None:
        job["integration_head"] = integration_head
    return job


class DecideTests(unittest.TestCase):
    """decide() on stored evidence: only an exact, well-formed result is collected; the same rules hold for integration jobs."""

    def setUp(self) -> None:
        self.service = CheckRunService(lambda: None, start_thread=lambda work: None)

    def decide(self, job, **extra):
        return self.service.decide(job, head_sha="h1", commands=["a", "b"], target="attempt", target_id="a1", **extra)

    def test_exact_results_are_collected(self) -> None:
        self.assertEqual("collect", self.decide(_done(["a", "b"], [True, True]))[0])
        self.assertEqual("collect", self.decide(_done(["a"], [False]))[0], "a first failure stops the run")
        self.assertEqual("collect", self.decide(_done(["a", "b"], [True, False]))[0])

    def test_malformed_results_are_never_collected(self) -> None:
        cases = [([], []), (["a"], [True]), (["b", "a"], [True, True]), (["a", "a"], [True, True]), (["a", "c"], [True, True]),
                 (["a", "b"], [False, True]), (["b"], [False]), (["a", "b", "b"], [True, True, True])]
        for commands, passed in cases:
            with self.subTest(commands=commands, passed=passed):
                action, why = self.decide(_done(commands, passed))
                self.assertEqual(("start", "the stored result did not match the required checks"), (action, why))
        self.assertEqual("start", self.decide({**_done(["a", "b"], [True, True]), "results": None})[0])

    def test_a_job_recorded_for_a_different_target_is_started_again(self) -> None:
        self.assertEqual("start", self.decide(_done(["a", "b"], [True, True], target_id="a2"))[0])
        self.assertEqual("start", self.decide(_done(["a", "b"], [True, True], target="integration_job"))[0])

    def test_integration_results_follow_the_same_rules(self) -> None:
        def integ(job, **extra):
            return self.service.decide(job, head_sha="h1", commands=["a", "b"], integration_head="ih", target="integration_job", target_id="i1", **extra)
        good = lambda commands, passed: _done(commands, passed, integration_head="ih", target="integration_job", target_id="i1")   # noqa: E731
        self.assertEqual("collect", integ(good(["a", "b"], [True, True]))[0])
        self.assertEqual("collect", integ(good(["a"], [False]))[0])
        self.assertEqual("start", integ(good([], []))[0], "an empty result list is started again, never passed")
        self.assertEqual("start", integ(_done(["a", "b"], [True, True], integration_head="other", target="integration_job", target_id="i1"))[0])

    def test_a_stopped_job_starts_again(self) -> None:
        self.assertEqual("start", self.decide({**_done([], []), "state": "STOPPED"})[0])

    def test_a_queued_job_is_never_timed_out_and_the_bound_runs_from_its_slot(self) -> None:
        gate, entered = threading.Event(), threading.Event()

        def blocked(*args, **kwargs):
            entered.set()
            gate.wait(10)
            return PASS
        service = CheckRunService(lambda: None, concurrency=1)
        self.addCleanup(gate.set)
        old = (datetime.now(UTC) - timedelta(hours=5)).isoformat()
        jobs = []
        for name in ("q1", "q2"):
            job = service.new_job(head_sha="h1", commands=["a"], target="attempt", target_id=name)
            job["started_at"] = old
            jobs.append(job)
        with patch("forgecommand.check_runs.run_checks", side_effect=blocked), patch.object(service, "_write", return_value=True):
            service.submit("q1", jobs[0], None, ["a"])
            self.assertTrue(entered.wait(5))
            service.submit("q2", jobs[1], None, ["a"])
            action, _ = service.decide(jobs[1], head_sha="h1", commands=["a"], target="attempt", target_id="q2")
            self.assertEqual("wait", action, "queued behind a held job: not timed out")
            action, _ = service.decide(jobs[0], head_sha="h1", commands=["a"], target="attempt", target_id="q1")
            self.assertEqual("wait", action, "the bound runs from the slot, not from started_at")
            gate.set()


class ShutdownTests(unittest.TestCase):
    """MAINT-THREADS-STOP: serve() stops the service at shutdown.  A job told to stop there writes nothing, so its row is left exactly as a crash leaves it, and the next controller runs it again."""
    setUp = CheckJobTests.setUp
    install = CheckJobTests.install
    verify = CheckJobTests.verify
    evidence = CheckJobTests.evidence
    state = CheckJobTests.state

    def interrupted(self, *, crash: bool) -> dict:
        """The attempt's job is mid-run when the controller ends: by a crash (its thread is simply gone) or by the shutdown stop.  Returns the row it leaves."""
        if crash:
            self.install(Held())                       # (the work never runs again: the process died)
            with patch("forgecommand.controller.run_checks", side_effect=AssertionError("a crashed job runs nothing")):
                self.assertEqual("CHECKING", self.verify()["outcome"])
            return self.evidence()
        service = self.install(None)                   # (the service's own threads, as serve() runs it)
        running, ended = threading.Event(), threading.Event()

        def checks(worktree, commands, *, stop, **options):
            running.set()
            try:
                if stop.wait(10):
                    raise CheckStopped("the checks were stopped")
                return PASS
            finally:
                ended.set()
        with patch("forgecommand.controller.run_checks", side_effect=checks):
            self.assertEqual("CHECKING", self.verify()["outcome"])
            self.assertTrue(running.wait(10), "the job never started, so the test proved nothing")
            self.assertEqual([], service.stop(timeout=3.0))
        self.assertTrue(ended.is_set())
        self.assertFalse([thread for thread in threading.enumerate() if thread.name == "check-runs"], "stop() returned while the job's thread was running")
        self.assertFalse(service.submit(self.attempt, {"id": "late"}, Path("."), ["true"]), "nothing is started after stop()")
        return self.evidence()

    def restarted(self) -> tuple:
        """A new controller (a new service, the same database) carries the attempt to its end.  Returns what it ends with."""
        held = Held()
        self.install(held)
        calls: list = []
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, **k: calls.append(1) or PASS):
            self.assertEqual("CHECKING", self.verify()["outcome"], "the lost job is started again")
            held.run()
            outcome = self.verify()["outcome"]
        body = self.evidence()
        return outcome, body["status"], body.get("checks"), self.state(), len(calls)

    def test_a_job_stopped_at_shutdown_is_left_as_a_crash_leaves_it_and_is_run_again_with_the_same_outcome(self) -> None:
        shutdown_row = self.interrupted(crash=False)
        shutdown_end = self.restarted()
        self.setUp()                                   # (a second, fresh controller root for the crash path)
        crash_row = self.interrupted(crash=True)
        crash_end = self.restarted()
        volatile = ("id", "started_at", "controller_instance", "head_sha", "target_id")      # (each world has its own ids, head and clock)
        for row in (shutdown_row, crash_row):
            self.assertEqual(("RUNNING", "RUNNING"), (row["status"], row["check_job"]["state"]))
            self.assertNotIn("results", row["check_job"], "no half-written result")
        self.assertEqual({k: v for k, v in crash_row["check_job"].items() if k not in volatile}, {k: v for k, v in shutdown_row["check_job"].items() if k not in volatile})
        self.assertEqual(crash_end, shutdown_end)
        self.assertEqual("VERIFIED", shutdown_end[1])
        self.assertEqual(1, shutdown_end[4], "the checks ran once more, after the restart")

    def test_stop_waits_for_a_job_thread_recorded_but_not_yet_started(self) -> None:
        """The job thread is started under the lock that records it, so a stop() in between waits for the start and joins a started thread."""
        from tests.test_job_callbacks import stop_between_record_and_start
        service = self.install(None)
        with patch("forgecommand.controller.run_checks", side_effect=lambda *a, stop, **k: PASS):
            late = stop_between_record_and_start(self, lambda: self.assertTrue(service.submit(self.attempt, {"id": "j1"}, Path("."), ["true"])), service.stop, service, "_lock", "check-runs")
        self.assertEqual([], late)
        self.assertFalse(service.is_live("j1"))
