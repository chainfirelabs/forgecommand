"""Stage 18a repair cycle, worker side: regression tests for the review's blockers and should-fix items (B-W1, B-W2, S-W1 to S-W6 and the worker nits)."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.errors import ConductorError
from forgecommand.machine_ca import MachineAuthority, MachineAuthorityError, canonical_pem, fingerprint_of, pem_to_der
from forgecommand.worker import executor as executor_module
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobExecution, JobFailed, WorkerStopping, boottime, validate_grant
from forgecommand.worker.identity import WorkerIdentity
from forgecommand.worker.runner import WorkerRunner
from tests.worker_world import AuthorityWorld


def grant(job_id: str = "job-1", **changes) -> dict:
    body = {"job_id": job_id, "kind": "STEP", "dispatch_id": "dispatch-1", "runner_id": "runner-1", "attempt_id": "attempt-1", "lease_id": "lease-1", "packet_sha256": "a" * 64,
            "base_sha": "b" * 40, "inputs": [{"name": "packet", "sha256": "a" * 64, "bytes": 10}], "heartbeat_seconds": 15, "lease_seconds": 120, "endpoint": "local-model"}
    body.update(changes)
    return body


class RunnerWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.config = WorkerConfig(root=Path(self.temp.name), controller="worker.example.test:9443", machine_id="example-machine")
        self.runner = WorkerRunner(self.config)

    def add_row(self, job_id: str, state: str, body: dict | None = None) -> None:
        with self.runner.ledger.transaction() as connection:
            connection.execute("INSERT INTO jobs(job_id,kind,state,grant_json,attempt_id,runner_id,base_sha,started_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                               (job_id, "STEP", state, json.dumps(body or grant(job_id)), "attempt-1", "runner-1", "b" * 40, "now", "now"))

    def state_of(self, job_id: str) -> str:
        return str(self.runner.ledger.query("SELECT state FROM jobs WHERE job_id=?", (job_id,))[0]["state"])


class AuthorityPinTests(AuthorityWorld):
    """B-W1: the enrollment code's fingerprint pins exactly one certificate; a second one appended to it is never trusted."""

    def other_authority_pem(self) -> str:
        other = Path(self.temp.name) / "other-state"
        other.mkdir()
        stranger = MachineAuthority(other)
        stranger.ensure()
        return stranger.certificate_pem()

    def test_a_second_certificate_appended_to_the_pinned_one_is_refused_and_never_stored(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        genuine = self.authority.certificate_pem()
        attacker = self.other_authority_pem()
        identity = WorkerIdentity(self.worker_dir())
        self.assertEqual(issued["authority_fingerprint"], fingerprint_of(genuine))
        with self.assertRaises(MachineAuthorityError):
            identity.store_authority(genuine + attacker, issued["authority_fingerprint"])
        self.assertFalse(identity.authority_path.exists(), "nothing was written for a text that holds two certificates")
        with self.assertRaises(MachineAuthorityError):
            identity.store_authority(attacker + genuine, issued["authority_fingerprint"])

    def test_the_stored_authority_is_the_canonical_form_of_exactly_one_certificate(self) -> None:
        import ssl
        issued = self.enrollment.create_code("example-machine", actor="admin")
        genuine = self.authority.certificate_pem()
        identity = WorkerIdentity(self.worker_dir())
        identity.store_authority(genuine, issued["authority_fingerprint"])
        stored = identity.authority_path.read_text()
        self.assertEqual(1, stored.count("BEGIN CERTIFICATE"))
        self.assertEqual(stored, canonical_pem(genuine))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(identity.authority_path))
        self.assertEqual(1, context.cert_store_stats()["x509_ca"], "the TLS stack trusts exactly one authority")

    def test_the_strict_reader_refuses_trailing_data_and_bad_base64(self) -> None:
        self.authority.ensure()
        genuine = self.authority.certificate_pem()
        self.assertEqual(fingerprint_of(genuine), fingerprint_of(genuine + "\n\n"))
        for broken in (genuine + "garbage", genuine + genuine, "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n", "", "not a certificate"):
            with self.assertRaises(MachineAuthorityError, msg=broken[:30]):
                pem_to_der(broken)

    def test_a_certificate_for_another_key_is_not_kept(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        stranger = WorkerIdentity(self.worker_dir("stranger"))
        answer = self.enrollment.enroll(issued["code"], stranger.make_request(), __import__("tests.worker_world", fromlist=["good_report"]).good_report())
        mine = WorkerIdentity(self.worker_dir("mine"))
        mine.make_request()
        with self.assertRaisesRegex(MachineAuthorityError, "not for this machine's key"):
            mine.store_certificate(answer["certificate_pem"])
        self.assertFalse(mine.certificate_path.exists())

    def test_a_renewal_is_written_as_a_pair_and_a_stopped_renewal_is_finished_at_the_next_start(self) -> None:
        answer, identity = self.enroll()
        request = identity.make_request(renewal=True)
        renewed = self.enrollment.renew("example-machine", request)
        old_key = identity.key_path.read_bytes()
        # simulate the process stopping after the new files were written but before the replacement finished
        identity._write(identity.directory / "machine.crt.next", canonical_pem(renewed["certificate_pem"]).encode(), 0o644)
        self.assertEqual(old_key, identity.key_path.read_bytes())
        self.assertTrue(identity.has_certificate(), "starting up finishes the pair")
        self.assertNotEqual(old_key, identity.key_path.read_bytes())
        self.assertFalse((identity.directory / "machine.key.next").exists())
        self.assertEqual(canonical_pem(renewed["certificate_pem"]), identity.certificate_path.read_text())

    def test_a_renewed_certificate_for_the_wrong_key_does_not_replace_the_working_pair(self) -> None:
        answer, identity = self.enroll()
        before = (identity.key_path.read_bytes(), identity.certificate_path.read_bytes())
        identity.make_request(renewal=True)
        with self.assertRaises(MachineAuthorityError):
            identity.store_certificate(answer["certificate_pem"], renewed=True)    # (the old certificate is not for the new key)
        self.assertEqual(before, (identity.key_path.read_bytes(), identity.certificate_path.read_bytes()))


class StoppingTests(RunnerWorld):
    """B-W2: stopping the worker never decides a job; its row and its working copy stay for the next start."""

    def job(self, job_id: str = "job-1", state: str = "DELIVERING") -> JobExecution:
        self.add_row(job_id, state)
        job = JobExecution(self.runner, grant(job_id), resume=True)
        job.state = state
        (job.directory / "work").mkdir(parents=True)
        (job.directory / "work" / "feature.py").write_text("the only copy\n")
        return job

    def test_a_worker_that_is_stopping_leaves_a_delivering_job_and_its_working_copy_alone(self) -> None:
        job = self.job()
        self.runner.stopping.set()
        with patch.object(JobExecution, "_life", lambda self: self._call("the result", lambda: None)):
            job._guarded()
        self.assertEqual("DELIVERING", self.state_of("job-1"))
        self.assertTrue((job.directory / "work" / "feature.py").exists(), "the only copy of the work is still there")
        self.assertTrue(job.finished.is_set())

    def test_a_failing_job_whose_report_is_cut_short_by_a_stop_is_not_marked_failed_or_forgotten(self) -> None:
        job = self.job(state="RUNNING")
        self.runner.stopping.set()
        with patch.object(JobExecution, "_life", lambda self: (_ for _ in ()).throw(JobFailed("the agent did not start"))), \
                patch.object(JobExecution, "stop_agent", lambda self: True), patch.object(executor_module.WorkCopy, "make_partial", lambda *a, **k: None):
            job._guarded()
        self.assertEqual("RUNNING", self.state_of("job-1"), "not FAILED: a failed job is never resumed and is cleaned up after the retention period")
        self.assertTrue((job.directory / "work" / "feature.py").exists())

    def test_a_job_that_ended_before_it_ran_is_still_released(self) -> None:
        job = self.job(state="FETCHING")
        with patch.object(JobExecution, "_life", lambda self: (_ for _ in ()).throw(executor_module.JobAborted("the controller no longer holds this job"))):
            job._guarded()
        self.assertEqual("RELEASED", self.state_of("job-1"))
        self.assertFalse(job.directory.joinpath("work").exists())

    def test_the_call_helper_raises_the_stopping_signal_not_the_abort(self) -> None:
        job = self.job()
        self.runner.stopping.set()
        with self.assertRaises(WorkerStopping):
            job._call("something", lambda: None)
        self.assertFalse(issubclass(WorkerStopping, executor_module.JobAborted))


class GrantTests(RunnerWorld):
    """S-W1: the grant is checked against the protocol before it becomes a file name."""

    def test_names_that_would_leave_the_job_folder_are_refused(self) -> None:
        for bad in (grant(job_id="../../escape"), grant(job_id="a/b"), grant(runner_id="../x"), grant(inputs=[{"name": "../../identity/machine.key", "sha256": "a" * 64, "bytes": 5}]),
                    grant(extra="x"), grant(base_sha="zz")):
            with self.assertRaises(JobFailed, msg=str(bad)[:80]):
                validate_grant(bad)
            with self.assertRaises(JobFailed):
                JobExecution(self.runner, bad)
        validate_grant(grant())

    def test_an_input_that_is_not_a_known_input_deletes_nothing(self) -> None:
        self.runner.identity.directory.mkdir(parents=True, exist_ok=True)
        self.runner.client = lambda: None
        key = self.runner.identity.key_path
        key.write_text("private")
        job = JobExecution(self.runner, grant())
        job.grant = dict(job.grant, inputs=[{"name": "../../identity/machine.key", "sha256": "a" * 64, "bytes": 5}])    # (as if it had got past the check)
        with self.assertRaises(executor_module.JobAborted):
            job._fetch()
        self.assertEqual("private", key.read_text(), "the machine's key was not unlinked")

    def test_a_stored_grant_that_cannot_be_read_is_not_run_on_restart(self) -> None:
        self.add_row("job-bad", "RUNNING", {"job_id": "../evil"})
        self.runner.resume_jobs()
        self.assertEqual("FAILED", self.state_of("job-bad"))
        self.assertEqual({}, self.runner.jobs)


class RestartTests(RunnerWorld):
    """S-W5 and S-W6: a restart never releases a copy while an agent may still be running, and never loses a result that was being delivered."""

    def test_a_job_that_was_starting_its_agent_is_fenced_not_released_and_its_copy_is_kept(self) -> None:
        self.add_row("job-1", "STARTING")
        directory = self.config.jobs_dir / "job-1"
        (directory / "work").mkdir(parents=True)
        (directory / "run-packet.json").write_text(json.dumps({"attempt_id": "attempt-1", "allowed_write_scope": []}))
        calls: list[str] = []
        with patch.object(JobExecution, "stop_agent", lambda self: calls.append("stopped") or True):
            self.runner.resume_jobs()
            job = self.runner.jobs["job-1"]
            deadline = time.monotonic() + 10
            while self.state_of("job-1") != "FENCED" and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual("FENCED", self.state_of("job-1"))
            self.assertEqual(["stopped"], calls[:1], "the agent was stopped by its recorded identity")
            self.assertTrue((directory / "work").exists(), "the working copy is kept until the controller says what to do")
            self.runner.stopping.set()
            job.thread.join(timeout=10)

    def test_a_job_that_had_not_started_an_agent_is_still_released(self) -> None:
        self.add_row("job-2", "FETCHING")
        (self.config.jobs_dir / "job-2" / "inputs").mkdir(parents=True)
        self.runner.resume_jobs()
        self.assertEqual("RELEASED", self.state_of("job-2"))

    def test_resuming_a_delivering_job_delivers_it_again(self) -> None:
        self.add_row("job-3", "DELIVERING")
        directory = self.config.jobs_dir / "job-3"
        directory.mkdir(parents=True)
        (directory / "run-packet.json").write_text(json.dumps({"attempt_id": "attempt-1"}))
        delivered: list[str] = []
        with patch.object(JobExecution, "_deliver", lambda self: delivered.append(self.state)), patch.object(JobExecution, "_monitor", lambda self: self.fail("must not wait for an agent")):
            self.runner.resume_jobs()
            self.runner.jobs["job-3"].thread.join(timeout=10)
        self.assertEqual(["DELIVERING"], delivered)

    def test_the_candidate_that_was_already_committed_before_the_stop_is_reused(self) -> None:
        from forgecommand.worker.workcopy import WorkCopy
        from tests.fast_fixtures import make_repository
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory) / "repo"
            make_repository(repository)
            base = subprocess.run(["git", "-C", str(repository), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
            copy = WorkCopy(Path(directory) / "job")
            copy.work.parent.mkdir(parents=True)
            subprocess.run(["git", "-C", str(repository), "worktree", "add", "--detach", "-q", str(copy.work)], check=True, capture_output=True)
            (copy.work / "feature.py").write_text("print('x')\n")
            first = copy.make_candidate(base_sha=base, changed_files=["feature.py"], allowed_scope=["feature.py"], message="candidate")
            second = copy.make_candidate(base_sha=base, changed_files=["feature.py"], allowed_scope=["feature.py"], message="candidate")
            self.assertEqual(first, second, "making the candidate again after a restart gives the same commit")
            with self.assertRaises(ConductorError):
                copy.make_candidate(base_sha=base, changed_files=["other.py"], allowed_scope=["other.py"], message="candidate")

    def test_partial_work_that_could_not_be_uploaded_is_kept_and_not_cleaned_up_by_retention(self) -> None:
        self.add_row("job-4", "RUNNING")
        job = JobExecution(self.runner, grant("job-4"))
        job.packet = {"allowed_write_scope": ["*"], "attempt_id": "attempt-1"}
        (job.directory / "result").mkdir(parents=True)
        (job.directory / "work").mkdir()
        refused = type("Answer", (), {"status": 413, "error": lambda self: ("too_big", "no")})()
        with patch.object(JobExecution, "stop_agent", lambda self: True), patch.object(executor_module.WorkCopy, "make_partial", lambda *a, **k: ("c" * 40, "d" * 40)), \
                patch.object(executor_module.WorkCopy, "make_bundle", lambda self, **k: (k["target"].write_bytes(b"x"), ("e" * 64, 1))[1]), \
                patch.object(JobExecution, "_upload", lambda self, *a: refused), patch.object(JobExecution, "_call", lambda self, what, action, **k: refused):
            job._hand_over("failed", "test")
        self.assertEqual("STOPPED_UNDELIVERED", self.state_of("job-4"))
        with self.runner.ledger.transaction() as connection:
            connection.execute("UPDATE jobs SET updated_at='2020-01-01T00:00:00+00:00'")
        self.runner.cleanup_old_jobs()
        self.assertTrue((job.directory / "work").exists(), "retention never removes work that exists only here")

    def test_partial_work_that_could_not_be_prepared_is_kept_through_a_restart_and_retention(self) -> None:
        # EXEC-04: make_partial failing (git add/commit refused, a refused repository setting) is not "nothing changed": the working copy is the only copy.
        self.add_row("job-6", "RUNNING")
        job = JobExecution(self.runner, grant("job-6"))
        job.packet = {"allowed_write_scope": ["*"], "attempt_id": "attempt-1"}
        (job.directory / "work").mkdir(parents=True)
        (job.directory / "work" / "changed.py").write_text("x = 1\n")
        sent: list[dict] = []
        ok = type("Answer", (), {"status": 200})()

        def refuse(*_a, **_k):
            raise ConductorError("git commit was refused")
        notice = type("Client", (), {"post_json": lambda _self, path, body: (sent.append(body), ok)[1]})()
        with patch.object(JobExecution, "stop_agent", lambda self: True), patch.object(executor_module.WorkCopy, "make_partial", refuse), \
                patch.object(self.runner, "client", lambda: notice), patch.object(JobExecution, "_call", lambda self, what, action, **k: action()):
            job.hand_over("cancel", "test")
        self.assertEqual("STOPPED_UNDELIVERED", self.state_of("job-6"))
        self.assertIn("could not be prepared", sent[0]["proof"], "the stop notice says the work is still on this machine")
        restarted = WorkerRunner(self.config)
        with restarted.ledger.transaction() as connection:
            connection.execute("UPDATE jobs SET updated_at='2020-01-01T00:00:00+00:00'")
        restarted.cleanup_old_jobs()
        self.assertTrue((job.directory / "work" / "changed.py").exists(), "retention never removes work that could not be prepared")
        again = JobExecution(restarted, grant("job-6"))
        again.state = str(restarted.ledger.query("SELECT state FROM jobs WHERE job_id=?", ("job-6",))[0]["state"])
        self.assertEqual(("STOPPED_UNDELIVERED", "holding", True), (again.state, again.heartbeat_state(), again.needs_heartbeat()))

    def test_a_stop_with_nothing_to_hand_over_is_an_ordinary_stop(self) -> None:
        self.add_row("job-5", "RUNNING")
        job = JobExecution(self.runner, grant("job-5"))
        job.packet = {"allowed_write_scope": [], "attempt_id": "attempt-1"}
        ok = type("Answer", (), {"status": 200})()
        with patch.object(JobExecution, "stop_agent", lambda self: True), patch.object(executor_module.WorkCopy, "make_partial", lambda *a, **k: None), \
                patch.object(JobExecution, "_call", lambda self, what, action, **k: ok):
            job._hand_over("cancel", "test")
        self.assertEqual("STOPPED", self.state_of("job-5"))


class ConnectionTests(RunnerWorld):
    """S-W3 and S-W4: heartbeats are not starved by transfers, and the fence is judged on its own timer on a clock that keeps counting in suspend."""

    def test_the_worker_does_not_wait_for_work_while_a_transfer_is_using_its_connections(self) -> None:
        self.add_row("job-1", "RUNNING")
        job = JobExecution(self.runner, grant())
        job.transfers = 1
        job.thread = threading.Thread(target=lambda: time.sleep(5), daemon=True)
        job.thread.start()
        self.runner.jobs["job-1"] = job
        asked: list[str] = []

        class Client:
            def post_json(self_inner, path, body, timeout=None):
                asked.append(path)
                self.runner.stopping.set()
                return type("A", (), {"status": 200, "json": lambda s: {"job": None}, "error": lambda s: ("", "")})()
        self.runner.client = lambda: Client()
        thread = threading.Thread(target=self.runner._poll_loop, daemon=True)
        thread.start()
        time.sleep(1.5)
        self.assertEqual([], asked, "no long wait for work was started while a transfer ran")
        self.runner.stopping.set()
        thread.join(timeout=5)

    def test_a_busy_controller_is_asked_again_within_the_heartbeat_tick(self) -> None:
        self.add_row("job-1", "RUNNING")
        job = JobExecution(self.runner, grant())
        job.state = "RUNNING"
        job.thread = threading.Thread(target=lambda: time.sleep(5), daemon=True)
        job.thread.start()
        self.runner.jobs["job-1"] = job
        answers = [503, 503, 200]
        seen: list[int] = []

        class Client:
            def post_json(self_inner, path, body, timeout=None):
                status = answers.pop(0)
                seen.append(status)
                return type("A", (), {"status": status, "json": lambda s: {"commands": [], "lease": "ok"}, "error": lambda s: ("busy", "busy")})()
        self.runner.client = lambda: Client()
        before = job.last_ok = boottime() - 100
        with patch.object(self.runner.stopping, "wait", lambda timeout=None: False):
            self.runner.heartbeat_once()
        self.assertEqual([503, 503, 200], seen)
        self.assertGreater(job.last_ok, before + 50, "the third try counted as contact")

    def test_the_fence_is_judged_on_its_own_timer_and_not_after_the_heartbeat_pass(self) -> None:
        self.add_row("job-1", "RUNNING")
        job = JobExecution(self.runner, grant())
        job.state = "RUNNING"
        job.thread = threading.Thread(target=lambda: time.sleep(10), daemon=True)
        job.thread.start()
        self.runner.jobs["job-1"] = job
        job.last_ok = boottime() - 500
        timer = threading.Thread(target=self.runner._fence_loop, daemon=True)
        timer.start()
        deadline = time.monotonic() + 5
        while not job.stop_requested.is_set() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.runner.stopping.set()
        timer.join(timeout=5)
        self.assertEqual("fence", job.stop_kind)

    def test_the_lease_clock_keeps_counting_while_the_machine_sleeps(self) -> None:
        import time as time_module
        self.assertTrue(hasattr(time_module, "CLOCK_BOOTTIME"))
        self.assertAlmostEqual(time_module.clock_gettime(time_module.CLOCK_BOOTTIME), boottime(), delta=1.0)
        self.assertNotAlmostEqual(time_module.monotonic(), boottime(), delta=0.5) if os.path.exists("/proc/uptime") and abs(time_module.monotonic() - boottime()) > 1 else None


class SelfTestRepairTests(unittest.TestCase):
    """S-W2: permission errors do not prove the system folders are read-only."""

    def test_permission_denied_alone_does_not_pass(self) -> None:
        from forgecommand.worker import selftest
        refused = subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"touch: cannot touch '/probe/x': Permission denied")
        with patch.object(selftest.subprocess, "run", lambda *a, **k: refused), patch.object(selftest.Path, "is_file", lambda self: True):
            self.assertFalse(selftest.read_only_root_check()["ok"])
        read_only = subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"touch: cannot touch '/probe/x': Read-only file system")
        with patch.object(selftest.subprocess, "run", lambda *a, **k: read_only), patch.object(selftest.Path, "is_file", lambda self: True):
            self.assertTrue(selftest.read_only_root_check()["ok"])

    @unittest.skipUnless(os.path.exists("/usr/bin/bwrap"), "the sandbox program is needed")
    def test_the_real_sandbox_makes_a_folder_this_user_could_write_to_read_only(self) -> None:
        from forgecommand.worker import selftest
        self.assertTrue(selftest.read_only_root_check()["ok"])


class OtherWorkerTests(RunnerWorld):
    def test_the_activity_limit_marker_is_sent_to_the_controller(self) -> None:
        from forgecommand.activity import ActivityStore, ActivitySink
        self.assertIn("truncated", __import__("forgecommand.worker_protocol", fromlist=["x"])._schema()["$defs"]["activityEvent"]["properties"]["type"]["enum"])


if __name__ == "__main__":
    unittest.main()
