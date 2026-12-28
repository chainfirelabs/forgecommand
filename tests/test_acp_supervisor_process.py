"""The real agent supervisor process (runtime/acp_supervisor.py), against a fake agent program, through the real sandbox.

Everything else that covers the supervisor uses fakes in the same process.  Here the supervisor is started exactly as the controller starts it
(``python -m forgecommand.runtime.acp_supervisor --config supervisor.json``, a detached process with a small environment), the agent it starts is a
small script (tests/fake_acp_agent.py) run by the production bubblewrap argument list, and the checks read what the controller would read afterwards:
the durable run records, the published result packet, the mediated file in the working copy, the approvals, and that nothing is left running.

Where bubblewrap cannot start a sandbox on this machine the tests are skipped with a plain message (nothing is faked in its place).
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from forgecommand.database import Database
from forgecommand.runtime.acp import (
    ACPProcessRunner, OMPACPLaunch, ProcessIdentity, RuntimeRunStore, process_matches, supervisor_configuration,
)

REPOSITORY = Path(__file__).resolve().parents[1]
FAKE_AGENT = Path(__file__).with_name("fake_acp_agent.py")
BWRAP = "/usr/bin/bwrap"
PYTHON = "/usr/bin/python3"


def sandbox_problem() -> str | None:
    """Why the real sandbox cannot be used here (None when it can): the production argument list itself, with `true` as the program."""
    if not Path(BWRAP).is_file() or not Path(PYTHON).is_file():
        return "bubblewrap or /usr/bin/python3 is not installed on this machine"
    with tempfile.TemporaryDirectory(prefix="fc-probe-", dir="/tmp") as directory:
        base = Path(directory)
        for name in ("work/src", "config", "state"):
            (base / name).mkdir(parents=True)
        (base / "work" / "README.md").write_text("probe\n")
        program = base / "program"
        program.write_text("#!/bin/sh\n")
        program.chmod(0o755)
        try:
            launch = OMPACPLaunch.build(omp_executable=program, worktree=base / "work", configuration_root=base / "config", state_dir=base / "state", model_identity="probe",
                                        runtime_limit=10, read_scope=("README.md",), workspace_view=base / "view", network="host")
            separator = launch.arguments.index("--")
            completed = subprocess.run([*launch.arguments[:separator + 1], "/usr/bin/true"], capture_output=True, timeout=20, check=False, env=launch.environment)
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            return f"bubblewrap could not be started ({type(exc).__name__})"
    return None if completed.returncode == 0 else "bubblewrap cannot create a sandbox for an unprivileged user on this machine"


SANDBOX_PROBLEM = sandbox_problem()


def alive(identity: ProcessIdentity) -> bool:
    return process_matches(identity.pid, identity.boot_id, identity.start_ticks)


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real supervisor test needs a working sandbox: {SANDBOX_PROBLEM}")
class RealSupervisorProcessTests(unittest.TestCase):
    RUNNER = "runner-supervisor-process"
    RESULT = {
        "schema_version": "1.0", "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "status": "NO_CHANGE", "summary": "", "base_sha": "a" * 40,
        "result_commit_sha": "", "changed_files": [], "diffstat": "", "tests_run": [], "checks_run": [], "test_results": {}, "check_results": {}, "blockers": [],
        "assumptions": [], "warnings": [], "resource_usage": {}, "worker_identity": "worker", "model_identity": "example-model", "worker_configuration": {},
        "task_template_version": "1.0", "controller_version": "v", "policy_version": "p1", "started_at": "now", "completed_at": "",
    }

    def setUp(self) -> None:
        # (a short root: a Unix socket path is limited to about a hundred characters)
        self.root = Path(tempfile.mkdtemp(prefix="fc-sup-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.processes: list[subprocess.Popen] = []
        self.addCleanup(self.stop_leftovers)
        self.worktree = self.root / "work"
        (self.worktree / "src").mkdir(parents=True)
        (self.worktree / "src" / "existing.py").write_text("one\n")
        (self.worktree / "README.md").write_text("readme\n")
        self.agent = self.root / "agent-program"
        shutil.copyfile(FAKE_AGENT, self.agent)
        self.agent.chmod(0o755)
        (self.root / "config").mkdir()
        (self.root / "state").mkdir()
        self.runner_dir = self.root / "run"
        self.runner_dir.mkdir(mode=0o700)
        os.chmod(self.runner_dir, 0o700)
        self.result_path = self.root / "results" / "attempt.json"
        self.database_path = self.root / "controller.sqlite3"
        self.database = Database(self.database_path)
        self.database.migrate()
        self.token = os.urandom(32)

    def stop_leftovers(self) -> None:
        for process in self.processes:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=10)
        # (a fake agent started inside the sandbox dies with its supervisor's process group; nothing here outlives the test)

    # ------------------------------------------------------------------ the durable rows a dispatch has written before the supervisor starts
    def prepare(self, objective: str, *, network: str = "host") -> dict:
        with self.database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute(
                """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,
                   network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute(
                "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)", ("task", "repo", "RUNNING", objective, "LOW", "none", '["src/**"]', "[]", "now", "now"))
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""", ("attempt", "task", 1, "dispatch", "a" * 40, str(self.result_path), "{}", "v", "p1", "1.0", "RUNNING"))
        packet = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40, "objective": objective, "acceptance_criteria": ["the file exists"],
            "allowed_write_scope": ["src/**"], "read_scope": ["README.md", "src/**"], "required_checks": [], "prohibited_actions": [],
            "result_path": str(self.result_path), "result_agent_path": "/workspace/.herdr-result.json", "result_template": dict(self.RESULT),
            "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
        }
        launch = OMPACPLaunch.build(
            omp_executable=self.agent, worktree=self.worktree, configuration_root=self.root / "config", state_dir=self.root / "state", model_identity="example-model",
            runtime_limit=60, read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"], workspace_view=self.root / "view", network=network,
            **({} if network == "host" else {"inference_url": "http://127.0.0.1:18999", "forwarder_socket": self.runner_dir / "inference.sock"}))
        token_path = self.runner_dir / "token"
        token_path.write_bytes(self.token)
        token_path.chmod(0o600)
        self.socket_path = self.runner_dir / "control.sock"
        body = supervisor_configuration(
            runner_id=self.RUNNER, database=str(self.database_path), ledger=None, token_path=str(token_path), control_socket_path=str(self.socket_path), worktree=str(self.worktree),
            worker_identity="worker", model_identity="example-model", agent_executable=str(self.agent), agent_version="omp/18.0.6", launch=launch, task_packet=packet)
        self.config_path = self.runner_dir / "supervisor.json"
        fd = os.open(self.config_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(body, handle)
        store = RuntimeRunStore(self.database)
        store.prepare(runner_id=self.RUNNER, task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        self.assertTrue(store.transition(self.RUNNER, "PREPARED", "STARTING", evidence={"launch_intent": True}))   # what the controller records before it launches
        return packet

    def start_supervisor(self) -> subprocess.Popen:
        """Exactly the controller's launch: a detached process, a small environment, output to a log, the exact package on its path."""
        log = os.open(self.runner_dir / "supervisor.log", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            process = subprocess.Popen(
                [sys.executable, "-m", "forgecommand.runtime.acp_supervisor", "--config", str(self.config_path)], stdin=subprocess.DEVNULL, stdout=log, stderr=log, close_fds=True,
                start_new_session=True, env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPOSITORY / "src"), "PYTHONDONTWRITEBYTECODE": "1"})
        finally:
            os.close(log)
        self.processes.append(process)
        return process

    def run_row(self) -> dict:
        return dict(self.database.query("SELECT * FROM runtime_runs WHERE runner_id=?", (self.RUNNER,))[0])

    def wait_for(self, condition, what: str, timeout: float = 60.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = condition()
            if value:
                return value
            time.sleep(0.05)
        log = (self.runner_dir / "supervisor.log").read_text(errors="replace")[-1500:]
        self.fail(f"timed out waiting for {what}; the run is {self.run_row()['state']}; supervisor log: {log}")

    # ------------------------------------------------------------------ the tests
    def test_start_a_mediated_write_a_result_packet_then_a_clean_exit_with_nothing_left_behind(self) -> None:
        packet = self.prepare("create one file")
        supervisor = self.start_supervisor()
        # start: the supervisor binds its own identity, negotiates the session with the agent in the sandbox and the run becomes RUNNING
        self.wait_for(lambda: self.run_row()["state"] in {"RUNNING", "EXITED", "FAILED"} and self.run_row()["session_id"], "the run to start")
        self.assertEqual(0, supervisor.wait(timeout=90), (self.runner_dir / "supervisor.log").read_text(errors="replace"))
        row = self.run_row()
        self.assertEqual("EXITED", row["state"], row)
        self.assertEqual("fake-session", row["session_id"])
        self.assertEqual(supervisor.pid, row["pid"], "the durable identity is the supervisor's own")
        self.assertTrue(row["completed_at"])
        self.assertEqual(0, row["exit_code"], "the agent program exited with status 0")
        self.assertEqual({"reason": "OMP ACP process exited"}, json.loads(row["evidence_json"]))
        # a mediated write: the agent asked, the supervisor allowed that one write inside the scope and made it in the working copy (the authority)
        self.assertEqual("written through the supervisor\n", (self.worktree / "src" / "created.txt").read_text())
        self.assertEqual("one\n", (self.worktree / "src" / "existing.py").read_text())
        self.assertEqual("readme\n", (self.worktree / "README.md").read_text())
        approvals = self.database.query("SELECT operation_class,decision,consumed_at FROM operation_approvals ORDER BY approval_id")
        self.assertEqual([("write", "ALLOW_ONCE"), ("write", "ALLOW_ONCE")], [(item["operation_class"], item["decision"]) for item in approvals])
        self.assertTrue(all(item["consumed_at"] for item in approvals), "every approval was consumed exactly once")
        # a result packet: validated, stamped by the controller, bound to this attempt; it is evidence, not acceptance
        published = json.loads(self.result_path.read_text())
        self.assertEqual(("SUCCESS", ["src/created.txt"], "attempt", "dispatch"), (published["status"], published["changed_files"], published["attempt_id"], published["dispatch_id"]))
        self.assertEqual("controller_publication", published["controller_publication"]["timestamp_source"])
        self.assertEqual("RUNNING", self.database.query("SELECT state FROM tasks WHERE task_id='task'")[0]["state"], "the supervisor has no task-state or acceptance authority")
        # stop and cleanup: the supervisor is gone, so are its control socket, its sandboxed agent and any terminal; the attempt lock is released
        self.assertFalse(self.socket_path.exists())
        self.assertEqual([], self.database.query("SELECT 1 FROM terminal_operations WHERE state NOT IN ('FINISHED','RELEASED','FAILED','CANCELED','COMPLETED')") or [], "no mediated terminal is left")
        self.assertFalse(process_matches(row["pid"], row["boot_id"], row["process_start_ticks"]))
        self.assertEqual("", subprocess.run(["pgrep", "-f", str(self.agent)], capture_output=True, text=True).stdout.strip(), "the sandboxed agent program is gone")
        lock = os.open(self.runner_dir / "attempt.lock", os.O_RDWR)
        try:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)      # (it would raise if a supervisor still held the attempt)
        finally:
            os.close(lock)
        self.assertEqual(stat.S_IMODE(self.config_path.stat().st_mode), 0o600)
        self.assertEqual(packet["attempt_id"], published["attempt_id"])

    def test_the_same_run_under_the_production_isolated_network_where_the_agent_has_no_network_at_all(self) -> None:
        """Production runs the agent with its own empty network namespace (only the controller-owned inference bridge leads out)."""
        self.prepare("create one file", network="isolated")
        supervisor = self.start_supervisor()
        self.assertEqual(0, supervisor.wait(timeout=90), (self.runner_dir / "supervisor.log").read_text(errors="replace"))
        row = self.run_row()
        self.assertEqual("EXITED", row["state"], row)
        self.assertEqual("written through the supervisor\n", (self.worktree / "src" / "created.txt").read_text())
        self.assertEqual("SUCCESS", json.loads(self.result_path.read_text())["status"])
        self.assertFalse((self.runner_dir / "inference.sock").exists(), "the supervisor's inference bridge is gone with it")

    def test_an_authenticated_stop_ends_the_sandboxed_agent_and_the_supervisor_records_the_failed_run(self) -> None:
        self.prepare("HOLD: write one file and then wait")
        supervisor = self.start_supervisor()
        self.wait_for(lambda: self.run_row()["state"] == "RUNNING", "the run to start")
        self.wait_for(lambda: (self.worktree / "src" / "created.txt").exists(), "the mediated write")
        identity = ProcessIdentity(pid=self.run_row()["pid"], boot_id=self.run_row()["boot_id"], start_ticks=self.run_row()["process_start_ticks"])
        self.assertTrue(alive(identity))
        self.assertFalse(self.result_path.exists(), "no result has been published")
        self.wait_for(self.socket_path.exists, "the control socket")
        # a wrong token cannot stop it; the right one can
        with self.assertRaises(Exception):
            ACPProcessRunner.request_control(path=self.socket_path, token=b"x" * 32, runner_id=self.RUNNER, expected=identity, operation="cancel")
        self.assertTrue(alive(identity), "a request that could not prove itself stopped nothing")
        self.assertEqual({"ok": True, "runner_id": self.RUNNER, "state": "live"}, ACPProcessRunner.request_control(
            path=self.socket_path, token=self.token, runner_id=self.RUNNER, expected=identity, operation="status"))
        # (the control socket answers from the supervisor; the cancel below ends the agent's process group)
        try:
            ACPProcessRunner.request_control(path=self.socket_path, token=self.token, runner_id=self.RUNNER, expected=identity, operation="cancel", timeout_seconds=20)
        except Exception:
            pass      # (the supervisor may close the socket as it shuts down; the durable facts below are the proof)
        self.assertEqual(1, supervisor.wait(timeout=60), (self.runner_dir / "supervisor.log").read_text(errors="replace"))
        row = self.run_row()
        self.assertEqual("FAILED", row["state"], row)
        evidence = json.loads(row["evidence_json"])
        self.assertTrue(evidence["runner_shutdown_proven"], evidence)
        self.assertFalse(self.result_path.exists(), "a stopped run publishes no result")
        self.assertFalse(alive(identity))
        self.assertFalse(self.socket_path.exists())
        self.assertEqual("", subprocess.run(["pgrep", "-f", str(self.agent)], capture_output=True, text=True).stdout.strip(), "the sandboxed agent program is gone")
        self.assertEqual("RUNNING", self.database.query("SELECT state FROM tasks WHERE task_id='task'")[0]["state"], "the supervisor never changes task state")

    def test_sigterm_stops_the_agent_first_and_records_a_proven_failed_run(self) -> None:
        self.prepare("HOLD: write one file and then wait")
        supervisor = self.start_supervisor()
        self.wait_for(lambda: self.run_row()["state"] == "RUNNING", "the run to start")
        self.wait_for(lambda: (self.worktree / "src" / "created.txt").exists(), "the mediated write")
        identity = ProcessIdentity(pid=self.run_row()["pid"], boot_id=self.run_row()["boot_id"], start_ticks=self.run_row()["process_start_ticks"])
        os.kill(supervisor.pid, signal.SIGTERM)
        os.kill(supervisor.pid, signal.SIGTERM)      # a repeat is ignored
        self.assertEqual(1, supervisor.wait(timeout=60), (self.runner_dir / "supervisor.log").read_text(errors="replace"))
        row = self.run_row()
        self.assertEqual("FAILED", row["state"], row)
        evidence = json.loads(row["evidence_json"])
        self.assertTrue(evidence["runner_shutdown_proven"], evidence)
        self.assertIn("told to stop (SIGTERM)", evidence["reason"])
        self.assertFalse(alive(identity))
        self.assertEqual("", subprocess.run(["pgrep", "-f", str(self.agent)], capture_output=True, text=True).stdout.strip(), "the sandboxed agent program is gone")

    def test_a_program_refusal_after_the_identity_is_bound_records_a_proven_failed_run(self) -> None:
        self.prepare("create one file")
        self.agent.write_text(self.agent.read_text() + "\n# changed after dispatch\n")
        supervisor = self.start_supervisor()
        self.assertEqual(1, supervisor.wait(timeout=60), (self.runner_dir / "supervisor.log").read_text(errors="replace"))
        row = self.run_row()
        self.assertEqual("FAILED", row["state"], row)
        evidence = json.loads(row["evidence_json"])
        self.assertTrue(evidence["runner_shutdown_proven"], evidence)
        self.assertIn("changed after dispatch", evidence["reason"])
        self.assertFalse((self.worktree / "src" / "created.txt").exists())

    def test_a_supervisor_with_a_group_readable_configuration_refuses_to_start(self) -> None:
        self.prepare("create one file")
        self.config_path.chmod(0o640)
        supervisor = self.start_supervisor()
        self.assertEqual(2, supervisor.wait(timeout=60))
        self.assertIn("unsafe filesystem permissions", (self.runner_dir / "supervisor.log").read_text())
        self.assertEqual("STARTING", self.run_row()["state"], "a refused start changed no run record")
        self.assertFalse((self.worktree / "src" / "created.txt").exists())


class SupervisorStopMaskTests(unittest.TestCase):
    """P9-01 S2: SIGTERM is held back from process entry until the stop handler is installed after the identity bind (deterministic, in this process)."""

    def setUp(self) -> None:
        from unittest import mock
        import threading
        if threading.current_thread() is not threading.main_thread():
            self.skipTest("signal handlers can be installed only from the main thread")
        self.mock = mock
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        self.addCleanup(signal.pthread_sigmask, signal.SIG_SETMASK, signal.pthread_sigmask(signal.SIG_BLOCK, set()))
        self.directory = Path(tempfile.mkdtemp(prefix="fc-mask-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        self.directory.chmod(0o700)
        self.config_path = self.directory / "supervisor.json"

    @staticmethod
    def blocked() -> bool:
        return signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, set())

    def test_sigterm_is_blocked_while_the_configuration_loads_and_restored_afterwards(self) -> None:
        from forgecommand.runtime import acp_supervisor
        from forgecommand.runtime.acp import ACPProtocolError
        seen: list[bool] = []

        def load(_path):
            seen.append(self.blocked())
            raise ACPProtocolError("bad configuration")
        self.assertFalse(self.blocked())
        with self.mock.patch.object(acp_supervisor, "_load_config", load), self.assertRaises(ACPProtocolError):
            acp_supervisor.run(self.config_path)
        self.assertEqual([True], seen)
        self.assertFalse(self.blocked(), "the caller's signal mask is restored")

    def test_a_sigterm_right_after_the_identity_bind_is_delivered_to_the_handler_and_recorded_as_proven(self) -> None:
        from forgecommand.runtime import acp_supervisor
        recorded: list[tuple[str, bool]] = []
        store = self.mock.Mock()

        def bind(_runner, _identity):
            os.kill(os.getpid(), signal.SIGTERM)      # the stop arrives after the bind, before the handler exists: it must wait, not kill
            return True
        store.bind_starting_process.side_effect = bind
        ran = self.mock.Mock()
        with self.mock.patch.object(acp_supervisor, "_load_config", return_value={"runner_id": "r", "database": str(self.directory / "db")}), \
                self.mock.patch.object(acp_supervisor, "_open_database", return_value=object()), \
                self.mock.patch.object(acp_supervisor, "RuntimeRunStore", return_value=store), \
                self.mock.patch.object(acp_supervisor, "_run_bound", ran), \
                self.mock.patch.object(acp_supervisor, "_record_failure", lambda _store, _runner, reason, *, runner_shutdown_proven, refusal=None: recorded.append((reason, runner_shutdown_proven))):
            self.assertEqual(1, acp_supervisor.run(self.config_path))
        ran.assert_not_called()
        self.assertEqual(1, len(recorded))
        self.assertIn("told to stop", recorded[0][0])
        self.assertTrue(recorded[0][1], "no agent had started, so the failure is proven")


if __name__ == "__main__":
    unittest.main()
