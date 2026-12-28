"""Stage 18a: the ``forgecommand-worker`` command (enroll, self-test, status), the worker's configuration and its own ledger."""
from __future__ import annotations

import contextlib
import io
import json
import os
import signal
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.errors import ConfigurationError
from forgecommand.worker import main as worker_main
from forgecommand.worker.config import WorkerConfig, WorkerEndpoint, load_config
from forgecommand.worker.ledger import LEDGER_VERSION, WorkerLedger
from forgecommand.worker.selftest import build_report, run_self_test
from tests.worker_world import ListenerWorld, good_report


def run_worker(*arguments: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = worker_main.main(list(arguments))
    return code, out.getvalue()


class EnrollCommandTests(ListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.root = Path(self.temp.name) / "worker-root"
        patcher = patch.object(worker_main, "build_report", lambda config, **_: good_report())
        patcher.start()
        self.addCleanup(patcher.stop)

    def enroll(self, *extra: str, code: str | None = None, machine: str = "example-machine") -> tuple[int, str]:
        issued = self.enrollment.create_code(machine, actor="admin")
        return run_worker("--root", str(self.root), "enroll", "--controller", f"127.0.0.1:{self.port}", "--code", code or issued["code"], *extra)

    def test_enroll_checks_the_authority_makes_a_private_key_and_says_what_to_do_next(self) -> None:
        code, text = self.enroll()
        self.assertEqual(0, code, text)
        self.assertIn("Enrolled as example-machine", text)
        self.assertIn("quarantined", text)
        self.assertIn("forgecommand machine approve --machine-id example-machine", text)
        self.assertIn("forgecommand-worker", text)
        identity = self.root / "identity"
        self.assertEqual(0o700, stat.S_IMODE(identity.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((identity / "machine.key").stat().st_mode), "the private key is readable only by this worker's user")
        self.assertEqual(0o600, stat.S_IMODE((self.root / "worker.json").stat().st_mode))
        config = load_config(self.root)
        self.assertEqual((f"127.0.0.1:{self.port}", "example-machine"), (config.controller, config.machine_id))
        key = (identity / "machine.key").read_bytes()
        self.assertNotIn(key.splitlines()[1], json.dumps([dict(item) for item in self.db.query("SELECT * FROM machine_certificates")]).encode(), "the key never left the machine")
        self.assertEqual("QUARANTINED", self.db.query("SELECT state FROM machine_identities")[0][0])

    def test_json_output_is_opt_in_and_additive(self) -> None:
        code, text = run_worker("--root", str(self.root), "--json", "enroll", "--controller", f"127.0.0.1:{self.port}", "--code", self.enrollment.create_code("example-machine", actor="admin")["code"])
        self.assertEqual(0, code)
        self.assertEqual(("example-machine", "QUARANTINED"), (json.loads(text)["machine_id"], json.loads(text)["state"]))

    def test_a_code_made_by_another_authority_is_refused_before_anything_is_sent(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        tampered = issued["code"][:-64] + "e" * 64
        code, text = run_worker("--root", str(self.root), "enroll", "--controller", f"127.0.0.1:{self.port}", "--code", tampered)
        self.assertEqual(1, code)
        self.assertIn("not the one the enrollment code names", text)
        self.assertEqual([], self.db.query("SELECT * FROM machine_identities"))
        self.assertFalse((self.root / "identity" / "machine.key").exists(), "no key was made for a controller this machine does not trust")

    def test_the_code_can_be_read_from_standard_input_so_it_never_appears_in_the_process_list(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        with patch("sys.stdin", io.StringIO(issued["code"] + "\n")):
            code, text = run_worker("--root", str(self.root), "enroll", "--controller", f"127.0.0.1:{self.port}", "--code", "-")
        self.assertEqual(0, code, text)
        self.assertEqual(1, len(self.db.query("SELECT * FROM machine_identities")))

    def test_a_used_code_and_a_missing_controller_are_explained(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        self.assertEqual(0, run_worker("--root", str(self.root), "enroll", "--controller", f"127.0.0.1:{self.port}", "--code", issued["code"])[0])
        other_root = Path(self.temp.name) / "second"
        code, text = run_worker("--root", str(other_root), "enroll", "--controller", f"127.0.0.1:{self.port}", "--code", issued["code"])
        self.assertEqual(1, code)
        self.assertIn("already been used", text)
        code, text = run_worker("--root", str(other_root), "enroll", "--controller", "127.0.0.1:1", "--code", issued["code"])
        self.assertEqual(1, code)
        self.assertIn("Check the controller address", text)

    def test_an_enrollment_that_failed_trusts_nothing_and_a_wrong_machine_id_keeps_nothing(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        code, text = run_worker("--root", str(self.root), "enroll", "--controller", f"127.0.0.1:{self.port}", "--code", issued["code"], "--machine-id", "another-machine")
        self.assertEqual(1, code)
        self.assertIn("is for example-machine, not another-machine", text)
        identity = self.root / "identity"
        self.assertFalse((identity / "authority.crt").exists(), "an authority is trusted only once enrollment has worked")
        self.assertFalse((identity / "machine.crt").exists())
        # the code was used by that attempt; an attempt with a used code fails too, and still trusts nothing
        other = Path(self.temp.name) / "failed-root"
        code, _text = run_worker("--root", str(other), "enroll", "--controller", f"127.0.0.1:{self.port}", "--code", issued["code"])
        self.assertEqual(1, code)
        self.assertFalse((other / "identity" / "authority.crt").exists())

    def test_status_says_what_the_controller_says_about_this_machine(self) -> None:
        self.assertEqual(0, self.enroll()[0])
        code, text = run_worker("--root", str(self.root), "status")
        self.assertEqual(0, code)
        self.assertIn("Machine ID: example-machine", text)
        self.assertIn("The controller says this machine is: QUARANTINED", text)
        self.enrollment.revoke("example-machine", actor="admin", reason="gone")
        code, text = run_worker("--root", str(self.root), "status")
        self.assertIn("refused this machine", text)


class SelfTestCommandTests(unittest.TestCase):
    def test_self_test_runs_the_controllers_own_probes_and_says_in_words_what_it_found(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, text = run_worker("--root", directory, "self-test")
        self.assertIn("Self-test of this machine:", text)
        for words in ("the sandbox starts", "an agent reaches only its declared model endpoints", "the system folders are read-only for an agent", "git works", "the agent program is installed"):
            self.assertIn(words, text)
        if os.path.exists("/usr/bin/bwrap") and code == 0:
            self.assertIn("This machine can be enrolled.", text)

    def test_a_machine_without_the_sandbox_is_told_what_to_do(self) -> None:
        failing = {"sandbox": {"ok": False, "detail": "user namespaces are disabled"}, "network": {"ok": True, "detail": "verified"}, "read_only_root": {"ok": True, "detail": "ok"},
                   "git": {"ok": True, "detail": "git works"}, "model_runtime": {"ok": False, "detail": "no agent program is configured"}}
        with tempfile.TemporaryDirectory() as directory, patch.object(worker_main, "run_self_test", lambda config: failing):
            code, text = run_worker("--root", directory, "self-test")
        self.assertEqual(1, code)
        self.assertIn("FAILED", text)
        self.assertIn("user namespaces are disabled", text)
        self.assertIn("never runs without its sandbox", text)

    def test_the_report_carries_facts_and_the_endpoints_it_serves(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = WorkerConfig(root=Path(directory), endpoints=(WorkerEndpoint(name="local-model", url="http://127.0.0.1:1", model_identity="a/b", served_model_id="b"),))
            report = build_report(config, quick=True)
        self.assertEqual("linux", report["facts"]["os"])
        self.assertGreaterEqual(report["facts"]["cpu_cores"], 1)
        self.assertEqual([("local-model", "a/b", False)], [(item["name"], item["model_identity"], item["healthy"]) for item in report["endpoints"]], "an endpoint that does not answer is reported unhealthy")
        from forgecommand.worker_protocol import validate
        validate("report", report)


class ServeWiringTests(unittest.TestCase):
    """`serve` hands the worker listener's options to the service, and passes nothing by default (the listener is off)."""

    def setUp(self) -> None:
        # `serve` installs a process-wide SIGTERM handler before it starts the (here replaced) service; put back the runner's (see test_controller_lock_health).
        for number in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, number, signal.getsignal(number))

    def serve_options(self, *extra: str) -> dict:
        from forgecommand import cli
        from tests.test_controller_lock_health import make_root
        seen: dict = {}
        with tempfile.TemporaryDirectory() as directory:
            root = make_root(Path(directory))
            with patch("forgecommand.service.serve", lambda controller, host, port, **options: seen.update(options)), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(0, cli.main(["--root", str(root), "serve", "--port", "0", *extra]))
        return seen

    def test_the_listener_options_are_empty_unless_given(self) -> None:
        options = self.serve_options()
        self.assertEqual((None, (), False), (options["worker_listen"], options["worker_names"], options["worker_allow_unspecified"]))

    def test_the_listener_options_reach_the_service(self) -> None:
        options = self.serve_options("--worker-listen", "127.0.0.1:9443", "--worker-name", "worker.example.test", "--worker-name", "127.0.0.1")
        self.assertEqual(("127.0.0.1:9443", ("worker.example.test", "127.0.0.1"), False), (options["worker_listen"], options["worker_names"], options["worker_allow_unspecified"]))
        self.assertTrue(self.serve_options("--worker-listen", "0.0.0.0:9443", "--worker-allow-unspecified-bind")["worker_allow_unspecified"])

    def test_a_child_forked_after_serve_starts_ends_on_sigterm_instead_of_exiting_143(self) -> None:
        """FC-HYG2g: `serve` installs a SIGTERM handler before the service starts; a forked child (an endpoint probe) inherits it and must end on the signal itself."""
        from tests.test_controller_lock_health import end_a_forked_child_with_sigterm
        self.serve_options()
        self.assertEqual(-signal.SIGTERM, end_a_forked_child_with_sigterm())
        with self.assertRaises(SystemExit) as raised:
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        self.assertEqual(143, raised.exception.code, "in serve's own process the handler still exits 143")


class ConfigTests(unittest.TestCase):
    def test_a_missing_file_is_an_empty_configuration_and_a_saved_one_reads_back_private(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "w"
            self.assertIsNone(load_config(root).controller)
            config = WorkerConfig(root=root.resolve(), controller="worker.example.test:9443", machine_id="example-machine", concurrency=2, agent_executable="/opt/agent",
                                  endpoints=(WorkerEndpoint(name="m", url="http://127.0.0.1:8000", model_identity="a/b", served_model_id="b"),))
            config.save()
            back = load_config(root)
            self.assertEqual(config.public(), back.public())
            self.assertEqual(0o600, stat.S_IMODE(back.path.stat().st_mode))
            self.assertEqual(("worker.example.test", 9443), back.host_and_port())

    def test_an_unenrolled_worker_is_sent_to_setup_or_standard_input_never_a_code_argument(self) -> None:
        from types import SimpleNamespace

        from forgecommand.errors import ConductorError
        from forgecommand.worker.runner import WorkerRunner
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ConfigurationError) as no_controller:
                load_config(Path(directory) / "w").host_and_port()
            runner = object.__new__(WorkerRunner)
            runner.identity = SimpleNamespace(has_certificate=lambda: False)
            runner.config = SimpleNamespace(machine_id=None)
            with self.assertRaises(ConductorError) as not_enrolled:
                runner.run_forever()
        for refusal in (str(no_controller.exception), str(not_enrolled.exception)):
            self.assertIn("forgecommand-worker setup", refusal)
            self.assertIn("--code -", refusal)
            self.assertNotIn("--code CODE", refusal)

    def test_bad_settings_are_refused_with_the_reason(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for body, words in (({"schema_version": "9"}, "schema_version"), ({"schema_version": "1.0", "surprise": 1}, "does not know"), ({"schema_version": "1.0", "concurrency": 0}, "concurrency"),
                                ({"schema_version": "1.0", "endpoints": [{"name": "x"}]}, "endpoints need"), ({"schema_version": "1.0", "endpoints": [{"name": "x", "url": "u", "model_identity": "a", "served_model_id": "b", "extra": 1}]}, "unknown"),
                                ({"schema_version": "1.0", "endpoints": [{"name": "same", "url": "u", "model_identity": "a", "served_model_id": "b"}] * 2}, "its own name")):
                (root / "worker.json").write_text(json.dumps(body))
                with self.assertRaisesRegex(ConfigurationError, words):
                    load_config(root)
            (root / "worker.json").write_text("not json")
            with self.assertRaisesRegex(ConfigurationError, "JSON"):
                load_config(root)
            with self.assertRaisesRegex(ConfigurationError, "does not know its controller"):
                WorkerConfig(root=root).host_and_port()


class LedgerTests(unittest.TestCase):
    def test_the_ledger_has_the_runtime_tables_without_the_controllers_foreign_keys(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ledger = WorkerLedger(Path(directory) / "ledger.sqlite3")
            ledger.migrate()
            with sqlite3.connect(ledger.path) as connection:
                self.assertEqual(LEDGER_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
                names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertTrue({"runtime_runs", "terminal_operations", "operation_approvals", "audit_events", "activity_events", "activity_streams", "jobs"} <= names)
                self.assertNotIn("tasks", names)
                self.assertEqual([], [row for table in names for row in connection.execute(f"PRAGMA foreign_key_list({table})")])
                connection.execute("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at) "
                                   "VALUES('r','no-such-task','no-such-attempt','d','omp-acp',1,'c','PREPARED','t','now')")
            with self.assertRaises(sqlite3.DatabaseError):
                with ledger.transaction() as connection:
                    connection.execute("UPDATE audit_events SET reason='x'") if connection.execute("SELECT 1 FROM audit_events").fetchone() else connection.execute("INSERT INTO runtime_runs(runner_id) VALUES('x')")

    def test_the_ledger_can_be_opened_by_two_processes_at_once_and_refuses_a_newer_one(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.sqlite3"
            first, second = WorkerLedger(path), WorkerLedger(path)
            first.migrate()
            second.migrate()
            with first.transaction() as connection:
                connection.execute("INSERT INTO jobs(job_id,kind,state,grant_json,runner_id,base_sha,started_at,updated_at) VALUES('j','STEP','RUNNING','{}','r','a','now','now')")
            self.assertEqual(1, len(second.query("SELECT * FROM jobs")))
            with sqlite3.connect(path) as connection:
                connection.execute(f"PRAGMA user_version={LEDGER_VERSION + 1}")
            with self.assertRaisesRegex(ConfigurationError, "newer release"):
                WorkerLedger(path).migrate()

    def test_the_audit_trail_in_the_ledger_is_append_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ledger = WorkerLedger(Path(directory) / "ledger.sqlite3")
            with ledger.transaction() as connection:
                ledger.audit(connection, actor="worker", event_type="TEST", reason="r", controller_version="v", policy_version="p")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                with ledger.transaction() as connection:
                    connection.execute("UPDATE audit_events SET reason='changed'")


class RestartTests(unittest.TestCase):
    def test_a_job_that_had_not_been_accepted_when_the_worker_stopped_is_let_go_and_its_files_removed(self) -> None:
        from forgecommand.worker.runner import WorkerRunner
        with tempfile.TemporaryDirectory() as directory:
            config = WorkerConfig(root=Path(directory), controller="worker.example.test:9443", machine_id="example-machine")
            runner = WorkerRunner(config)
            grant = {"job_id": "job-fetching", "kind": "STEP", "dispatch_id": "dispatch-1", "runner_id": "runner-1", "attempt_id": "attempt-1", "lease_id": "lease-1", "packet_sha256": "a" * 64,
                     "base_sha": "a" * 40, "inputs": [{"name": "packet", "sha256": "a" * 64, "bytes": 10}], "heartbeat_seconds": 15, "lease_seconds": 120, "endpoint": "local-model"}
            leftover = config.jobs_dir / "job-fetching" / "inputs"
            leftover.mkdir(parents=True)
            (leftover / "bundle").write_bytes(b"half a download")
            with runner.ledger.transaction() as connection:
                connection.execute("INSERT INTO jobs(job_id,kind,state,grant_json,attempt_id,runner_id,base_sha,started_at,updated_at) VALUES('job-fetching','STEP','FETCHING',?,'attempt-1','runner-1',?,'now','now')",
                                   (json.dumps(grant), "a" * 40))
            runner.resume_jobs()
            row = runner.ledger.query("SELECT state,note FROM jobs")[0]
            self.assertEqual("RELEASED", row["state"])
            self.assertIn("restarted before the job was accepted", row["note"])
            self.assertEqual([], list(runner.jobs), "nothing is run for it")
            self.assertFalse((config.jobs_dir / "job-fetching").exists(), "the half-downloaded files are removed; the controller offers the job again or has moved on")

    def test_finished_working_copies_go_after_the_retention_period_and_work_waiting_to_be_handed_over_never_does(self) -> None:
        from forgecommand.worker.runner import WorkerRunner
        with tempfile.TemporaryDirectory() as directory:
            config = WorkerConfig(root=Path(directory), controller="worker.example.test:9443", machine_id="example-machine", retention_days=14)
            runner = WorkerRunner(config)
            for job_id, state, updated in (("old-done", "DONE", "2020-01-01T00:00:00+00:00"), ("new-done", "DONE", "2999-01-01T00:00:00+00:00"),
                                           ("old-recoverable", "RECOVERABLE", "2020-01-01T00:00:00+00:00"), ("old-fenced", "FENCED", "2020-01-01T00:00:00+00:00")):
                (config.jobs_dir / job_id / "work").mkdir(parents=True)
                with runner.ledger.transaction() as connection:
                    connection.execute("INSERT INTO jobs(job_id,kind,state,grant_json,runner_id,base_sha,started_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                                       (job_id, "STEP", state, "{}", "r", "a" * 40, updated, updated))
            runner.cleanup_old_jobs()
            self.assertEqual({"new-done", "old-recoverable", "old-fenced"}, {path.name for path in config.jobs_dir.iterdir()})


if __name__ == "__main__":
    unittest.main()
