"""Slice 12B: controller singleton lock, runtime_dir routing, exec health probe, sandbox doctor item."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli
from tests import fast_fixtures
from forgecommand.config import Settings
from forgecommand.controller_lock import ControllerLockHeld, acquire_controller_lock, lock_path_for, read_lock_owner
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.health import probe

SOURCE = Path(__file__).resolve().parents[1]


def make_root(base: Path, runtime_dir: str | None = None) -> Path:
    root = base / "root"
    fast_fixtures.copy_config(SOURCE / "config", root / "config")
    if runtime_dir is not None:
        path = root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body["runtime_dir"] = runtime_dir
        path.write_text(json.dumps(body))
    return root


def end_a_forked_child_with_sigterm() -> int | None:
    """FC-HYG2g: fork a child that inherits this process's SIGTERM handler, end it with SIGTERM, and return its exit code (-15 when the signal ended it)."""
    import multiprocessing
    import time
    child = multiprocessing.get_context("fork").Process(target=time.sleep, args=(30,))
    child.start()
    try:
        time.sleep(0.2)                      # (the child is running with the inherited handler)
        child.terminate()
        child.join(2.0)
        return None if child.is_alive() else child.exitcode
    finally:
        if child.is_alive():
            child.kill()
            child.join(2.0)


class ControllerLockTests(unittest.TestCase):
    def setUp(self) -> None:
        # `serve` (the command and the service) installs process-wide SIGTERM and SIGINT handlers; put back the runner's, so a later test's
        # forked child (an endpoint probe its parent ends with SIGTERM) does not inherit `sys.exit(143)` and report a test error from the copy.
        for number in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, number, signal.getsignal(number))
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"

    def test_second_holder_is_refused_with_the_holder_pid_and_release_allows_retry(self) -> None:
        first = acquire_controller_lock(self.state, purpose="serve")
        self.assertEqual(0o600, lock_path_for(self.state).stat().st_mode & 0o777)
        self.assertEqual(0o700, self.state.stat().st_mode & 0o777)
        with self.assertRaises(ControllerLockHeld) as caught:
            acquire_controller_lock(self.state, purpose="upgrade")
        self.assertIn(f"process {os.getpid()}", str(caught.exception))
        self.assertIn("did not start", str(caught.exception))
        self.assertEqual(os.getpid(), caught.exception.owner["pid"])
        owner = read_lock_owner(self.state)
        self.assertEqual({"pid", "purpose", "hostname", "started_at"}, set(owner))
        first.release()
        first.release()  # idempotent
        with acquire_controller_lock(self.state, purpose="upgrade") as second:
            self.assertTrue(second.held)
            self.assertEqual("upgrade", read_lock_owner(self.state)["purpose"])
        self.assertFalse(second.held)

    def test_lock_dies_with_its_process_so_a_stale_file_never_blocks(self) -> None:
        code = ("import sys; from forgecommand.controller_lock import acquire_controller_lock as a; "
                "l=a(sys.argv[1]); print('held', flush=True); import os; os._exit(0)")
        env = {**os.environ, "PYTHONPATH": str(SOURCE / "src")}
        completed = subprocess.run([sys.executable, "-c", code, str(self.state)], capture_output=True, text=True, env=env, timeout=30)
        self.assertIn("held", completed.stdout, completed.stderr)
        self.assertTrue(lock_path_for(self.state).is_file())
        acquire_controller_lock(self.state).release()

    def test_lock_is_held_across_processes(self) -> None:
        code = ("import sys; from forgecommand.controller_lock import acquire_controller_lock as a; "
                "l=a(sys.argv[1]); print('held', flush=True); sys.stdin.read()")
        env = {**os.environ, "PYTHONPATH": str(SOURCE / "src")}
        child = subprocess.Popen([sys.executable, "-c", code, str(self.state)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
        try:
            self.assertEqual("held", child.stdout.readline().strip())
            with self.assertRaises(ControllerLockHeld) as caught:
                acquire_controller_lock(self.state)
            self.assertIn(f"process {child.pid}", str(caught.exception))
        finally:
            child.stdin.close()
            child.wait(timeout=30)
            child.stdout.close()
        acquire_controller_lock(self.state).release()

    def test_corrupt_owner_record_is_diagnostic_only(self) -> None:
        self.state.mkdir(parents=True)
        lock_path_for(self.state).write_text("not json")
        self.assertIsNone(read_lock_owner(self.state))
        with acquire_controller_lock(self.state):
            pass

    def test_symlinked_lock_file_is_refused(self) -> None:
        self.state.mkdir(parents=True)
        target = Path(self.temp.name) / "elsewhere"
        target.write_text("")
        lock_path_for(self.state).symlink_to(target)
        with self.assertRaises(Exception) as caught:
            acquire_controller_lock(self.state)
        self.assertNotIsInstance(caught.exception, ControllerLockHeld)

    def test_serve_refuses_a_second_controller_before_opening_the_database(self) -> None:
        root = make_root(Path(self.temp.name))
        settings = Settings.from_root(root)
        held = acquire_controller_lock(Path(settings.database).parent, purpose="serve")
        self.addCleanup(held.release)
        output = io.StringIO()
        with patch("forgecommand.controller.Controller.from_root", side_effect=AssertionError("must not open the controller")), \
                patch("forgecommand.service.serve", side_effect=AssertionError("must not serve")), contextlib.redirect_stdout(output):
            code = cli.main(["--root", str(root), "serve", "--port", "0"])
        self.assertEqual(1, code)
        message = json.loads(output.getvalue())["error"]["message"]
        self.assertIn(f"process {os.getpid()}", message)
        self.assertFalse(Path(settings.database).exists())

    def test_serve_releases_the_lock_when_startup_fails(self) -> None:
        root = make_root(Path(self.temp.name))
        settings = Settings.from_root(root)
        output = io.StringIO()
        with patch("forgecommand.controller.Controller.from_root", side_effect=cli.ConductorError("boom")), contextlib.redirect_stdout(output):
            self.assertEqual(1, cli.main(["--root", str(root), "serve", "--port", "0"]))
        acquire_controller_lock(Path(settings.database).parent).release()

    def test_service_serve_takes_and_releases_the_lock(self) -> None:
        from forgecommand import service
        root = make_root(Path(self.temp.name))
        import types
        settings = Settings.from_root(root)
        controller = types.SimpleNamespace(settings=settings, db=types.SimpleNamespace(path=settings.database))
        seen: dict[str, object] = {}

        def loop(controller, host, port, **options):
            with self.assertRaises(ControllerLockHeld):
                acquire_controller_lock(Path(controller.db.path).parent)
            seen["ran"] = True
        with patch.object(service, "_serve_loop", loop):
            service.serve(controller)
        self.assertTrue(seen["ran"])
        acquire_controller_lock(Path(controller.db.path).parent).release()


class RuntimeDirectoryTests(unittest.TestCase):
    def test_runtime_dir_default_and_override_drive_every_derived_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            default = Settings.from_root(make_root(base / "a"))
            self.assertEqual(default.root / ".runtime", default.runtime_dir)
            override = Settings.from_root(make_root(base / "b", runtime_dir="state-elsewhere"))
            self.assertEqual(override.root / "state-elsewhere", override.runtime_dir)
            for path in (override.database, override.results_dir, override.worktrees_dir, override.integration_dir):
                self.assertTrue(Path(path).is_relative_to(override.runtime_dir))

    def test_no_source_path_hard_codes_the_runtime_directory_name(self) -> None:
        offenders = []
        for path in (SOURCE / "src" / "forgecommand").rglob("*.py"):
            if path.name == "config.py":
                continue
            for line in path.read_text().splitlines():
                if '".runtime"' in line:
                    offenders.append(f"{path.name}:{line.strip()}")      # (the text of the line, not its number: an edit elsewhere in the file must not break the pin)
        self.assertEqual([], offenders)      # R21-PANE-NEUTRAL removed the one line runtime/omp.py had (an agent folder path, not the state directory)

    def test_locks_packets_and_backups_land_under_the_configured_runtime_dir(self) -> None:
        from forgecommand.controller import Controller
        with tempfile.TemporaryDirectory() as temp:
            root = make_root(Path(temp), runtime_dir="custom-state")
            controller = Controller.from_root(root)
            fd = controller._candidate_finalization_lock("attempt-1")
            os.close(fd)
            self.assertTrue((root / "custom-state" / "candidate-finalization-locks").is_dir())
            self.assertFalse((root / ".runtime").exists())


class HealthProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = make_root(Path(self.temp.name))
        self.settings = Settings.from_root(self.root)

    def run_cli(self, *args: str) -> tuple[int, str]:
        output = io.StringIO()
        with patch("forgecommand.controller.Controller.from_root", side_effect=AssertionError("controller")), contextlib.redirect_stdout(output):
            code = cli.main(["--root", str(self.root), "health", *args])
        return code, output.getvalue()

    def test_missing_database_is_unhealthy_and_nothing_is_created(self) -> None:
        code, text = self.run_cli("--probe")
        self.assertEqual(1, code)
        self.assertEqual(1, len(text.strip().splitlines()))
        self.assertIn("no controller database", text)
        self.assertFalse(Path(self.settings.database).parent.exists())

    def test_healthy_database_reports_one_line_and_changes_nothing(self) -> None:
        Database(self.settings.database).migrate()
        before = {p: p.stat().st_mtime_ns for p in Path(self.settings.database).parent.glob("*")}
        code, text = self.run_cli("--probe")
        self.assertEqual(0, code, text)
        self.assertEqual(1, len(text.strip().splitlines()))
        self.assertIn(f"schema {CURRENT_SCHEMA_VERSION}", text)
        after = {p: p.stat().st_mtime_ns for p in Path(self.settings.database).parent.glob("*") if p in before}
        self.assertEqual(before, after)

    def test_wrong_schema_and_corruption_are_unhealthy(self) -> None:
        Database(self.settings.database).migrate()
        import sqlite3
        with sqlite3.connect(self.settings.database) as connection:
            connection.execute(f"PRAGMA user_version={CURRENT_SCHEMA_VERSION - 1}")
        healthy, message = probe(self.root)
        self.assertFalse(healthy)
        self.assertIn("schema", message)
        Path(self.settings.database).write_bytes(b"this is not a database" * 100)
        healthy, message = probe(self.root)
        self.assertFalse(healthy)
        self.assertNotIn("\n", message)

    def test_require_controller_needs_a_live_serve_owner(self) -> None:
        Database(self.settings.database).migrate()
        state = Path(self.settings.database).parent
        self.assertFalse(probe(self.root, require_controller=True)[0])
        with acquire_controller_lock(state, purpose="upgrade"):
            healthy, message = probe(self.root, require_controller=True)
            self.assertFalse(healthy, message)
        with acquire_controller_lock(state, purpose="serve"):
            self.assertTrue(probe(self.root, require_controller=True)[0])
        # The record outlives the lock: a leftover record whose pid is alive again (a restarted container
        # reuses pid 1) must not look healthy while nothing holds the lock.
        record = json.loads(lock_path_for(state).read_text())
        self.assertEqual(os.getpid(), record["pid"])
        healthy, message = probe(self.root, require_controller=True)
        self.assertFalse(healthy)
        self.assertIn("no process currently holds", message)
        with acquire_controller_lock(state, purpose="serve"):
            record = json.loads(lock_path_for(state).read_text())
            record["pid"] = 2 ** 22 + 12345
            lock_path_for(state).write_text(json.dumps(record))
            healthy, message = probe(self.root, require_controller=True)
            self.assertFalse(healthy)
            self.assertIn("no longer running", message)

    def test_lock_is_held_reports_only_live_locks(self) -> None:
        from forgecommand.controller_lock import lock_is_held
        state = Path(self.temp.name) / "locks"
        self.assertIsNone(lock_is_held(state))
        with acquire_controller_lock(state):
            self.assertTrue(lock_is_held(state))
        self.assertFalse(lock_is_held(state))

    def _child_holding(self, state: Path) -> subprocess.Popen:
        code = ("import sys; from forgecommand.controller_lock import acquire_controller_lock as a; "
                "l=a(sys.argv[1]); print('held', flush=True); sys.stdin.read()")
        env = {**os.environ, "PYTHONPATH": str(SOURCE / "src")}
        child = subprocess.Popen([sys.executable, "-c", code, str(state)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
        self.addCleanup(lambda: (child.stdin.close(), child.wait(timeout=30), child.stdout.close()))
        self.assertEqual("held", child.stdout.readline().strip())
        return child

    @staticmethod
    def _with_wrong_device(real_read):
        """A /proc/locks and fdinfo reader that prints every FLOCK line under device ff:ff, as btrfs subvolumes do."""
        def fake(self_path, *args, **kwargs):
            text = real_read(self_path, *args, **kwargs)
            if not (str(self_path) == "/proc/locks" or "/fdinfo/" in str(self_path)):
                return text
            out = []
            for line in text.splitlines():
                fields = line.split()
                if "FLOCK" in fields:
                    at = fields.index("FLOCK") + 4
                    fields[at] = "ff:ff:" + fields[at].rsplit(":", 1)[1]
                    line = " ".join(fields)
                out.append(line)
            return "\n".join(out) + "\n"
        return fake

    def test_lock_is_held_when_proc_locks_prints_another_device(self) -> None:
        from forgecommand.controller_lock import lock_is_held
        state = Path(self.temp.name) / "locks"
        self._child_holding(state)
        with patch.object(Path, "read_text", self._with_wrong_device(Path.read_text)):
            self.assertTrue(lock_is_held(state))

    def test_lock_is_unknown_when_owner_descriptors_cannot_be_read(self) -> None:
        from forgecommand.controller_lock import lock_is_held
        state = Path(self.temp.name) / "locks"
        child = self._child_holding(state)
        real_listdir = os.listdir

        def listdir(path="."):
            if str(path) == f"/proc/{child.pid}/fd":
                raise PermissionError(13, "denied")
            return real_listdir(path)
        with patch.object(Path, "read_text", self._with_wrong_device(Path.read_text)), patch("os.listdir", listdir):
            self.assertIsNone(lock_is_held(state))

    def test_lock_is_not_held_when_owner_is_dead_even_with_another_device_line(self) -> None:
        from forgecommand.controller_lock import lock_is_held
        state = Path(self.temp.name) / "locks"
        self._child_holding(state)
        record = json.loads(lock_path_for(state).read_text())
        record["pid"] = 2 ** 22 + 12345
        lock_path_for(state).write_text(json.dumps(record))
        with patch.object(Path, "read_text", self._with_wrong_device(Path.read_text)):
            self.assertFalse(lock_is_held(state))

    def test_lock_is_unknown_when_held_under_another_device_and_no_owner_record(self) -> None:
        from forgecommand.controller_lock import lock_is_held
        state = Path(self.temp.name) / "locks"
        self._child_holding(state)
        record_path = lock_path_for(state)
        record_path.write_text("")  # the owner record is gone; the child still holds the flock
        real = Path.read_text
        fake = self._with_wrong_device(real)
        with patch.object(Path, "read_text", fake):
            self.assertIsNone(lock_is_held(state))

    def test_lock_is_not_held_when_owner_is_alive_but_holds_no_lock(self) -> None:
        from forgecommand.controller_lock import lock_is_held
        state = Path(self.temp.name) / "locks"
        with acquire_controller_lock(state):
            pass
        record = json.loads(lock_path_for(state).read_text())
        record["pid"] = os.getpid()  # alive (this test process), readable table, no flock on the file
        lock_path_for(state).write_text(json.dumps(record))
        self.assertFalse(lock_is_held(state))


class MigrateInitTests(unittest.TestCase):
    def test_init_step_migrates_under_the_lock_and_refuses_while_a_controller_runs(self) -> None:
        from forgecommand import migrate_init
        with tempfile.TemporaryDirectory() as temp:
            root = make_root(Path(temp))
            settings = Settings.from_root(root)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(0, migrate_init.main(["--root", str(root)]))
            self.assertIn(f"schema {CURRENT_SCHEMA_VERSION}", out.getvalue())
            self.assertTrue(probe(root)[0])
            held = acquire_controller_lock(Path(settings.database).parent, purpose="serve")
            try:
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(3, migrate_init.main(["--root", str(root)]))
                self.assertIn("already owns this state directory", err.getvalue())
            finally:
                held.release()
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(1, migrate_init.main(["--root", str(Path(temp) / "missing-root")]))
            self.assertIn("migrate failed", err.getvalue())


class SandboxDoctorItemTests(unittest.TestCase):
    def test_unavailable_sandbox_is_reported_fail_closed(self) -> None:
        from forgecommand import doctor
        from forgecommand.verification import run_checks
        with tempfile.TemporaryDirectory() as temp:
            root = make_root(Path(temp))
            with patch("forgecommand.verification.probe_check_sandbox", return_value=(False, "bubblewrap is not installed at /usr/bin/bwrap")):
                report = doctor.run_doctor_read_only(root)
            item = next(check for check in report["checks"] if check["check_id"] == "sandbox.controller_checks")
            self.assertEqual("DEGRADED", item["status"])
            self.assertIn("fail closed", item["reason"])
            self.assertFalse(item["evidence"]["available"])
            with patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")):
                report = doctor.run_doctor_read_only(root)
            item = next(check for check in report["checks"] if check["check_id"] == "sandbox.controller_checks")
            self.assertEqual("HEALTHY", item["status"])

    def test_missing_bwrap_probe_and_real_checks_fail_closed(self) -> None:
        from forgecommand import verification
        with patch.object(verification, "BWRAP_EXECUTABLE", "/nonexistent/bwrap"):
            available, detail = verification.probe_check_sandbox()
            self.assertFalse(available)
            self.assertIn("not installed", detail)
            with tempfile.TemporaryDirectory() as temp:
                results = verification.run_checks(Path(temp), ["true"])
            self.assertFalse(results[0].passed)
            self.assertIn("sandbox unavailable", results[0].output)


class StopSignalTests(unittest.TestCase):
    def setUp(self) -> None:
        for number in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, number, signal.getsignal(number))

    def test_a_forked_child_ends_on_sigterm_and_never_tells_the_controller_to_stop(self) -> None:
        """FC-HYG2g: an endpoint probe forked from the controller inherits serve's handler; it must end on SIGTERM, and only the controller's own signal sets `stopping`."""
        import threading
        from forgecommand.service import stop_signal_handler
        stopping = threading.Event()
        signal.signal(signal.SIGTERM, stop_signal_handler(stopping))
        self.assertEqual(-signal.SIGTERM, end_a_forked_child_with_sigterm())
        self.assertFalse(stopping.is_set(), "the child's signal did not tell the controller to stop")
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        self.assertTrue(stopping.is_set(), "in the controller itself the handler still stops the loop")


if __name__ == "__main__":
    unittest.main()
