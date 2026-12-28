"""F-044: runner directories are removed when their runner has provably ended, and OMP's natives never fill the runtime directory."""
from __future__ import annotations

import fcntl
import io
import json
import os
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import cli, doctor, qualification_run as run, runner_cleanup, runner_dirs
from forgecommand.errors import ConductorError
from forgecommand.runtime.omp_natives import NATIVES_SANDBOX_PATH, NativesMount, OmpNativesCache
from forgecommand.runtime.acp import OMPACPLaunch, process_identity
from forgecommand.runtime.workspace_view import WorkspaceView, view_directory
from tests import fast_fixtures
from tests import test_qualification_run as q
from tests.intent_world import IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def private_runtime(test: unittest.TestCase) -> Path:
    """A private fake XDG_RUNTIME_DIR for this test only: the suite's shared one also holds other tests' runner directories."""
    path = Path(tempfile.mkdtemp(prefix="y"))
    os.chmod(path, 0o700)
    patcher = patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(path)})
    patcher.start()
    test.addCleanup(patcher.stop)
    test.addCleanup(__import__("shutil").rmtree, path, True)
    return path


class RunnerWorld(unittest.TestCase):
    """A fake XDG runtime directory, a controller database, and builders for runner directories in every state."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.xdg = self.base / "xdg"
        self.xdg.mkdir(mode=0o700)
        self.tmp = self.base / "tmp"
        self.tmp.mkdir()
        self.environ = {"XDG_RUNTIME_DIR": str(self.xdg)}
        for patcher in (patch.dict(os.environ, self.environ), patch.object(runner_dirs, "TMP_BASE", self.tmp)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.root = self.base / "root"
        self.runtime = self.base / "runtime"
        self.runtime.mkdir()
        self.database = self.base / "controller.db"
        self.settings = SimpleNamespace(runtime_dir=self.runtime, database=self.database)
        connection = sqlite3.connect(self.database)
        connection.execute("CREATE TABLE runtime_runs(runner_id TEXT PRIMARY KEY,state TEXT,pid INTEGER,boot_id TEXT,process_start_ticks TEXT)")
        connection.commit()
        connection.close()
        self.children: list[subprocess.Popen] = []
        self.addCleanup(self.stop_children)

    def stop_children(self) -> None:
        for child in self.children:
            if child.poll() is None:
                child.kill()
            child.wait()

    def spawn(self, *extra: str) -> subprocess.Popen:
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", *extra], start_new_session=True)
        self.children.append(child)
        for _ in range(200):  # wait until /proc shows the new program, not the forked interpreter
            if process_identity(child.pid) is not None and b"time.sleep" in Path(f"/proc/{child.pid}/cmdline").read_bytes():
                return child
            time.sleep(0.01)
        raise AssertionError("child did not start")

    def ended_process_identity(self) -> tuple[int, str, str]:
        child = self.spawn()
        identity = process_identity(child.pid)
        child.kill()
        child.wait()
        return identity.pid, identity.boot_id, identity.start_ticks

    def record(self, runner_id: str, *, state: str = "RUNNING", identity: tuple[int | None, str | None, str | None] = (None, None, None)) -> None:
        connection = sqlite3.connect(self.database)
        connection.execute("INSERT OR REPLACE INTO runtime_runs VALUES(?,?,?,?,?)", (runner_id, state, *identity))
        connection.commit()
        connection.close()

    def namespace(self, root: str | None = None) -> Path:
        base = runner_dirs.runner_directory(root or str(self.root), "runner-probe", environ=self.environ, tmp_dir=self.tmp)
        return base.parent

    def make(self, runner_id: str, *, identity: tuple | None = None, state: str = "RUNNING", config: bool = True, age: float = 3600,
             root: str | None = None, record: bool = True, log: bytes = b"") -> Path:
        directory = self.namespace(root) / runner_id
        directory.mkdir(mode=0o700)
        (directory / "token").write_bytes(b"t" * 32)
        (directory / "state").mkdir()
        (directory / "state" / "models.db").write_bytes(b"x" * 2048)
        if config:
            (directory / "supervisor.json").write_text(json.dumps({"runner_id": runner_id, "database": str(self.database)}))
            (directory / "supervisor.log").write_bytes(log)
            (directory / "attempt.lock").write_bytes(b"")
            if record:
                self.record(runner_id, state=state, identity=identity or self.ended_process_identity())
        old = time.time() - age
        os.utime(directory, (old, old))
        return directory

    @staticmethod
    def age(directory: Path, seconds: float = 3600) -> None:
        """Edits inside a runner directory make it look recent; put its age back."""
        old = time.time() - seconds
        os.utime(directory, (old, old))

    def sweep(self, **kwargs):
        return runner_cleanup.sweep_runner_directories(self.settings, environ=self.environ, tmp_dir=self.tmp, **kwargs)

    def kept(self, report) -> dict[str, dict]:
        return {item["runner_id"]: item for item in report.kept}


class SweepVerdictTests(RunnerWorld):
    def test_a_runner_whose_process_is_provably_gone_is_removed_and_a_live_one_is_kept(self) -> None:
        dead = self.make("runner-dead")
        child = self.spawn()
        identity = process_identity(child.pid)
        live = self.make("runner-live", identity=(identity.pid, identity.boot_id, identity.start_ticks))
        report = self.sweep()
        self.assertEqual(["runner-dead"], [item["runner_id"] for item in report.removed])
        self.assertFalse(dead.exists())
        self.assertTrue(live.exists(), "a live runner is never removed")
        self.assertEqual("LIVE", self.kept(report)["runner-live"]["verdict"])
        self.assertIn("still running", self.kept(report)["runner-live"]["reason"])
        self.assertGreater(report.bytes_freed, 2000)

    def test_a_reused_process_number_does_not_keep_a_dead_runner(self) -> None:
        other = self.spawn()
        identity = process_identity(other.pid)
        directory = self.make("runner-reused", identity=(identity.pid, identity.boot_id, "1"))  # same pid, different start time
        report = self.sweep()
        self.assertFalse(directory.exists())
        self.assertIn("different process", report.removed[0]["reason"])

    def test_unreadable_or_unrecorded_runner_state_keeps_the_directory_and_says_why(self) -> None:
        no_record = self.make("runner-norecord", record=False)
        corrupt = self.make("runner-corrupt")
        (corrupt / "supervisor.json").write_text("{not json")
        wrong_name = self.make("runner-wrongname")
        (wrong_name / "supervisor.json").write_text(json.dumps({"runner_id": "runner-other", "database": str(self.database)}))
        missing_db = self.make("runner-nodb")
        (missing_db / "supervisor.json").write_text(json.dumps({"runner_id": "runner-nodb", "database": str(self.base / "absent.db")}))
        incomplete = self.make("runner-incomplete", identity=(os.getpid(), None, None))
        report = self.sweep()
        for name in ("runner-norecord", "runner-corrupt", "runner-wrongname", "runner-incomplete"):
            with self.subTest(name=name):
                self.assertEqual("UNKNOWN", self.kept(report)[name]["verdict"])
        for directory in (no_record, corrupt, wrong_name, missing_db, incomplete):
            self.assertTrue(directory.exists())
        self.assertEqual([], report.removed)
        self.assertTrue(any("kept because their runner could not be proved gone" in step for step in report.next_steps()))
        self.assertNotIn("runner-nodb", self.kept(report), "a directory naming a database elsewhere is another controller's (F-084), not unproven")
        self.assertEqual(["runner-nodb"], [item["runner_id"] for item in report.other_controllers])

    def test_a_directory_naming_this_controllers_own_unreadable_database_stays_unknown_and_kept(self) -> None:
        self.database.write_bytes(b"this is not a database" * 50)
        directory = self.make("runner-ownbroken", record=False)
        (directory / "supervisor.json").write_text(json.dumps({"runner_id": "runner-ownbroken", "database": str(self.database)}))
        self.age(directory)
        report = self.sweep()
        self.assertTrue(directory.exists())
        self.assertEqual("UNKNOWN", self.kept(report)["runner-ownbroken"]["verdict"])
        self.assertEqual([], report.other_controllers)

    def test_a_process_that_still_uses_the_directory_keeps_it_even_when_the_record_says_dead(self) -> None:
        directory = self.make("runner-orphan")
        child = self.spawn(str(directory / "state"))  # an orphaned sandbox: its command line names the runner directory
        self.assertTrue(child.poll() is None)
        report = self.sweep()
        self.assertTrue(directory.exists())
        self.assertEqual("LIVE", self.kept(report)["runner-orphan"]["verdict"])
        child.kill()
        child.wait()
        self.assertEqual(["runner-orphan"], [item["runner_id"] for item in self.sweep().removed])

    def test_a_held_attempt_lock_keeps_the_directory(self) -> None:
        directory = self.make("runner-locked")
        fd = os.open(directory / "attempt.lock", os.O_RDWR)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        report = self.sweep()
        self.assertTrue(directory.exists())
        self.assertIn("attempt lock", self.kept(report)["runner-locked"]["reason"])

    def test_a_directory_that_changed_recently_may_be_starting_and_is_kept(self) -> None:
        young = self.make("runner-young", age=5)
        self.assertEqual({"runner-young"}, set(self.kept(self.sweep())))
        self.assertTrue(young.exists())
        self.assertEqual(["runner-young"], [item["runner_id"] for item in self.sweep(grace_seconds=0).removed], "a caller that proved the stop itself skips the grace")

    def test_a_directory_with_no_supervisor_record_is_removed_only_after_the_grace(self) -> None:
        setup_failed = self.make("runner-setup", config=False)
        fresh = self.make("runner-fresh", config=False, age=5)
        report = self.sweep()
        self.assertFalse(setup_failed.exists())
        self.assertTrue(fresh.exists())
        self.assertIn("ever launched", report.removed[0]["reason"])

    def test_wrong_owner_mode_and_links_are_never_touched(self) -> None:
        namespace = self.namespace()
        loose = self.make("runner-loose")
        os.chmod(loose, 0o755)
        victim = self.base / "victim"
        victim.mkdir()
        (victim / "keep").write_text("precious")
        (namespace / "runner-link").symlink_to(victim)
        (namespace / "stray-file").write_text("not a directory")
        report = self.sweep()
        self.assertTrue(loose.exists())
        self.assertEqual("precious", (victim / "keep").read_text())
        self.assertTrue((namespace / "runner-link").is_symlink())
        self.assertTrue((namespace / "stray-file").exists())
        self.assertEqual([], report.removed)
        self.assertEqual({"runner-loose", "runner-link", "stray-file"}, set(self.kept(report)))

    def test_nothing_outside_the_runner_directories_is_removed(self) -> None:
        directory = self.make("runner-dead")
        outside = self.base / "outside.txt"
        outside.write_text("keep")
        self.runtime.joinpath("results").mkdir()
        (self.runtime / "results" / "result.json").write_text("{}")
        (self.xdg / "unrelated").write_text("x")
        self.sweep()
        self.assertFalse(directory.exists())
        self.assertTrue(outside.exists() and (self.runtime / "results" / "result.json").exists() and (self.xdg / "unrelated").exists())

    def test_a_dry_run_changes_nothing_and_reports_what_it_would_do(self) -> None:
        directory = self.make("runner-dead")
        report = self.sweep(dry_run=True)
        self.assertTrue(directory.exists())
        self.assertEqual(["runner-dead"], [item["runner_id"] for item in report.removed])
        self.assertIn("would remove", runner_cleanup.format_report(report))

    def test_every_namespace_is_swept_including_throwaway_roots(self) -> None:
        mine = self.make("runner-mine")
        throwaway = self.make("runner-throwaway", root=str(self.base / "qualification" / "work" / "root"))
        self.assertNotEqual(mine.parent, throwaway.parent)
        self.sweep()
        self.assertFalse(mine.exists() or throwaway.exists())
        self.assertFalse(throwaway.parent.exists(), "an emptied namespace is removed too")


class KilledParentTests(RunnerWorld):
    def test_a_runner_left_by_a_killed_controller_is_kept_while_it_lives_and_removed_once_it_is_gone(self) -> None:
        directory = self.namespace() / "runner-killed"
        script = textwrap.dedent(f"""
            import json, os, sqlite3, sys, time
            from pathlib import Path
            from forgecommand.runtime.acp import process_identity
            directory = Path({str(directory)!r}); directory.mkdir(mode=0o700)
            (directory / "supervisor.json").write_text(json.dumps({{"runner_id": "runner-killed", "database": {str(self.database)!r}}}))
            (directory / "attempt.lock").write_bytes(b"")
            identity = process_identity(os.getpid())
            connection = sqlite3.connect({str(self.database)!r})
            connection.execute("INSERT INTO runtime_runs VALUES('runner-killed','RUNNING',?,?,?)", (identity.pid, identity.boot_id, identity.start_ticks))
            connection.commit()
            old = time.time() - 3600; os.utime(directory, (old, old))
            Path({str(self.base / 'ready')!r}).write_text("ready")
            time.sleep(120)
        """)
        child = subprocess.Popen([sys.executable, "-c", script], env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
        self.children.append(child)
        for _ in range(500):
            if (self.base / "ready").exists():
                break
            time.sleep(0.02)
        self.assertTrue((self.base / "ready").exists())
        self.assertTrue(directory.exists())
        self.assertEqual({"runner-killed"}, set(self.kept(self.sweep())), "the owner is alive")
        os.kill(child.pid, signal.SIGKILL)
        child.wait()
        report = self.sweep()
        self.assertFalse(directory.exists())
        self.assertEqual(["runner-killed"], [item["runner_id"] for item in report.removed])


class EvidenceTests(RunnerWorld):
    def test_the_supervisor_log_is_saved_bounded_before_the_directory_is_removed(self) -> None:
        log = b"first line\n" + b"x" * 300_000 + b"\nfinal failure: boom\n"
        directory = self.make("runner-log", log=log)
        (directory / "artifacts").mkdir()
        (directory / "artifacts" / "terminal-1.log").write_bytes(b"command output\n")
        self.age(directory)
        with patch.object(runner_cleanup, "current_moment", return_value=datetime(2026, 11, 11, 14, 5, 9).astimezone()):
            report = self.sweep()
        self.assertFalse(directory.exists())
        self.assertEqual(["runner-log"], report.preserved)
        saved = self.runtime / runner_cleanup.EVIDENCE_DIRECTORY / "runner-log_2026-11-11_14-05-09"      # FC-NOFILE N1: <runner id>_<date>_<time>, no epoch number
        text = (saved / "supervisor.log").read_text()
        self.assertIn("final failure: boom", text)
        self.assertLessEqual(len(text), runner_cleanup.SUPERVISOR_LOG_TAIL_BYTES + 200)
        self.assertEqual("command output\n", (saved / "terminal-terminal-1.log").read_text())
        manifest = json.loads((saved / "manifest.json").read_text())
        self.assertEqual(len(log), next(f for f in manifest["files"] if f["name"] == "supervisor.log")["original_bytes"])
        self.assertEqual(0o700, saved.stat().st_mode & 0o777)
        self.assertEqual("runner-log", manifest["runner_id"])
        self.assertTrue(manifest["at"].startswith("2026-11-11T14:05:09"))      # the moment with its UTC offset is inside the record

    def test_a_second_evidence_folder_in_the_same_second_takes_the_next_number(self) -> None:
        directory = self.make("runner-log", log=b"failure text\n")
        root = self.runtime / runner_cleanup.EVIDENCE_DIRECTORY
        with patch.object(runner_cleanup, "current_moment", return_value=datetime(2026, 11, 11, 14, 5, 9).astimezone()):
            self.assertTrue(runner_cleanup.preserve_evidence(directory, root, "first"))
            self.assertTrue(runner_cleanup.preserve_evidence(directory, root, "second"))
        self.assertEqual(["runner-log_2026-11-11_14-05-09", "runner-log_2026-11-11_14-05-09_2"], sorted(path.name for path in root.iterdir()))

    def test_a_directory_whose_evidence_cannot_be_saved_is_kept(self) -> None:
        directory = self.make("runner-log", log=b"only copy of the failure text\n")
        blocker = self.base / "not-a-directory"
        blocker.write_text("x")
        self.settings = SimpleNamespace(runtime_dir=blocker)
        report = self.sweep()
        self.assertTrue(directory.exists())
        self.assertIn("could not be saved", self.kept(report)["runner-log"]["reason"])

    def test_an_empty_log_leaves_no_evidence_folder(self) -> None:
        self.make("runner-quiet")
        report = self.sweep()
        self.assertEqual([], report.preserved)
        self.assertFalse((self.runtime / runner_cleanup.EVIDENCE_DIRECTORY).exists())


class OtherControllerTests(RunnerWorld):
    """F-084: the shared runtime directory also holds other controllers' runner directories (tests, throwaway roots)."""

    def foreign(self, runner_id: str, *, database_exists: bool, root: str | None = None) -> Path:
        directory = self.make(runner_id, root=root or str(self.base / "another-controller"))
        elsewhere = self.base / "elsewhere" / f"{runner_id}.sqlite3"
        if database_exists:
            elsewhere.parent.mkdir(exist_ok=True)
            elsewhere.write_bytes(b"")
        (directory / "supervisor.json").write_text(json.dumps({"runner_id": runner_id, "database": str(elsewhere)}))
        self.age(directory)
        return directory

    def test_another_controllers_directories_are_listed_apart_and_never_removed(self) -> None:
        gone = self.foreign("runner-foreign-gone", database_exists=False)
        present = self.foreign("runner-foreign-present", database_exists=True)
        report = self.sweep()
        self.assertTrue(gone.exists() and present.exists())
        self.assertEqual((0, 0), (len(report.removed), len(report.kept)))
        by_id = {item["runner_id"]: item for item in report.other_controllers}
        self.assertEqual({"runner-foreign-gone", "runner-foreign-present"}, set(by_id))
        self.assertFalse(by_id["runner-foreign-gone"]["database_exists"])
        self.assertTrue(by_id["runner-foreign-present"]["database_exists"])
        self.assertTrue(all(item["bytes"] > 0 and item["path"] and item["database"] for item in by_id.values()))
        text = runner_cleanup.format_report(report)
        self.assertIn("no longer exists", text)
        self.assertIn("is elsewhere", text)
        self.assertIn("never removes them", text)
        self.assertIn(runner_cleanup.NOTHING_OF_ITS_OWN, text)
        self.assertNotIn("unknown", text.lower())
        self.assertNotIn("could not be proved gone", text)

    def test_a_dry_run_and_the_summary_also_leave_them_alone(self) -> None:
        directory = self.foreign("runner-foreign-gone", database_exists=False)
        report = self.sweep(dry_run=True)
        self.assertTrue(directory.exists())
        self.assertEqual(1, report.summary()["other_controllers_count"])
        self.assertEqual(1, report.to_object()["other_controllers_count"])

    def test_its_own_provably_gone_directory_is_still_removed_beside_another_controllers(self) -> None:
        mine = self.make("runner-mine")
        foreign = self.foreign("runner-foreign", database_exists=False)
        report = self.sweep()
        self.assertFalse(mine.exists())
        self.assertTrue(foreign.exists())
        self.assertEqual(["runner-mine"], [item["runner_id"] for item in report.removed])
        self.assertEqual(1, len(report.other_controllers))
        self.assertNotIn(runner_cleanup.NOTHING_OF_ITS_OWN, runner_cleanup.format_report(report))

    def test_a_throwaway_qualification_root_of_this_controller_is_still_its_own(self) -> None:
        throwaway_db = self.runtime / "qualification" / "run-1" / "work" / "worker" / "root" / ".runtime" / "state" / "controller.sqlite3"
        throwaway_db.parent.mkdir(parents=True)
        connection = sqlite3.connect(throwaway_db)
        connection.execute("CREATE TABLE runtime_runs(runner_id TEXT PRIMARY KEY,state TEXT,pid INTEGER,boot_id TEXT,process_start_ticks TEXT)")
        connection.commit()
        connection.close()
        directory = self.make("runner-throwaway", root=str(throwaway_db.parents[2]))
        (directory / "supervisor.json").write_text(json.dumps({"runner_id": "runner-throwaway", "database": str(throwaway_db)}))
        self.age(directory)
        report = self.sweep()
        self.assertEqual([], report.other_controllers)
        self.assertEqual("UNKNOWN", self.kept(report)["runner-throwaway"]["verdict"], "no record of it in that database: unproven, kept")

    def test_a_link_to_this_controllers_database_is_compared_by_its_real_path(self) -> None:
        link = self.base / "link.db"
        link.symlink_to(self.database)
        directory = self.make("runner-linked")
        (directory / "supervisor.json").write_text(json.dumps({"runner_id": "runner-linked", "database": str(link)}))
        self.age(directory)
        report = self.sweep()
        self.assertEqual([], report.other_controllers)
        self.assertFalse(directory.exists())

    def test_the_doctor_usage_ignores_them_even_when_there_are_many(self) -> None:
        for number in range(runner_cleanup.DOCTOR_LEFTOVER_LIMIT + 5):
            self.foreign(f"runner-foreign-{number}", database_exists=False)
        usage = runner_cleanup.runner_usage(self.settings, environ=self.environ, tmp_dir=self.tmp)
        self.assertEqual((0, 0, False), (usage.directories, usage.dead + usage.unknown, usage.degraded))
        self.assertEqual(runner_cleanup.DOCTOR_LEFTOVER_LIMIT + 5, usage.other_controllers)
        self.assertEqual(usage.other_controllers, usage.to_object()["other_controller_count"])


class FallbackBaseTests(RunnerWorld):
    def test_the_per_user_fallback_base_follows_the_configured_base_not_a_fixed_path(self) -> None:
        """F-084: with no usable runtime directory, creation, lookup and removal all use ``runner_dirs.TMP_BASE`` (a test suite's scratch base)."""
        path = runner_dirs.runner_directory(str(self.root), "runner-fallback", environ={})
        self.assertEqual(self.tmp, path.parent.parent)
        self.assertIn(path.parent, runner_dirs.namespace_directories(str(self.root), environ={}))
        path.mkdir(mode=0o700)
        self.assertTrue(runner_dirs.remove_runner_directory(path, "runner-fallback"))
        self.assertFalse(path.exists())


class QualificationThrowawayTests(RunnerWorld):
    def test_a_finished_case_removes_its_throwaway_roots_runner_directories_and_keeps_a_live_one(self) -> None:
        run_dir = self.base / "run"
        (run_dir / "work").mkdir(parents=True)
        throwaway_root = run_dir / "work" / "worker" / "root"
        dead = self.make("runner-case-dead", root=str(throwaway_root), age=5)  # young, but the case itself proved its end (grace 0)
        child = self.spawn()
        identity = process_identity(child.pid)
        live = self.make("runner-case-live", root=str(throwaway_root), identity=(identity.pid, identity.boot_id, identity.start_ticks), age=5)
        unrelated = self.make("runner-other-controller", age=5)

        def drive(pre, case, seams, base, details, **_):    # QF-5c passes template=
            return True, "ok"

        pre = SimpleNamespace(settings=self.settings)
        seams = run.Seams(runner_sweep=lambda settings, namespaces, grace: runner_cleanup.sweep_runner_directories(
            settings, namespaces=namespaces, grace_seconds=grace, environ=self.environ, tmp_dir=self.tmp).summary())
        with patch.object(run, "_drive_case", drive):
            result = run.run_worker_case(pre, SimpleNamespace(summary="case"), "worker", seams, run_dir)
        self.assertEqual("PASS", result["result"])
        self.assertFalse(dead.exists())
        self.assertTrue(live.exists())
        self.assertTrue(unrelated.exists(), "only the finished case's own throwaway namespace is swept")
        self.assertEqual(1, result["details"]["runner_cleanup"]["removed_count"])
        self.assertEqual(1, result["details"]["runner_cleanup"]["kept_count"])


class QualificationRunSweepTests(q.RunWorld):
    def test_a_run_sweeps_every_namespace_at_its_start_and_each_throwaway_namespace_after_its_case(self) -> None:
        self.import_fleet()
        calls: list[tuple[object, float]] = []

        def record(settings, namespaces, grace):
            calls.append((namespaces, grace))
            return {"removed_count": 0, "kept_count": 0, "problems": []}

        status, summary = self.run_quick(runner_sweep=record)
        self.assertEqual(0, status, summary)
        self.assertEqual((None, runner_cleanup.STARTUP_GRACE_SECONDS), calls[0], "the start sweeps every namespace, with the start-up grace")
        after_cases = calls[1:]
        self.assertEqual(len(q.ALL_ROLES), len(after_cases))
        self.assertTrue(all(grace == 0 and isinstance(namespaces, list) for namespaces, grace in after_cases))
        self.assertEqual({"removed_count": 0, "kept_count": 0, "problems": []}, summary["runner_cleanup"])
        self.assertTrue(Path(summary["evidence"]["path"]).is_file())

    def test_the_default_sweep_never_raises_into_a_qualification_result(self) -> None:
        with patch("forgecommand.runner_cleanup.sweep_runner_directories", side_effect=RuntimeError("boom")):
            cleanup = run._default_runner_sweep(self.settings, None, 600)
        self.assertEqual(0, cleanup["removed_count"])
        self.assertIn("boom", cleanup["problems"][0])


class NativesCacheTests(RunnerWorld):
    VERSION = "omp/18.0.6"

    def setUp(self) -> None:
        super().setUp()
        self.omp = self.base / "omp"
        self.omp.write_bytes(b"installed omp build")
        self.sandboxes: list[list[str]] = []

    def runner(self, *, produce: bool = True, layout=None):
        def run_sandbox(command: list[str], timeout: float) -> None:
            self.sandboxes.append(command)
            if produce:
                target = Path(command[command.index(NATIVES_SANDBOX_PATH) - 1])  # the writable bind source
                if layout is not None:
                    layout(target)
                    return
                (target / "18.0.6").mkdir()
                (target / "18.0.6" / "pi_natives.linux-x64-modern.node").write_bytes(b"native addon" * 100)
        return run_sandbox

    EMBEDDED = "embedded-0123456789abcdef"  # an example of the sub-folder OMP 19 unpacks its addon into

    def nineteen(self, target: Path) -> None:
        (target / "19.4.0" / self.EMBEDDED).mkdir(parents=True)
        (target / "19.4.0" / self.EMBEDDED / "pi_natives.linux-x64-modern.node").write_bytes(b"embedded addon" * 100)

    def test_the_omp_19_layout_with_the_addon_in_a_sub_folder_is_shared_read_only(self) -> None:
        mount = self.cache(runner=self.runner(layout=self.nineteen)).mount_for("runner-19", "omp/19.4.0")
        self.assertTrue(mount.read_only, "OMP 19 unpacks into natives/<version>/embedded-<hex>/ and that is still shared")
        addon = mount.source / "19.4.0" / self.EMBEDDED / "pi_natives.linux-x64-modern.node"
        self.assertEqual(0o444, stat.S_IMODE(addon.stat().st_mode))
        self.assertEqual(0o555, stat.S_IMODE(addon.parent.stat().st_mode))
        record = json.loads((mount.source.parent / "COMPLETE.json").read_text(encoding="utf-8"))
        self.assertEqual([f"{self.EMBEDDED}/pi_natives.linux-x64-modern.node"], list(record["files"]))
        second = self.cache(runner=self.runner(produce=False)).mount_for("runner-19b", "omp/19.4.0")
        self.assertEqual(mount, second, "the record of a sub-folder addon is accepted on reuse")

    def test_the_omp_18_layout_with_the_addon_directly_in_the_version_folder_is_still_shared(self) -> None:
        mount = self.cache().mount_for("runner-18", self.VERSION)
        self.assertTrue(mount.read_only)
        record = json.loads((mount.source.parent / "COMPLETE.json").read_text(encoding="utf-8"))
        self.assertEqual(["pi_natives.linux-x64-modern.node"], list(record["files"]))
        self.assertEqual(mount, self.cache(runner=self.runner(produce=False)).mount_for("runner-18b", self.VERSION))

    def test_a_symlinked_sub_folder_is_refused_and_the_runner_gets_a_private_copy(self) -> None:
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "pi_natives.linux-x64-modern.node").write_bytes(b"foreign addon" * 100)

        def linked(target: Path) -> None:
            (target / "19.4.0").mkdir()
            (target / "19.4.0" / self.EMBEDDED).symlink_to(elsewhere)

        cache = self.cache(runner=self.runner(layout=linked))
        mount = cache.mount_for("runner-link", "omp/19.4.0")
        self.assertFalse(mount.read_only, "a symlink in the extracted tree is never shared")
        self.assertEqual(self.runtime / "natives-scratch-copies" / "runner-link", mount.source)

    def test_a_symlink_beside_a_real_addon_is_refused(self) -> None:
        def mixed(target: Path) -> None:
            self.nineteen(target)
            (target / "19.4.0" / "other.node").symlink_to(target / "19.4.0" / self.EMBEDDED / "pi_natives.linux-x64-modern.node")

        self.assertFalse(self.cache(runner=self.runner(layout=mixed)).mount_for("runner-mixed", "omp/19.4.0").read_only)

    def test_a_link_deeper_in_the_tree_is_refused_and_never_sealed_through(self) -> None:
        outside = self.base / "outside.txt"
        outside.write_text("keep me writable")
        os.chmod(outside, 0o644)

        def deep(target: Path) -> None:
            self.nineteen(target)
            (target / "19.4.0" / self.EMBEDDED / "deeper").mkdir()
            (target / "19.4.0" / self.EMBEDDED / "deeper" / "escape").symlink_to(outside)

        self.assertFalse(self.cache(runner=self.runner(layout=deep)).mount_for("runner-deep", "omp/19.4.0").read_only)
        self.assertEqual(0o644, stat.S_IMODE(outside.stat().st_mode), "sealing never follows a link out of the cache")

    def test_a_record_naming_a_path_outside_the_version_folder_is_refused(self) -> None:
        mount = self.cache(runner=self.runner(layout=self.nineteen)).mount_for("runner-19", "omp/19.4.0")
        record_path = mount.source.parent / "COMPLETE.json"
        good = json.loads(record_path.read_text(encoding="utf-8"))
        entry = next(iter(good["files"].values()))
        for name in ("../19.4.0/" + f"{self.EMBEDDED}/pi_natives.linux-x64-modern.node", f"{self.EMBEDDED}/../{self.EMBEDDED}/pi_natives.linux-x64-modern.node",
                     "/etc/passwd", f"a/b/{self.EMBEDDED}.node"):
            with self.subTest(name=name):
                record_path.write_text(json.dumps(dict(good, files={name: entry})), encoding="utf-8")
                fallback = self.cache(runner=self.runner(produce=False)).mount_for("runner-dotdot", "omp/19.4.0")
                self.assertFalse(fallback.read_only, f"a record naming {name!r} is not trusted")

    def test_a_record_whose_embedded_addon_changed_size_is_rejected(self) -> None:
        mount = self.cache(runner=self.runner(layout=self.nineteen)).mount_for("runner-19", "omp/19.4.0")
        folder = mount.source / "19.4.0" / self.EMBEDDED
        os.chmod(folder, 0o755)
        os.chmod(folder / "pi_natives.linux-x64-modern.node", 0o644)
        (folder / "pi_natives.linux-x64-modern.node").write_bytes(b"short")
        fallback = self.cache(runner=self.runner(produce=False)).mount_for("runner-changed", "omp/19.4.0")
        self.assertFalse(fallback.read_only, "a changed embedded addon no longer matches its record")

    def cache(self, **kwargs) -> OmpNativesCache:
        return OmpNativesCache(runtime_dir=self.runtime, omp_executable=self.omp, runner=kwargs.pop("runner", self.runner()), **kwargs)

    def test_the_cache_is_prepared_once_on_disk_and_shared_read_only(self) -> None:
        cache = self.cache()
        first = cache.mount_for("runner-1", self.VERSION)
        second = self.cache().mount_for("runner-2", self.VERSION)  # a second controller object reuses the prepared cache
        self.assertEqual(1, len(self.sandboxes), "OMP extracts its natives once per build")
        self.assertEqual(first, second)
        self.assertTrue(first.read_only)
        self.assertEqual(("--ro-bind", str(first.source), NATIVES_SANDBOX_PATH), first.arguments())
        self.assertTrue(str(first.source).startswith(str(self.runtime / "omp-cache")))
        self.assertFalse(str(first.source).startswith(str(self.xdg)), "never in the memory-backed runtime directory")
        addon = first.source / "18.0.6" / "pi_natives.linux-x64-modern.node"
        self.assertEqual(0o444, stat.S_IMODE(addon.stat().st_mode))
        with self.assertRaises(PermissionError):
            addon.write_bytes(b"poisoned")
        self.assertEqual(0o555, stat.S_IMODE(first.source.stat().st_mode))

    def test_the_preparation_sandbox_has_no_network_no_worktree_and_binds_only_the_cache_writable(self) -> None:
        self.cache().mount_for("runner-1", self.VERSION)
        command = self.sandboxes[0]
        self.assertIn("--unshare-net", command)
        self.assertIn("--cap-drop", command)
        writable = [command[i + 1] for i, word in enumerate(command) if word == "--bind"]
        self.assertEqual(1, len(writable))
        self.assertIn(".staging-", writable[0])
        self.assertNotIn("/workspace", command)

    def test_a_changed_omp_build_or_a_damaged_cache_is_prepared_again(self) -> None:
        cache = self.cache()
        first = cache.mount_for("runner-1", self.VERSION)
        self.omp.write_bytes(b"a different omp build, upgraded")
        second = self.cache().mount_for("runner-2", self.VERSION)
        self.assertNotEqual(first.source, second.source)
        self.assertEqual(2, len(self.sandboxes))
        addon = second.source / "18.0.6" / "pi_natives.linux-x64-modern.node"
        os.chmod(second.source / "18.0.6", 0o755)
        addon.unlink()
        self.assertIsNone(self.cache()._record(OmpNativesCache(runtime_dir=self.runtime, omp_executable=self.omp).build_digest(), self.VERSION))

    def test_when_the_cache_cannot_be_prepared_the_runner_gets_a_private_copy_on_disk_removed_with_it(self) -> None:
        mount = self.cache(runner=self.runner(produce=False)).mount_for("runner-fallback", self.VERSION)
        self.assertFalse(mount.read_only)
        self.assertEqual(self.runtime / "natives-scratch-copies" / "runner-fallback", mount.source)
        self.assertEqual(("--bind", str(mount.source), NATIVES_SANDBOX_PATH), mount.arguments())
        directory = self.make("runner-fallback", age=3600)
        mount.prepare(directory)
        (mount.source / "18.0.6").mkdir()
        (mount.source / "18.0.6" / "addon.node").write_bytes(b"n" * 4096)
        os.chmod(mount.source / "18.0.6", 0o555)  # an extracted tree may be read-only
        self.age(directory)
        report = self.sweep()
        self.assertFalse(directory.exists())
        self.assertFalse(mount.source.exists(), "the on-disk copy goes with its runner")
        self.assertEqual(["runner-fallback"], [item["runner_id"] for item in report.removed])

    def test_a_scratch_marker_that_points_elsewhere_removes_nothing_else(self) -> None:
        directory = self.make("runner-evil")
        precious = self.base / "precious" / "runner-evil"
        precious.mkdir(parents=True)
        (precious / "keep").write_text("x")
        (directory / runner_dirs.NATIVES_SCRATCH_MARKER).write_text(str(precious))
        self.age(directory)
        self.sweep()
        self.assertFalse(directory.exists())
        self.assertTrue((precious / "keep").exists(), "only <runtime>/natives-scratch-copies/<runner id> can be removed")

    def test_a_failed_preparation_is_not_retried_on_every_dispatch(self) -> None:
        cache = self.cache(runner=self.runner(produce=False))
        cache.mount_for("runner-1", self.VERSION)
        cache.mount_for("runner-2", self.VERSION)
        self.assertEqual(1, len(self.sandboxes))

    def test_the_launch_mounts_the_natives_inside_the_state_directory_and_keeps_network_isolation(self) -> None:
        worktree = self.base / "worktree"
        (worktree / "src").mkdir(parents=True)
        mount = NativesMount(self.base / "cache" / "natives", True)
        launch = OMPACPLaunch.build(
            omp_executable=self.omp, worktree=worktree, configuration_root=self.base, state_dir=self.base / "state", model_identity="m",
            runtime_limit=60, read_scope=("src/**",), workspace_view=self.base / "views" / "v", inference_url="http://127.0.0.1:8001/v1", forwarder_socket=self.base / "inf.sock",
            natives_mount=mount, bwrap=sys.executable)
        arguments = launch.arguments
        self.assertIn("--unshare-net", arguments)
        state = arguments.index("/state")
        self.assertEqual(("--ro-bind", str(mount.source), NATIVES_SANDBOX_PATH), arguments[state + 1:state + 4], "mounted after the state directory")
        self.assertEqual("/state", launch.environment["HOME"])

    def test_without_a_mount_the_launch_is_unchanged(self) -> None:
        worktree = self.base / "worktree"
        (worktree / "src").mkdir(parents=True)
        build = dict(omp_executable=self.omp, worktree=worktree, configuration_root=self.base, state_dir=self.base / "state", model_identity="m",
                     runtime_limit=60, read_scope=("src/**",), workspace_view=self.base / "views" / "v", inference_url="http://127.0.0.1:8001/v1", forwarder_socket=self.base / "inf.sock", bwrap=sys.executable)
        self.assertNotIn(NATIVES_SANDBOX_PATH, OMPACPLaunch.build(**build).arguments)


class ControllerHookTests(IntentWorld):
    """The sweep runs at recover (controller start), before each dispatch's runner directory, and on the maintenance cadence."""

    def setUp(self) -> None:
        super().setUp()
        self.xdg = private_runtime(self)
        self.made: list[Path] = []
        self.addCleanup(lambda: [__import__("shutil").rmtree(path, ignore_errors=True) for path in self.made])

    def leftover(self, name: str, root: str | None = None) -> Path:
        directory = runner_dirs.runner_directory(root or str(self.controller.settings.root), name)
        directory.mkdir(mode=0o700)
        self.made.append(directory)
        (directory / "token").write_bytes(b"t" * 32)
        old = time.time() - 3600
        os.utime(directory, (old, old))
        return directory

    def test_recover_removes_leftovers_of_every_namespace_and_reports_them(self) -> None:
        mine = self.leftover("runner-recover-mine")
        throwaway = self.leftover("runner-recover-throwaway", root=str(Path(self.temp.name) / "qualification-work" / "root"))
        result = self.controller.recover()
        self.assertFalse(mine.exists() or throwaway.exists())
        self.assertEqual(2, result["runner_directories"]["removed_count"])

    def test_a_dispatch_creating_a_runner_first_removes_leftovers(self) -> None:
        leftover = self.leftover("runner-before-dispatch")
        path = self.controller._acp_runner_directory("runner-new")
        self.assertFalse(leftover.exists())
        self.assertEqual("runner-new", path.name)

    def test_the_maintenance_reap_also_removes_this_controllers_leftovers(self) -> None:
        leftover = self.leftover("runner-maintenance")
        other = self.leftover("runner-elsewhere", root=str(Path(self.temp.name) / "another-controller"))
        removed = self.controller.reap_acp_runner_directories(force=True)
        self.assertIn("runner-maintenance", removed)
        self.assertFalse(leftover.exists())
        self.assertTrue(other.exists(), "the maintenance cadence only touches this controller's own namespace")

    def view(self, name: str, *, age: float = 0.0) -> Path:
        worktree = Path(self.temp.name) / "view-source"
        (worktree / "src").mkdir(parents=True, exist_ok=True)
        (worktree / "src" / "a.py").write_text("a\n")
        view = WorkspaceView.create(view_directory(self.controller.settings.runtime_dir, name), worktree=worktree, read_scope=("src/**",)).root
        if age:
            old = time.time() - age
            os.utime(view, (old, old))
        return view

    def test_a_swept_leftover_runner_takes_its_workspace_view_with_it_and_never_the_worktree(self) -> None:
        leftover = self.leftover("runner-with-view")
        view = self.view("runner-with-view")
        worktree_file = Path(self.temp.name) / "view-source" / "src" / "a.py"
        self.controller.reap_acp_runner_directories(force=True)
        self.assertFalse(leftover.exists())
        self.assertFalse(view.exists())
        self.assertEqual("a\n", worktree_file.read_text())

    def test_a_view_with_no_recorded_run_is_removed_only_once_it_is_a_day_old(self) -> None:
        young, old = self.view("runner-young", age=60), self.view("runner-old", age=2 * 86400)
        removed = self.controller.reap_acp_runner_directories(force=True)
        self.assertIn("runner-old", removed)
        self.assertFalse(old.exists())
        self.assertTrue(young.exists())

    def test_a_sweep_fault_never_stops_a_dispatch(self) -> None:
        with patch("forgecommand.acp_runtime_controller.sweep_runner_directories", side_effect=RuntimeError("boom")):
            path = self.controller._acp_runner_directory("runner-still-created")
        self.assertEqual("runner-still-created", path.name)

    def test_the_natives_mount_for_a_dispatch_comes_from_disk_not_the_runtime_directory(self) -> None:
        mount = self.controller._acp_natives_mount("runner-natives", "omp/18.0.6")  # the suite's runner prepares nothing: private copy
        runtime = Path(self.controller.settings.runtime_dir)
        self.assertTrue(str(mount.source).startswith(str(runtime)))
        self.assertFalse(str(mount.source).startswith(str(self.xdg)))
        shared = self.controller._acp_natives_mount("runner-natives-2", "omp/18.0.6")
        self.assertEqual(runtime / "natives-scratch-copies" / "runner-natives-2", shared.source)

    def test_a_throwaway_root_shares_the_live_roots_cache(self) -> None:
        self.controller.natives_cache_root = Path(self.temp.name) / "live-runtime" / "omp-cache"
        self.controller._acp_natives_mount("runner-shared", "omp/18.0.6")
        self.assertEqual(self.controller.natives_cache_root, self.controller._natives_cache.cache_root)


class DoctorTests(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        private_runtime(self)
        self.made: list[Path] = []
        self.addCleanup(lambda: [__import__("shutil").rmtree(path, ignore_errors=True) for path in self.made])

    def runner_check(self) -> dict:
        report = doctor.run_doctor_read_only(self.root)
        return next(check for check in report["checks"] if check["check_id"] == "runtime.runner_directories")

    def leftovers(self, count: int, size: int = 100) -> None:
        for number in range(count):
            directory = runner_dirs.runner_directory(str(self.controller.settings.root), f"runner-d{number}")
            directory.mkdir(mode=0o700)
            (directory / "blob").write_bytes(b"x" * size)
            old = time.time() - 3600
            os.utime(directory, (old, old))
            self.made.append(directory)

    def test_a_small_footprint_is_healthy_and_reported(self) -> None:
        self.leftovers(3)
        check = self.runner_check()
        self.assertEqual("HEALTHY", check["status"])
        self.assertEqual(3, check["evidence"]["directory_count"])
        self.assertEqual(3, check["evidence"]["no_live_runner_count"])
        self.assertGreaterEqual(check["evidence"]["bytes"], 300)

    def test_more_than_the_leftover_limit_is_degraded_with_the_exact_cleanup_step(self) -> None:
        self.leftovers(runner_cleanup.DOCTOR_LEFTOVER_LIMIT + 1)
        check = self.runner_check()
        self.assertEqual("DEGRADED", check["status"])
        self.assertIn("more than 20 leftovers", check["reason"])
        self.assertIn("forgecommand runners clean", check["remediation"])
        self.assertIn("forgecommand recover", check["remediation"])

    def test_more_than_the_size_limit_is_degraded(self) -> None:
        self.leftovers(2, size=5000)
        with patch.object(runner_cleanup, "DOCTOR_BYTES_LIMIT", 4096):
            check = self.runner_check()
        self.assertEqual("DEGRADED", check["status"])
        self.assertIn("GiB", check["reason"])  # the wording names the limit in GiB
        self.assertGreater(check["evidence"]["bytes"], 4096)

    def foreign_leftovers(self, count: int, *, database_exists: bool = False) -> None:
        for number in range(count):
            directory = runner_dirs.runner_directory(str(Path(self.temp.name) / "another-controller"), f"runner-f{number}")
            directory.mkdir(mode=0o700)
            elsewhere = Path(self.temp.name) / "gone" / "controller.sqlite3"
            if database_exists:
                elsewhere.parent.mkdir(exist_ok=True)
                elsewhere.write_bytes(b"")
            (directory / "supervisor.json").write_text(json.dumps({"runner_id": directory.name, "database": str(elsewhere)}))
            (directory / "blob").write_bytes(b"x" * 100)
            old = time.time() - 3600
            os.utime(directory, (old, old))
            self.made.append(directory)

    def test_another_controllers_directories_never_change_health(self) -> None:
        self.foreign_leftovers(25)
        check = self.runner_check()
        self.assertEqual("HEALTHY", check["status"])
        self.assertEqual(0, check["evidence"]["directory_count"])
        self.assertEqual(0, check["evidence"]["no_live_runner_count"])
        self.assertEqual(25, check["evidence"]["other_controller_count"])
        self.assertNotIn("other ForgeCommand controllers", check["reason"])      # the count stays in the evidence; the summary line is only about this controller's own folders
        self.assertIsNone(check["remediation"])

    def test_only_this_controllers_directories_make_it_degraded(self) -> None:
        self.foreign_leftovers(25)
        self.leftovers(runner_cleanup.DOCTOR_LEFTOVER_LIMIT + 1)
        check = self.runner_check()
        self.assertEqual("DEGRADED", check["status"])
        self.assertEqual(runner_cleanup.DOCTOR_LEFTOVER_LIMIT + 1, check["evidence"]["directory_count"])
        self.assertIn("21 worker runner directories", check["reason"])

    def test_a_live_runner_does_not_count_as_a_leftover(self) -> None:
        directory = runner_dirs.runner_directory(str(self.controller.settings.root), "runner-working")
        directory.mkdir(mode=0o700)
        self.made.append(directory)
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", str(directory)])
        self.addCleanup(lambda: (child.kill(), child.wait()))
        time.sleep(0.2)
        evidence = self.runner_check()["evidence"]
        self.assertEqual(1, evidence["live_count"])
        self.assertEqual(0, evidence["no_live_runner_count"])


class CleanCommandTests(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        private_runtime(self)
        self.made: list[Path] = []
        self.addCleanup(lambda: [__import__("shutil").rmtree(path, ignore_errors=True) for path in self.made])

    def leftover(self, name: str) -> Path:
        directory = runner_dirs.runner_directory(str(self.controller.settings.root), name)
        directory.mkdir(mode=0o700)
        (directory / "token").write_bytes(b"t" * 32)
        old = time.time() - 3600
        os.utime(directory, (old, old))
        self.made.append(directory)
        return directory

    def clean(self, *arguments: str, plain: bool = True) -> tuple[int, str]:
        environment = {key: value for key, value in os.environ.items() if key != "FORGECOMMAND_OUTPUT"} if plain else dict(os.environ)
        buffer = io.StringIO()
        with patch.dict(os.environ, environment, clear=True), redirect_stdout(buffer):
            status = cli.main(["--root", str(self.root), "runners", "clean", *arguments])
        return status, buffer.getvalue()

    def test_clean_removes_dead_runner_directories_and_says_what_it_did_in_plain_words(self) -> None:
        dead = self.leftover("runner-gone")
        status, text = self.clean()
        self.assertEqual(0, status)
        self.assertFalse(dead.exists())
        self.assertIn("Worker runner directories: removed 1", text)
        self.assertIn("runner-gone", text)
        self.assertIn("Nothing needs your attention.", text)

    def test_dry_run_preview_changes_nothing_and_points_at_the_real_command(self) -> None:
        dead = self.leftover("runner-gone")
        status, text = self.clean("--dry-run")
        self.assertEqual(0, status)
        self.assertTrue(dead.exists())
        self.assertIn("would remove 1", text)
        self.assertIn("forgecommand runners clean", text)

    def test_clean_explains_what_it_kept_and_why(self) -> None:
        self.leftover("runner-gone")
        loose = self.leftover("runner-loose")
        os.chmod(loose, 0o755)
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", str(self.leftover("runner-busy"))])
        self.addCleanup(lambda: (child.kill(), child.wait()))
        time.sleep(0.2)
        status, text = self.clean()
        self.assertEqual(0, status)
        self.assertIn("kept: runner-busy (live)", text)
        self.assertIn("kept: runner-loose (unknown)", text)
        self.assertIn("looser than 0700", text)
        self.assertIn("What to do next:", text)
        self.assertTrue(loose.exists())

    def test_json_output_carries_the_same_facts(self) -> None:
        self.leftover("runner-gone")
        status, text = self.clean(plain=False)
        body = json.loads(text)
        self.assertEqual((0, 1, False), (status, body["removed_count"], body["dry_run"]))
        self.assertEqual("runner-gone", body["removed"][0]["runner_id"])

    def test_clean_with_nothing_to_do_says_so(self) -> None:
        status, text = self.clean()
        self.assertEqual(0, status)
        self.assertIn("No worker runner directories were found", text)

    def foreign(self, name: str, *, database_exists: bool) -> Path:
        directory = runner_dirs.runner_directory(str(Path(self.temp.name) / "another-controller"), name)
        directory.mkdir(mode=0o700)
        elsewhere = Path(self.temp.name) / f"elsewhere-{name}" / "controller.sqlite3"
        if database_exists:
            elsewhere.parent.mkdir()
            elsewhere.write_bytes(b"")
        (directory / "supervisor.json").write_text(json.dumps({"runner_id": name, "database": str(elsewhere)}))
        (directory / "blob").write_bytes(b"x" * 300)
        old = time.time() - 3600
        os.utime(directory, (old, old))
        self.made.append(directory)
        return directory

    def test_clean_lists_another_controllers_directories_apart_and_keeps_them(self) -> None:
        gone = self.foreign("runner-foreign-gone", database_exists=False)
        present = self.foreign("runner-foreign-present", database_exists=True)
        status, text = self.clean()
        self.assertEqual(0, status)
        self.assertTrue(gone.exists() and present.exists())
        self.assertIn("Nothing of this controller's was left to clean.", text)
        self.assertIn("not ours: runner-foreign-gone", text)
        self.assertIn("no longer exists", text)
        self.assertIn("is elsewhere", text)
        self.assertIn("2 directories belong to another ForgeCommand controller", text)
        self.assertIn("delete them yourself", text)
        self.assertNotIn("unknown", text.lower())
        self.assertNotIn("could not be proved gone", text)
        self.assertNotIn("No worker runner directories were found", text)

    def test_clean_removes_its_own_and_still_reports_the_others(self) -> None:
        mine = self.leftover("runner-gone")
        other = self.foreign("runner-foreign", database_exists=False)
        status, text = self.clean()
        self.assertEqual(0, status)
        self.assertFalse(mine.exists())
        self.assertTrue(other.exists())
        self.assertIn("Worker runner directories: removed 1", text)
        self.assertNotIn("Nothing of this controller's", text)
        self.assertIn("1 directory belongs to another ForgeCommand controller", text)

    def test_json_stays_compatible_and_gains_the_other_controllers_list(self) -> None:
        self.leftover("runner-gone")
        self.foreign("runner-foreign", database_exists=False)
        status, text = self.clean(plain=False)
        body = json.loads(text)
        self.assertEqual((0, 1, 0, False), (status, body["removed_count"], body["kept_count"], body["dry_run"]))
        for key in ("removed", "kept", "bytes_freed", "evidence_preserved_for", "problems", "next"):
            self.assertIn(key, body)
        self.assertEqual(1, body["other_controllers_count"])
        item = body["other_controllers"][0]
        self.assertEqual("runner-foreign", item["runner_id"])
        self.assertFalse(item["database_exists"])
        self.assertTrue(item["path"] and item["database"])
        self.assertGreaterEqual(item["bytes"], 300)

    def test_clean_needs_no_controller_lock(self) -> None:
        self.assertNotEqual("runners", cli._exclusive_command_name(cli.build_parser().parse_args(["runners", "clean"])))


if __name__ == "__main__":
    unittest.main()
