"""FR-16: private, verified, bounded, and cleaned ACP runner directories."""
from __future__ import annotations

import fcntl
import json
import os
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import retention, runner_dirs
from forgecommand.config import Settings
from forgecommand.errors import ConductorError
from tests.intent_world import IntentWorld
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

RUNNER = "runner-attempt-t1"


class RunnerDirectoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.xdg = self.base / "xdg"
        self.xdg.mkdir(mode=0o700)
        self.tmp = self.base / "tmp"
        self.tmp.mkdir(mode=0o755)
        self.root = "/home/example/controller-root"

    def make(self, runner: str = RUNNER, environ: dict[str, str] | None = None) -> Path:
        return runner_dirs.runner_directory(self.root, runner, environ={"XDG_RUNTIME_DIR": str(self.xdg)} if environ is None else environ, tmp_dir=self.tmp)

    def test_directories_are_created_private_under_the_runtime_directory_and_fit_a_socket_address(self) -> None:
        path = self.make()
        self.assertEqual(self.xdg / "forgecommand" / runner_dirs.namespace_for(self.root) / RUNNER, path)
        for directory in (path.parent.parent, path.parent):
            self.assertEqual(0o700, directory.stat().st_mode & 0o777)
        self.assertFalse(path.exists(), "only the verified base exists; the runner creates its own directory")
        self.assertTrue(runner_dirs.socket_path_fits(path))
        self.assertEqual(path, self.make(), "creating the same base twice is idempotent")

    def test_an_unusable_or_missing_runtime_directory_falls_back_to_a_private_per_user_tmp_directory(self) -> None:
        loose = self.base / "loose-xdg"
        loose.mkdir(mode=0o755)
        os.chmod(loose, 0o755)
        for environ in ({"XDG_RUNTIME_DIR": str(loose)}, {}, {"XDG_RUNTIME_DIR": "relative/path"}, {"XDG_RUNTIME_DIR": str(self.base / "absent")}):
            with self.subTest(environ=environ):
                path = self.make(environ=environ)
                self.assertEqual(self.tmp, path.parent.parent)
                self.assertEqual(f"forgecommand-acp-{os.geteuid()}-{runner_dirs.namespace_for(self.root)}", path.parent.name)
                self.assertEqual(0o700, path.parent.stat().st_mode & 0o777)
        self.assertFalse((loose / "forgecommand").exists(), "an untrusted runtime directory is never written to")

    def test_a_too_long_runtime_directory_falls_back_and_a_too_long_everything_is_refused_plainly(self) -> None:
        long_xdg = self.base / ("x" * 60)
        long_xdg.mkdir(mode=0o700)
        path = self.make(environ={"XDG_RUNTIME_DIR": str(long_xdg)})
        self.assertEqual(self.tmp, path.parent.parent)
        self.assertTrue(runner_dirs.socket_path_fits(path))
        deep_tmp = self.base / ("t" * 80)
        deep_tmp.mkdir()
        with self.assertRaisesRegex(ConductorError, "No private directory short enough"):
            runner_dirs.runner_directory(self.root, RUNNER, environ={"XDG_RUNTIME_DIR": str(long_xdg)}, tmp_dir=deep_tmp)
        self.assertEqual([], list(deep_tmp.iterdir()), "nothing is created when the dispatch is refused")

    def test_pre_existing_unsafe_namespace_directories_are_refused_not_adopted(self) -> None:
        namespace = runner_dirs.namespace_for(self.root)
        # group-writable
        (self.xdg / "forgecommand").mkdir(mode=0o700)
        shared = self.xdg / "forgecommand" / namespace
        shared.mkdir()
        os.chmod(shared, 0o775)
        with self.assertRaisesRegex(ConductorError, "mode 0775 instead of 0700"):
            self.make()
        os.chmod(shared, 0o700)
        # symlinked
        shared.rmdir()
        victim = self.base / "victim"
        victim.mkdir(mode=0o700)
        shared.symlink_to(victim)
        with self.assertRaisesRegex(ConductorError, "link or not a directory"):
            self.make()
        self.assertEqual([], list(victim.iterdir()), "the link target is never written to")
        shared.unlink()
        # foreign-owned (simulated: the process believes it is another user)
        shared.mkdir(mode=0o700)
        with patch.object(runner_dirs.os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(ConductorError, "owned by another user"):
                runner_dirs.check_private_directory(shared)
        # the same checks guard the /tmp fallback
        loose = self.tmp / f"forgecommand-acp-{os.geteuid()}-{namespace}"
        loose.mkdir()
        os.chmod(loose, 0o777)
        with self.assertRaisesRegex(ConductorError, "instead of 0700"):
            self.make(environ={})

    def test_a_runner_directory_is_removed_only_when_it_is_exactly_a_private_controller_directory(self) -> None:
        path = self.make()
        path.mkdir(mode=0o700)
        (path / "state").mkdir()
        (path / "token").write_bytes(b"x" * 32)
        self.assertFalse(runner_dirs.remove_runner_directory(path, "runner-other", tmp_dir=self.tmp), "the name must match the runner")
        self.assertFalse(runner_dirs.remove_runner_directory(self.base / "elsewhere" / RUNNER, RUNNER, tmp_dir=self.tmp))
        self.assertTrue(path.exists())
        self.assertTrue(runner_dirs.remove_runner_directory(path, RUNNER, tmp_dir=self.tmp))
        self.assertFalse(path.exists())
        self.assertFalse(path.parent.exists(), "an empty namespace directory is removed with its last runner")
        # a symlinked runner entry is never followed or removed
        entry = self.make()
        victim = self.base / "victim-dir"
        victim.mkdir()
        (victim / "keep").write_text("x")
        entry.symlink_to(victim)
        self.assertFalse(runner_dirs.remove_runner_directory(entry, RUNNER, tmp_dir=self.tmp))
        self.assertTrue((victim / "keep").exists())


class RunnerLifecycleWorld(IntentWorld):
    """Controller-level behaviour: dispatch location, removal after proven release, and the gc class."""

    def setUp(self) -> None:
        super().setUp()
        self.xdg = Path(self.temp.name) / "xdg"
        self.xdg.mkdir(mode=0o700)
        patcher = patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(self.xdg)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.settings = Settings.from_root(self.root)

    def make_run(self, task_id: str, *, state: str = "EXITED", pid: int | None = None) -> Path:
        runner_id = f"runner-attempt-{task_id}"
        runner_dir = runner_dirs.runner_directory(self.settings.root, runner_id)
        runner_dir.mkdir(mode=0o700)
        (runner_dir / "token").write_bytes(b"t" * 32)
        base = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip()
        with self.db.transaction() as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                "VALUES(?,?,1,?,?,?,'{}','v','p','t','DONE')", (f"attempt-{task_id}", task_id, f"dispatch-{task_id}", base, str(runner_dir / "result.json")))
            connection.execute(
                "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,pid,control_socket_path,token_digest,started_at,completed_at) "
                "VALUES(?,?,?,?,'omp-acp',1,'d',?,?,?,'t','2020-01-01T00:00:00+00:00',?)",
                (runner_id, task_id, f"attempt-{task_id}", f"dispatch-{task_id}", state, pid, str(runner_dir / "control.sock"),
                 None if state in ("PREPARED", "RUNNING") else "2020-01-01T00:00:01+00:00"))
        return runner_dir

    @staticmethod
    def dead_pid() -> int:
        process = subprocess.Popen(["true"])
        process.wait()
        return process.pid


class RunnerCleanupTests(RunnerLifecycleWorld):
    def test_dispatch_paths_use_the_private_base_not_tmp(self) -> None:
        path = self.controller._acp_runner_directory("runner-attempt-x")
        self.assertEqual(self.xdg / "forgecommand" / runner_dirs.namespace_for(self.settings.root) / "runner-attempt-x", path)
        self.assertEqual(0o700, path.parent.stat().st_mode & 0o777)

    def test_a_stopped_released_runner_directory_is_removed_and_a_live_or_unproven_one_is_kept(self) -> None:
        gone = self.make_run("T1", state="EXITED", pid=self.dead_pid())
        live = self.make_run("T2", state="EXITED", pid=os.getpid())      # the recorded process still exists: not proven stopped
        running = self.make_run("T3", state="RUNNING")                   # not terminal
        removed = self.controller.reap_acp_runner_directories(force=True)
        self.assertEqual(["runner-attempt-T1"], removed)
        self.assertFalse(gone.exists())
        self.assertTrue(live.exists() and running.exists())
        self.assertEqual([], self.controller.reap_acp_runner_directories(force=True))

    def test_a_directory_with_an_active_lease_is_kept_even_after_the_process_is_gone(self) -> None:
        kept = self.make_run("T1", state="EXITED", pid=self.dead_pid())
        with self.db.transaction() as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute(
                "INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at,last_seen) VALUES('w1','omp-acp','m','{}','FAILED','t','t')")
            connection.execute(
                "INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,worker_id,state,created_at) VALUES('wt1',?,'T1','attempt-T1','b','x','/nonexistent','w1','ACTIVE','t')", ("example/forgecommand",))
            connection.execute(
                "INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES('l1','w1','T1','attempt-T1','wt1','t','t','t','ACTIVE')")
        self.assertEqual([], self.controller.reap_acp_runner_directories(force=True))
        self.assertTrue(kept.exists())

    def test_gc_class_is_disabled_by_default_and_plans_only_stopped_aged_unlocked_directories(self) -> None:
        gone = self.make_run("T1", state="EXITED", pid=self.dead_pid())
        running = self.make_run("T2", state="RUNNING")
        young_orphan = runner_dirs.runner_directory(self.settings.root, "runner-orphan-young")
        young_orphan.mkdir(mode=0o700)
        locked = runner_dirs.runner_directory(self.settings.root, "runner-orphan-locked")
        locked.mkdir(mode=0o700)
        lock_fd = os.open(locked / "attempt.lock", os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, lock_fd)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertEqual([], retention.plan_gc(self.settings)["delete"], "every class is disabled unless the operator enables it")
        policy_path = self.root / "config" / "retention-policy.json"
        policy = json.loads(policy_path.read_text())
        policy["classes"]["runner_directories"] = {"enabled": True, "min_age_days": 1}
        policy_path.write_text(json.dumps(policy))
        self.assertEqual([], retention.plan_gc(self.settings)["delete"], "nothing is old enough yet")
        future = datetime.now(UTC) + timedelta(days=3)
        plan = retention.plan_gc(self.settings, now=future)
        self.assertEqual(sorted([str(gone), str(young_orphan)]), sorted(item["subject"] for item in plan["delete"]))
        kept = " ".join(plan["kept_reasons"])
        self.assertIn("RUNNING", kept)
        self.assertIn("attempt lock", kept)
        self.assertTrue(locked.exists() and running.exists())
        applied = retention.apply_gc(self.settings, confirm=plan["plan_digest"], now=future)
        self.assertEqual(2, applied["DELETED"])
        self.assertFalse(gone.exists() or young_orphan.exists())
        self.assertTrue(locked.exists() and running.exists())
        recorded = [json.loads(row[0]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='GC_RUNNER_DIRECTORY'")]
        self.assertEqual(2, len(recorded))
        self.assertTrue(all(item["outcome"] == "DELETED" and item["plan_digest"] == plan["plan_digest"] for item in recorded))

    def test_gc_class_is_optional_in_older_policy_files_and_still_validated_when_present(self) -> None:
        policy = retention.load_policy(self.settings)  # the shipped file predates the class
        self.assertEqual({"enabled": False, "min_age_days": 1}, policy["classes"]["runner_directories"])
        policy_path = self.root / "config" / "retention-policy.json"
        body = json.loads(policy_path.read_text())
        body["classes"]["runner_directories"] = {"enabled": True}
        policy_path.write_text(json.dumps(body))
        with self.assertRaises(ConductorError):
            retention.load_policy(self.settings)
        body["classes"]["runner_directories"] = {"enabled": False, "min_age_days": 1}
        body["classes"]["mystery"] = {"enabled": False, "min_age_days": 1}
        policy_path.write_text(json.dumps(body))
        with self.assertRaises(ConductorError):
            retention.load_policy(self.settings)


if __name__ == "__main__":
    unittest.main()
