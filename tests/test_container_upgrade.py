"""deploy/compose/upgrade.sh: the guided container upgrade, run against a fake ``docker`` on PATH that logs every call; and the container-mode refusal text."""
from __future__ import annotations

import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "compose" / "upgrade.sh"
PLAN_DIGEST = "c" * 64
FAKE_DOCKER = r'''#!/bin/sh
# Fake docker: logs argv (one line per call) and answers from FAKE_* settings.
printf '%s\n' "$*" | tr '\n' ' ' | sed 's/ *$//' >> "$FAKE_DIR/log"; echo >> "$FAKE_DIR/log"
case "$1" in
  compose)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        ps) [ "${FAKE_NO_CONTAINER:-0}" = 1 ] || echo cid123; exit 0 ;;
        up) exit "${FAKE_UP_RC:-0}" ;;
        stop) exit "${FAKE_STOP_RC:-0}" ;;
        exec)
          case "$*" in
            *"backup create"*) echo "Backup written to: /var/lib/forgecommand/.runtime/backups/forgecommand-backup-20260101T000000Z"; exit "${FAKE_BACKUP_RC:-0}" ;;
            *pause*) exit "${FAKE_PAUSE_RC:-0}" ;;
            *drain*) exit 0 ;;
          esac
          exit 0 ;;
      esac
      shift
    done
    exit 0 ;;
  inspect)
    case "$*" in
      *Mounts*) echo forgecommand_forgecommand-state ;;
      *Config.Image*) echo "example.test/forgecommand:1" ;;
      *State.Status*) echo "${FAKE_STATE:-running}" ;;
      *Health*) echo healthy ;;
      *Labels*) echo forgecommand ;;
    esac
    exit 0 ;;
  image)
    [ "${FAKE_NO_IMAGE:-0}" = 1 ] && exit 1
    echo sha256:feed; exit 0 ;;
  volume) exit 0 ;;
  run)
    case "$*" in
      *"upgrade plan"*)
        printf '{\n  "status": "%s",\n  "current_schema": 86,\n  "target_schema": 90,\n  "pending_migrations": [{"version": 87, "script": "087.sql", "atomic": true}],\n  "non_atomic_steps": [],\n  "plan_digest": "%s",\n  "paused": false,\n  "workers_drain": false\n}\n' "${FAKE_STATUS:-UPGRADE_REQUIRED}" "$PLAN_DIGEST" ;;
      *"upgrade apply"*) echo "upgrade apply output"; exit "${FAKE_APPLY_RC:-0}" ;;
    esac ;;
esac
exit 0
'''


class UpgradeScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="fc-upgrade-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        fake = self.bin / "docker"
        fake.write_text(FAKE_DOCKER)
        fake.chmod(0o755)
        self.dir = self.tmp / "fake"
        self.dir.mkdir()
        self.compose_dir = self.tmp / "compose"
        self.compose_dir.mkdir()
        (self.compose_dir / "compose.yaml").write_text("name: x\n")

    def run_script(self, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.tmp), "FAKE_DIR": str(self.dir), "PLAN_DIGEST": PLAN_DIGEST, "UPGRADE_HEALTH_WAIT": "3"}
        env.update(extra)
        return subprocess.run(["sh", str(SCRIPT), *args], cwd=self.tmp, env=env, text=True, capture_output=True, timeout=60, check=False)

    @property
    def compose_args(self) -> list[str]:
        return ["--", "-f", str(self.compose_dir / "compose.yaml")]

    def log(self) -> str:
        path = self.dir / "log"
        return path.read_text() if path.exists() else ""

    def digest(self) -> str:
        """The apply digest, read from what plan prints."""
        result = self.run_script("plan", "--image", "example.test/forgecommand:2", *self.compose_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        for token in result.stdout.split():
            if len(token) == 64 and all(c in "0123456789abcdef" for c in token) and token != PLAN_DIGEST:
                return token
        self.fail(result.stdout)

    def assert_three_parts(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Why it matters:", result.stderr)
        self.assertIn("What to do:", result.stderr)

    def test_script_is_executable_posix_sh_with_usage(self) -> None:
        self.assertTrue(SCRIPT.stat().st_mode & stat.S_IXUSR or SCRIPT.read_text().startswith("#!/bin/sh"))
        self.assertTrue(SCRIPT.read_text().startswith("#!/bin/sh"))
        result = self.run_script("-h")
        self.assertEqual(result.returncode, 0)
        for word in ("plan", "apply", "--confirm", "--force-quiesce", "--image"):
            self.assertIn(word, result.stdout)
        self.assertEqual(self.run_script().returncode, 2)

    def test_argument_refusals_change_nothing(self) -> None:
        for args in (["bogus"], ["plan"], ["plan", "--image"], ["plan", "--image", "a b"], ["plan", "--image", "x$y"],
                     ["plan", "--image", "example.test/f:2", "--confirm", PLAN_DIGEST], ["plan", "--image", "example.test/f:2", "--nope"],
                     ["apply", "--image", "example.test/f:2", "--source-volume", "bad/name"]):
            result = self.run_script(*args)
            self.assertNotEqual(result.returncode, 0, args)
        self.assertEqual(self.log(), "")
        self.assert_three_parts(self.run_script("plan"))

    def test_no_container_and_missing_image_are_refused(self) -> None:
        result = self.run_script("plan", "--image", "example.test/f:2", *self.compose_args, FAKE_NO_CONTAINER="1")
        self.assert_three_parts(result)
        self.assertIn("no forgecommand container", result.stderr)
        result = self.run_script("plan", "--image", "example.test/f:2", *self.compose_args, FAKE_NO_IMAGE="1")
        self.assert_three_parts(result)
        self.assertIn("is not on this host", result.stderr)

    def test_plan_is_read_only_and_names_the_apply_command(self) -> None:
        result = self.run_script("plan", "--image", "example.test/forgecommand:2", *self.compose_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("current 86 -> target 90", result.stdout)
        self.assertIn("apply --image example.test/forgecommand:2 --source-volume forgecommand_forgecommand-state --confirm ", result.stdout)
        self.assertIn(":ro", self.log())
        for forbidden in (" stop forgecommand", " up -d", "backup create", "pause", "upgrade apply", "forgecommand:rw"):
            self.assertNotIn(forbidden, self.log())
        stopped = self.run_script("plan", "--image", "example.test/forgecommand:2", *self.compose_args, FAKE_STATE="restarting")
        self.assertIn("NOT running", stopped.stdout)
        self.assertIn("--force-quiesce", stopped.stdout)

    def test_digest_covers_image_and_a_bad_digest_changes_nothing(self) -> None:
        good = self.digest()
        other = self.run_script("plan", "--image", "example.test/forgecommand:3", *self.compose_args)
        self.assertNotIn(good, other.stdout)
        (self.dir / "log").unlink()
        for bad in ("short", "b" * 64):
            result = self.run_script("apply", "--image", "example.test/forgecommand:2", "--confirm", bad, *self.compose_args)
            self.assert_three_parts(result)
        self.assertNotIn(" stop", self.log())
        self.assertNotIn("upgrade apply", self.log())
        self.assertFalse((self.compose_dir / ".env").exists())

    def test_backup_failure_on_the_running_controller_refuses_before_anything_is_stopped(self) -> None:
        digest = self.digest()
        result = self.run_script("apply", "--image", "example.test/forgecommand:2", "--confirm", digest, *self.compose_args, FAKE_BACKUP_RC="1")
        self.assert_three_parts(result)
        self.assertIn("backup on the running controller failed", result.stderr)
        log = self.log()
        self.assertIn("backup create", log)
        self.assertNotIn(" stop forgecommand", log)
        self.assertNotIn("upgrade apply", log)
        self.assertFalse((self.compose_dir / ".env").exists())

    def test_stopped_controller_needs_force_quiesce(self) -> None:
        digest = self.digest()
        result = self.run_script("apply", "--image", "example.test/forgecommand:2", "--confirm", digest, *self.compose_args, FAKE_STATE="restarting")
        self.assert_three_parts(result)
        self.assertIn("--force-quiesce", result.stderr)
        self.assertNotIn(" stop forgecommand", self.log())
        self.assertNotIn("backup create", self.log())

    def test_failed_migration_does_not_start_the_new_image(self) -> None:
        digest = self.digest()
        result = self.run_script("apply", "--image", "example.test/forgecommand:2", "--confirm", digest, *self.compose_args, FAKE_APPLY_RC="1")
        self.assert_three_parts(result)
        self.assertIn("NOT started", result.stderr)
        self.assertIn("forgecommand-backup-20260101T000000Z", result.stderr)
        log = self.log()
        self.assertIn(" stop forgecommand", log)
        self.assertNotIn(" up -d", log)
        self.assertFalse((self.compose_dir / ".env").exists())

    def test_successful_apply_orders_the_steps_and_records_the_image(self) -> None:
        digest = self.digest()
        (self.dir / "log").unlink()
        result = self.run_script("apply", "--image", "example.test/forgecommand:2", "--confirm", digest, *self.compose_args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = self.log().splitlines()

        def at(needle: str) -> int:
            return next(i for i, line in enumerate(lines) if needle in line)

        self.assertLess(at("pause"), at("backup create"))
        self.assertLess(at("backup create"), at(" stop forgecommand"))
        self.assertLess(at(" stop forgecommand"), at("upgrade apply"))
        self.assertLess(at("upgrade apply"), at(" up -d"))
        self.assertIn(f"--confirm {PLAN_DIGEST}", lines[at("upgrade apply")])
        self.assertNotIn("--force-quiesce", lines[at("upgrade apply")])
        self.assertIn("FORGECOMMAND_IMAGE=example.test/forgecommand:2", (self.compose_dir / ".env").read_text())
        self.assertIn("resume", result.stdout)
        self.assertIn("workers resume", result.stdout)

    def test_same_schema_only_switches_the_image(self) -> None:
        digest = self.digest_for_status("UP_TO_DATE")
        result = self.run_script("apply", "--image", "example.test/forgecommand:2", "--confirm", digest, *self.compose_args, FAKE_STATUS="UP_TO_DATE")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        log = self.log()
        self.assertNotIn("backup create", log)
        self.assertNotIn("upgrade apply", log)
        self.assertIn(" up -d", log)

    def digest_for_status(self, status: str) -> str:
        result = self.run_script("plan", "--image", "example.test/forgecommand:2", *self.compose_args, FAKE_STATUS=status)
        return next(t for t in result.stdout.split() if len(t) == 64 and t != PLAN_DIGEST and all(c in "0123456789abcdef" for c in t))


class ContainerRefusalMessageTests(unittest.TestCase):
    def behind_database(self, root: Path) -> Database:
        path = root / "controller.sqlite3"
        with sqlite3.connect(path) as connection:
            connection.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION - 1}")
        return Database(path)

    def test_container_mode_names_the_host_upgrade_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"FORGECOMMAND_CONTAINER": "1"}):
            with self.assertRaises(ConfigurationError) as caught:
                self.behind_database(Path(tmp)).migrate(explicit_upgrade=True)
        message = str(caught.exception)
        self.assertIn("deploy/compose/upgrade.sh plan --image IMAGE", message)
        self.assertNotIn("forgecommand upgrade apply", message)

    def test_non_container_text_is_kept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"FORGECOMMAND_CONTAINER": ""}):
            with self.assertRaises(ConfigurationError) as caught:
                self.behind_database(Path(tmp)).migrate(explicit_upgrade=True)
        self.assertIn("Run `forgecommand upgrade plan`", str(caught.exception))
        self.assertNotIn("upgrade.sh", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
