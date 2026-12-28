"""deploy/compose/backup-schedule.sh: the container backup schedule, run against a fake ``docker``, ``systemctl`` and ``id`` on PATH that log every call."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "compose" / "backup-schedule.sh"
FAKE_DOCKER = "#!/bin/sh\nexit 0\n"
FAKE_SYSTEMCTL = r'''#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_DIR/systemctl.log"
case "$*" in
  *show-environment*) exit "${FAKE_SHOW_RC:-0}" ;;
  *list-timers*) echo "Tue 2026-11-18 03:00:00 UTC 9h left - - $FAKE_TIMER_NAME.timer $FAKE_TIMER_NAME.service" ;;
esac
exit 0
'''
FAKE_ID = "#!/bin/sh\necho \"${FAKE_UID:-1000}\"\n"


class BackupScheduleScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="fc-bsched-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name, body in (("docker", FAKE_DOCKER), ("systemctl", FAKE_SYSTEMCTL), ("id", FAKE_ID)):
            fake = self.bin / name
            fake.write_text(body)
            fake.chmod(0o755)
        self.dir = self.tmp / "fake"
        self.dir.mkdir()
        self.config = self.tmp / "config"
        self.compose_dir = (self.tmp / "compose").resolve()
        self.compose_dir.mkdir()
        self.compose = self.compose_dir / "compose.yaml"
        self.compose.write_text("name: x\n")
        self.name = "forgecommand-backup-container-" + hashlib.sha256(str(self.compose).encode()).hexdigest()[:10]
        self.units = self.config / "systemd" / "user"
        self.service = self.units / f"{self.name}.service"
        self.timer = self.units / f"{self.name}.timer"

    def run_script(self, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.tmp), "XDG_CONFIG_HOME": str(self.config), "FAKE_DIR": str(self.dir), "FAKE_TIMER_NAME": self.name}
        env.update(extra)
        return subprocess.run(["sh", str(SCRIPT), *args], cwd=self.tmp, env=env, text=True, capture_output=True, timeout=60, check=False)

    @property
    def compose_args(self) -> list[str]:
        return ["--", "-f", str(self.compose)]

    def calls(self) -> list[str]:
        path = self.dir / "systemctl.log"
        return path.read_text().splitlines() if path.exists() else []

    def digest(self, *options: str) -> str:
        result = self.run_script("plan", *options, *self.compose_args)
        self.assertEqual(0, result.returncode, result.stderr)
        found = re.search(r"^Plan digest: ([0-9a-f]{64})$", result.stdout, re.M)
        assert found is not None
        return found.group(1)

    def install(self) -> None:
        result = self.run_script("apply", "--confirm", self.digest(), *self.compose_args)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_script_is_executable_posix_sh_with_usage(self) -> None:
        self.assertTrue(SCRIPT.stat().st_mode & stat.S_IXUSR)
        self.assertEqual("#!/bin/sh", SCRIPT.read_text().splitlines()[0])
        result = self.run_script("-h")
        self.assertEqual(0, result.returncode)
        self.assertIn("backup-schedule.sh apply", result.stdout)

    def test_plan_changes_nothing_and_shows_units_retention_and_digest(self) -> None:
        result = self.run_script("plan", "--keep", "5", "--include-config", *self.compose_args)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(self.config.exists())
        self.assertEqual([], self.calls())
        out = result.stdout
        self.assertIn(f"# Written by deploy/compose/backup-schedule.sh for {self.compose}", out)
        self.assertRegex(out, rf"ExecStart=/\S*docker compose -f {re.escape(str(self.compose))} exec -T forgecommand forgecommand-entrypoint backup create --scheduled --keep 5 --include-config")
        self.assertIn("OnCalendar=*-*-* 03:00:00", out)
        self.assertIn("keeps the newest 5 scheduled backups in the state volume", out)
        self.assertIn("copying them off this machine is still yours", out)
        self.assertIn("#backup-copy", out)
        self.assertIn(self.name, out)

    def test_with_compose_file_in_env_the_unit_runs_plain_compose_in_this_folder(self) -> None:
        (self.tmp / "deploy" / "compose").mkdir(parents=True)
        base = self.tmp / "deploy" / "compose" / "compose.yaml"
        base.write_text("name: x\n")
        (self.tmp / ".env").write_text("COMPOSE_FILE=deploy/compose/compose.yaml:deploy/compose/compose.agent.yaml\n")
        result = self.run_script("plan")
        self.assertEqual(0, result.returncode, result.stderr)
        root = self.tmp.resolve()
        self.assertIn(f"WorkingDirectory={root}\n", result.stdout)
        self.assertRegex(result.stdout, r"ExecStart=/\S*docker compose exec -T forgecommand forgecommand-entrypoint backup create --scheduled --keep 7\n")
        self.assertNotIn(" -f ", result.stdout.split("--- ", 1)[1].split("ExecStart=")[1].splitlines()[0])
        self.assertIn(str(root / "deploy" / "compose" / "compose.yaml"), result.stdout)

    def test_compose_file_only_in_the_shell_environment_is_refused_in_plain_words(self) -> None:
        result = self.run_script("plan", COMPOSE_FILE="deploy/compose/compose.yaml")
        self.assertEqual(1, result.returncode)
        self.assertIn("COMPOSE_FILE is set only in this shell's environment", result.stderr)
        self.assertIn("What to do:", result.stderr)

    def test_weekly_calendar(self) -> None:
        result = self.run_script("plan", "--every", "weekly", "--at", "04:30", *self.compose_args)
        self.assertIn("OnCalendar=Mon *-*-* 04:30:00", result.stdout)
        self.assertIn("every Monday at 04:30", result.stdout)

    def test_apply_with_wrong_digest_is_refused_and_changes_nothing(self) -> None:
        result = self.run_script("apply", "--confirm", "b" * 64, *self.compose_args)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("does not match", result.stderr)
        self.assertFalse(self.config.exists())
        self.assertEqual([], self.calls())
        self.assertNotEqual(0, self.run_script("apply", *self.compose_args).returncode)

    def test_digest_changes_with_the_options(self) -> None:
        self.assertNotEqual(self.digest(), self.digest("--keep", "8"))
        self.assertEqual(self.digest("--keep", "8"), self.digest("--keep", "08"))
        result = self.run_script("apply", "--confirm", self.digest(), "--keep", "8", *self.compose_args)
        self.assertNotEqual(0, result.returncode)
        self.assertFalse(self.service.exists())

    def test_apply_writes_both_units_and_calls_systemctl_in_order(self) -> None:
        self.install()
        self.assertTrue(self.service.is_file() and self.timer.is_file())
        self.assertEqual(f"# Written by deploy/compose/backup-schedule.sh for {self.compose}", self.service.read_text().splitlines()[0])
        self.assertEqual(f"# Written by deploy/compose/backup-schedule.sh for {self.compose}", self.timer.read_text().splitlines()[0])
        calls = self.calls()
        self.assertEqual(["--user show-environment", "--user daemon-reload", f"--user enable --now {self.name}.timer"], calls)
        listed = self.run_script("list", *self.compose_args)
        self.assertIn("SCHEDULED", listed.stdout)
        self.assertIn(f"{self.name}.timer", listed.stdout)
        self.assertIn("exec -T forgecommand", listed.stdout)

    def test_apply_refuses_a_foreign_file_and_writes_nothing(self) -> None:
        digest = self.digest()
        self.units.mkdir(parents=True)
        self.timer.write_text("[Timer]\nOnCalendar=hourly\n")
        result = self.run_script("apply", "--confirm", digest, *self.compose_args)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("was not written by backup-schedule.sh", result.stderr)
        self.assertEqual("[Timer]\nOnCalendar=hourly\n", self.timer.read_text())
        self.assertFalse(self.service.exists())
        self.assertEqual([], self.calls())

    def test_remove_refuses_a_foreign_file(self) -> None:
        self.units.mkdir(parents=True)
        self.service.write_text("# mine\n")
        result = self.run_script("remove", *self.compose_args)
        self.assertNotEqual(0, result.returncode)
        self.assertTrue(self.service.exists())

    def test_remove_plans_then_needs_the_digest(self) -> None:
        self.install()
        plan = self.run_script("remove", *self.compose_args)
        self.assertEqual(0, plan.returncode, plan.stderr)
        self.assertTrue(self.service.exists() and self.timer.exists())
        wrong = self.run_script("remove", "--confirm", "c" * 64, *self.compose_args)
        self.assertNotEqual(0, wrong.returncode)
        self.assertTrue(self.service.exists())
        digest = re.search(r"^Plan digest: ([0-9a-f]{64})$", plan.stdout, re.M).group(1)  # type: ignore[union-attr]
        done = self.run_script("remove", "--confirm", digest, *self.compose_args)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertFalse(self.service.exists() or self.timer.exists())
        self.assertIn(f"--user disable --now {self.name}.timer", self.calls())

    def test_remove_works_with_only_the_timer_left(self) -> None:
        self.install()
        self.service.unlink()
        plan = self.run_script("remove", *self.compose_args)
        self.assertEqual(0, plan.returncode, plan.stderr)
        digest = re.search(r"^Plan digest: ([0-9a-f]{64})$", plan.stdout, re.M).group(1)  # type: ignore[union-attr]
        done = self.run_script("remove", "--confirm", digest, *self.compose_args)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertFalse(self.timer.exists())

    def test_remove_works_with_only_the_service_left(self) -> None:
        self.install()
        self.timer.unlink()
        before = len(self.calls())
        plan = self.run_script("remove", *self.compose_args)
        digest = re.search(r"^Plan digest: ([0-9a-f]{64})$", plan.stdout, re.M).group(1)  # type: ignore[union-attr]
        done = self.run_script("remove", "--confirm", digest, *self.compose_args)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertFalse(self.service.exists())
        self.assertNotIn("disable", " ".join(self.calls()[before:]))

    def test_bad_options_are_refused_before_anything_happens(self) -> None:
        for bad in (("--at", "25:00"), ("--at", "3:00"), ("--keep", "0"), ("--keep", "366"), ("--keep", "x"), ("--keep", "9999"), ("--every", "monthly")):
            result = self.run_script("plan", *bad, *self.compose_args)
            self.assertNotEqual(0, result.returncode, bad)
            self.assertIn("Nothing was changed", result.stderr)
        self.assertFalse(self.config.exists())
        self.assertEqual([], self.calls())

    def test_root_is_refused(self) -> None:
        for mode in ("plan", "list", "remove"):
            result = self.run_script(mode, *self.compose_args, FAKE_UID="0")
            self.assertNotEqual(0, result.returncode, mode)
            self.assertIn("will not run as root", result.stderr)
        self.assertFalse(self.config.exists())

    def test_unsafe_compose_path_is_refused(self) -> None:
        odd = self.compose_dir / "my compose.yaml"
        odd.write_text("name: x\n")
        result = self.run_script("plan", "--", "-f", str(odd))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("only letters, digits and . _ / - are used", result.stderr)

    def test_missing_systemctl_session_writes_nothing(self) -> None:
        result = self.run_script("apply", "--confirm", self.digest(), *self.compose_args, FAKE_SHOW_RC="1")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("not available", result.stderr)
        self.assertFalse(self.service.exists())

    def test_relative_default_compose_file_is_made_absolute(self) -> None:
        (self.tmp / "deploy" / "compose").mkdir(parents=True)
        (self.tmp / "deploy" / "compose" / "compose.yaml").write_text("name: x\n")
        result = self.run_script("plan")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(f"-f {(self.tmp / 'deploy' / 'compose' / 'compose.yaml').resolve()} exec", result.stdout)


if __name__ == "__main__":
    unittest.main()
