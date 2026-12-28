"""FC-BACKUP-SCHEDULE a: scheduled backups with a systemd user timer (fake runner, temporary HOME; no real service manager)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from forgecommand import backup_schedule as bs
from forgecommand import backups, cli
from forgecommand.errors import ConfigurationError, ConfirmationRequired
from forgecommand.worker.user_unit import UnitTarget
from tests import fast_fixtures
from tests.intent_world import IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Fake:
    def __init__(self, fail: tuple[str, ...] = (), unavailable: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.fail, self.unavailable = fail, unavailable

    def __call__(self, argv: list[str], capture: bool) -> tuple[int, str]:
        self.calls.append(argv)
        if self.unavailable:
            return 1, "Failed to connect to bus: No medium found"
        if any(word in argv for word in self.fail):
            return 1, "boom"
        return 0, ""


class ScheduleWorld(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir()
        self.program = Path(self.temp.name) / "bin" / "forgecommand"
        self.program.parent.mkdir()
        self.program.write_text("#!/bin/sh\n")
        self.runner = Fake()
        self.target = self.make_target(self.runner)

    def make_target(self, runner: Fake, uid: int = 1000, env: dict[str, str] | None = None) -> UnitTarget:
        return UnitTarget(home=lambda: self.home, env=env if env is not None else {}, uid=lambda: uid, executable=lambda: self.program, run=runner)

    def plan(self, **kw):
        return bs.plan_schedule(self.root, target=self.target, **kw)


class PruneTests(IntentWorld):
    def settings(self):
        from forgecommand.config import Settings
        return Settings.from_root(self.root)

    def make(self, kind: str, dest: Path):
        return backups.create_backup(self.settings(), dest_dir=dest, kind=kind)

    def test_keeps_newest_and_never_touches_manual_pre_upgrade_or_unverifiable(self) -> None:
        dest = Path(self.temp.name) / "out"
        made = [self.make("SCHEDULED", dest) for _ in range(3)]
        manual, pre = self.make("MANUAL", dest), self.make("PRE_UPGRADE", dest)
        broken = Path(made[0]["backup"]).with_name("forgecommand-backup_2000-01-01_00-00-00")
        shutil.copytree(made[0]["backup"], broken)
        (broken / backups.DATABASE_NAME).write_bytes(b"damaged")
        newest = self.make("SCHEDULED", dest)
        result = backups.prune_scheduled(dest, 2, just_written=newest["backup"])
        removed = {Path(item["backup"]).name for item in result["removed"]}
        self.assertEqual({made[0]["name"], made[1]["name"]}, removed)
        for item in (manual, pre, newest, made[2]):
            self.assertTrue(Path(item["backup"]).is_dir(), item["name"])
        self.assertTrue(broken.is_dir())
        self.assertFalse(Path(made[0]["backup"]).exists())
        reasons = {Path(item["backup"]).name: item["why"] for item in result["kept"]}
        self.assertIn("never removed", reasons[manual["name"]])
        self.assertIn("only copy", reasons[broken.name])

    def test_link_is_never_followed_and_keep_is_bounded(self) -> None:
        dest = Path(self.temp.name) / "out"
        first, second = self.make("SCHEDULED", dest), self.make("SCHEDULED", dest)
        elsewhere = Path(self.temp.name) / "elsewhere"
        shutil.copytree(first["backup"], elsewhere)
        shutil.rmtree(first["backup"])
        os.symlink(elsewhere, first["backup"])
        backups.prune_scheduled(dest, 1, just_written=second["backup"])
        self.assertTrue(elsewhere.is_dir())
        for bad in (0, 366):
            with self.assertRaises(ConfigurationError):
                backups.prune_scheduled(dest, bad, just_written=second["backup"])

    def test_cli_keep_needs_scheduled_and_scheduled_writes_the_kind(self) -> None:
        out = Path(self.temp.name) / "o"
        def run(*arguments):
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(["--root", str(self.root), "--json", *arguments])
            return code, buffer.getvalue()
        code, text = run("backup", "create", "--keep", "2", "--dest", str(out))
        self.assertEqual(1, code)
        self.assertIn("--scheduled", text)
        code, text = run("backup", "create", "--scheduled", "--keep", "2", "--dest", str(out))
        self.assertEqual(0, code)
        body = json.loads(text)
        self.assertEqual("SCHEDULED", body["kind"])
        self.assertEqual(2, body["retention"]["keep"])
        self.assertEqual(1, run("backup", "create", "--scheduled", "--keep", "0", "--dest", str(out))[0])


class PlanApplyTests(ScheduleWorld):
    def test_plan_names_files_command_and_retention_in_words(self) -> None:
        plan = self.plan(keep=7)
        folder = self.home / ".config" / "systemd" / "user"
        self.assertEqual(str(folder / f"{plan['name']}.timer"), plan["timer_path"])
        self.assertIn("Persistent=true", plan["timer_text"])
        self.assertIn("OnCalendar=*-*-* 03:00:00", plan["timer_text"])
        self.assertIn(f"{self.program} --root {self.root.resolve()} backup create --scheduled --keep 7", plan["service_text"])
        self.assertIn("keeps the newest 7 scheduled backups in", plan["retention"])
        self.assertIn("backups you make yourself and pre-upgrade backups are never removed by the schedule", plan["retention"])
        self.assertEqual(plan["plan_digest"], self.plan(keep=7)["plan_digest"])
        self.assertNotEqual(plan["plan_digest"], self.plan(keep=8)["plan_digest"])
        self.assertIn("Mon *-*-* 04:15:00", self.plan(every="weekly", at="04:15")["timer_text"])
        self.assertEqual([], self.runner.calls)

    def test_xdg_config_home_is_honoured(self) -> None:
        xdg = Path(self.temp.name) / "xdg"
        target = self.make_target(self.runner, env={"XDG_CONFIG_HOME": str(xdg)})
        self.assertTrue(bs.plan_schedule(self.root, target=target)["timer_path"].startswith(str(xdg / "systemd" / "user")))

    def test_bad_options_unsafe_paths_and_root_are_refused(self) -> None:
        for kw in ({"every": "hourly"}, {"at": "25:00"}, {"at": "3:00"}, {"keep": 0}, {"keep": 366}, {"dest": "/tmp/with space"}, {"dest": "/tmp/100%"}):
            with self.assertRaises(bs.ScheduleRefused, msg=str(kw)):
                self.plan(**kw)
        with self.assertRaisesRegex(bs.ScheduleRefused, "will not run as root"):
            bs.plan_schedule(self.root, target=self.make_target(self.runner, uid=0))

    def test_two_roots_never_share_a_unit_name(self) -> None:
        self.assertNotEqual(bs.schedule_name(Path("/srv/a")), bs.schedule_name(Path("/srv/b")))
        self.assertEqual(bs.schedule_name(Path("/srv/a")), bs.schedule_name(Path("/srv/a")))
        self.assertRegex(bs.schedule_name(Path("/srv/a")), r"^forgecommand-backup-[0-9a-f]{10}$")

    def test_apply_refuses_a_wrong_digest_and_changes_nothing(self) -> None:
        with self.assertRaises(ConfirmationRequired):
            bs.apply_schedule(self.root, confirm="0" * 64, target=self.target)
        self.assertEqual([], self.runner.calls)
        self.assertFalse((self.home / ".config").exists())

    def test_apply_writes_both_files_and_runs_the_exact_sequence(self) -> None:
        plan = self.plan()
        result = bs.apply_schedule(self.root, confirm=plan["plan_digest"], target=self.target)
        self.assertEqual("SCHEDULED", result["status"])
        self.assertEqual(plan["service_text"], Path(plan["service_path"]).read_text())
        self.assertEqual(plan["timer_text"], Path(plan["timer_path"]).read_text())
        name = plan["name"]
        self.assertEqual([["systemctl", "--user", "show-environment"], ["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", f"{name}.timer"]], self.runner.calls)
        bs.apply_schedule(self.root, confirm=plan["plan_digest"], target=self.target)       # the same plan again is accepted

    def test_a_different_existing_file_is_never_replaced(self) -> None:
        plan = self.plan()
        folder = Path(plan["timer_path"]).parent
        folder.mkdir(parents=True)
        Path(plan["timer_path"]).write_text("# somebody else's timer\n")
        with self.assertRaisesRegex(bs.ScheduleRefused, "different file is already"):
            bs.apply_schedule(self.root, confirm=plan["plan_digest"], target=self.target)
        self.assertEqual("# somebody else's timer\n", Path(plan["timer_path"]).read_text())
        self.assertFalse(Path(plan["service_path"]).exists())
        self.assertEqual([], self.runner.calls)

    def test_systemctl_unavailable_says_what_why_and_next_and_writes_nothing(self) -> None:
        target = self.make_target(Fake(unavailable=True))
        plan = bs.plan_schedule(self.root, target=target)
        with self.assertRaises(bs.ScheduleRefused) as caught:
            bs.apply_schedule(self.root, confirm=plan["plan_digest"], target=target)
        message = str(caught.exception)
        self.assertIn("not available", message)
        self.assertIn("nothing was written", message)
        self.assertIn("lingering", message)
        self.assertFalse(Path(plan["service_path"]).exists())

    def test_enable_failure_leaves_files_and_names_the_step(self) -> None:
        target = self.make_target(Fake(fail=("enable",)))
        plan = bs.plan_schedule(self.root, target=target)
        with self.assertRaisesRegex(bs.ScheduleRefused, "enable --now.*failed"):
            bs.apply_schedule(self.root, confirm=plan["plan_digest"], target=target)
        self.assertTrue(Path(plan["service_path"]).is_file())


class ListRemoveTests(ScheduleWorld):
    def schedule(self):
        plan = self.plan(keep=3)
        bs.apply_schedule(self.root, confirm=plan["plan_digest"], keep=3, target=self.target)
        self.runner.calls.clear()
        return plan

    def test_list_reports_not_scheduled_then_the_schedule_and_unknown_next_run(self) -> None:
        self.assertEqual("NOT_SCHEDULED", bs.list_schedule(self.root, target=self.target)["status"])
        self.schedule()
        listed = bs.list_schedule(self.root, target=self.target)
        self.assertEqual("SCHEDULED", listed["status"])
        self.assertEqual("*-*-* 03:00:00", listed["schedule"])
        self.assertEqual("unknown", listed["next_run"])
        self.assertEqual("unknown", bs.list_schedule(self.root, target=self.make_target(Fake(unavailable=True)))["next_run"])

    def test_remove_needs_the_plan_digest_stops_the_timer_and_deletes_only_ours(self) -> None:
        plan = self.schedule()
        removal = bs.plan_remove(self.root, target=self.target)
        with self.assertRaises(ConfirmationRequired):
            bs.apply_remove(self.root, confirm="1" * 64, target=self.target)
        self.assertTrue(Path(plan["timer_path"]).exists())
        other = Path(plan["timer_path"]).parent / "unrelated.timer"
        other.write_text("keep me")
        out = bs.apply_remove(self.root, confirm=removal["plan_digest"], target=self.target)
        self.assertEqual("REMOVED", out["status"])
        self.assertFalse(Path(plan["timer_path"]).exists() or Path(plan["service_path"]).exists())
        self.assertTrue(other.exists())
        self.assertEqual([["systemctl", "--user", "disable", "--now", f"{plan['name']}.timer"], ["systemctl", "--user", "daemon-reload"]], self.runner.calls)

    def test_remove_with_the_timer_missing_skips_disable_and_deletes_the_service(self) -> None:
        plan = self.schedule()
        Path(plan["timer_path"]).unlink()
        removal = bs.plan_remove(self.root, target=self.target)
        out = bs.apply_remove(self.root, confirm=removal["plan_digest"], target=self.target)
        self.assertEqual("REMOVED", out["status"])
        self.assertFalse(Path(plan["service_path"]).exists())
        self.assertEqual([["systemctl", "--user", "daemon-reload"]], self.runner.calls)

    def test_remove_refuses_a_file_that_is_not_ours(self) -> None:
        plan = self.schedule()
        Path(plan["service_path"]).write_text("[Service]\nExecStart=/bin/true\n")
        with self.assertRaisesRegex(bs.ScheduleRefused, "not written by"):
            bs.plan_remove(self.root, target=self.target)
        self.assertTrue(Path(plan["timer_path"]).exists())

    def test_remove_with_nothing_scheduled_changes_nothing(self) -> None:
        self.assertEqual("NOT_SCHEDULED", bs.apply_remove(self.root, confirm="x", target=self.target)["status"])
        self.assertEqual([], self.runner.calls)


class ArgparseTests(unittest.TestCase):
    def test_forms_parse(self) -> None:
        parser = cli.build_parser()
        for argv in (["backup", "schedule", "plan"], ["backup", "schedule", "plan", "--every", "weekly", "--at", "04:30", "--keep", "5", "--dest", "/srv/b", "--include-config"],
                     ["backup", "schedule", "apply", "--confirm", "abc"], ["backup", "schedule", "list"], ["backup", "schedule", "remove"],
                     ["backup", "create", "--scheduled", "--keep", "7"]):
            parser.parse_args(argv)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["backup", "schedule", "plan", "--every", "hourly"])

    def test_a_bad_schedule_word_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(["--root", temp, "backup", "schedule", "bogus"])
            self.assertEqual(1, code)


if __name__ == "__main__":
    unittest.main()
