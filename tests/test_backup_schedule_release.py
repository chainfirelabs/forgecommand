"""USE-11: the backup schedule follows upgrades, and a broken or late schedule is reported.

The backup unit names the stable launcher when there is one; the upgrade plan lists a backup unit that still names another release's program and
rewrites it in the same confirmed change; ``backup schedule list`` and ``doctor`` say degraded, with the cause.  The service manager is a fake
runner and every unit folder is a scratch folder; nothing here runs systemctl.
"""
from __future__ import annotations

import hashlib
import os
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from forgecommand import backup_schedule as bs
from forgecommand import backups, doctor, upgrade
from forgecommand.config import Settings
from forgecommand.errors import ConfirmationRequired
from forgecommand.render import render
from forgecommand.worker.user_unit import UnitTarget
from tests import fast_fixtures
from tests.intent_world import IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Fake:
    """The injected runner: ``show`` answers come from ``facts``; every call is recorded."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.facts: dict[str, str] = {}

    def __call__(self, argv: list[str], capture: bool) -> tuple[int, str]:
        self.calls.append(argv)
        self.captured = capture
        if "show" in argv:
            unit = argv[argv.index("show") + 1]
            return 0, self.facts.get(unit, "")
        return 0, ""


class ReleaseWorld(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        top = Path(self.temp.name)
        self.home = top / "home"
        self.home.mkdir()
        self.old = top / "releases" / "forgecommand-aaaaaaa" / "venv" / "bin" / "forgecommand"
        self.new = self.home / ".local" / "bin" / "forgecommand"
        for program in (self.old, self.new):
            program.parent.mkdir(parents=True)
            program.write_text("#!/bin/sh\n")
        self.runner = Fake()

    def target(self, program: Path) -> UnitTarget:
        return UnitTarget(home=lambda: self.home, env={"HOME": str(self.home)}, uid=lambda: 1000, executable=lambda: program, run=self.runner)

    def schedule(self, program: Path, **kw) -> dict:
        target = self.target(program)
        plan = bs.plan_schedule(self.root, target=target, **kw)
        bs.apply_schedule(self.root, confirm=plan["plan_digest"], target=target, **kw)
        self.runner.calls.clear()
        return plan

    def settings(self) -> Settings:
        return Settings.from_root(self.root)


class LauncherTests(unittest.TestCase):
    def test_the_stable_launcher_is_used_when_it_exists_and_the_release_program_only_when_not(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            env = {"HOME": str(home)}
            self.assertEqual(Path(sys.executable).parent / "forgecommand", bs.schedule_program(env))
            launcher = home / ".local" / "bin" / "forgecommand"
            launcher.parent.mkdir(parents=True)
            launcher.write_text("#!/bin/sh\n")
            self.assertEqual(launcher, bs.schedule_program(env))

    def test_the_launcher_is_the_one_the_service_unit_uses(self) -> None:
        from forgecommand.workstation_setup import service_artifact_paths
        env = {"HOME": "/example/home"}
        self.assertEqual(service_artifact_paths(env)[0], bs.stable_launcher(env))

    def test_a_home_that_is_not_absolute_falls_back_to_the_release_program(self) -> None:
        self.assertEqual(Path(sys.executable).parent / "forgecommand", bs.schedule_program({"HOME": "relative/home"}))


class UpgradePlanTests(ReleaseWorld):
    def test_a_unit_that_names_another_release_is_planned_and_rewritten_by_the_confirmed_change(self) -> None:
        written = self.schedule(self.old, keep=5)
        service = Path(written["service_path"])
        target = self.target(self.new)
        plan = upgrade.plan_upgrade(self.settings(), backup_target=target)
        self.assertEqual("UP_TO_DATE", plan["status"])
        self.assertEqual([{"path": str(service), "action": "REWRITE", "from": str(self.old), "to": str(self.new),
                           "sha256": hashlib.sha256(service.read_bytes()).hexdigest(), "reason": "it runs another release's program"}], plan["backup_units"])
        self.assertIn(f"forgecommand upgrade apply --confirm {plan['plan_digest']}", plan["next"])
        with self.assertRaises(ConfirmationRequired):
            upgrade.apply_upgrade(self.settings(), confirm="0" * 64, backup_target=target)
        self.assertIn(f"ExecStart={self.old} ", service.read_text())
        result = upgrade.apply_upgrade(self.settings(), confirm=plan["plan_digest"], backup_target=target)
        self.assertEqual("UP_TO_DATE", result["status"])
        self.assertEqual([str(service)], result["backup_units_rewritten"])
        self.assertEqual(bs.plan_schedule(self.root, target=target, keep=5)["service_text"], service.read_text())
        self.assertEqual([["systemctl", "--user", "daemon-reload"]], self.runner.calls)
        self.assertNotIn("backup_units", upgrade.plan_upgrade(self.settings(), backup_target=target))

    def test_no_backup_unit_leaves_the_plan_and_its_digest_as_before(self) -> None:
        target = self.target(self.new)
        before = upgrade.plan_upgrade(self.settings(), backup_target=target)
        self.schedule(self.new)
        after = upgrade.plan_upgrade(self.settings(), backup_target=target)
        self.assertNotIn("backup_units", after)
        self.assertEqual(before["plan_digest"], after["plan_digest"])
        self.assertEqual([], after["next"])
        self.assertEqual("UP_TO_DATE", upgrade.apply_upgrade(self.settings(), confirm=None, backup_target=target)["status"])

    def test_a_unit_edited_by_hand_is_listed_and_kept(self) -> None:
        written = self.schedule(self.old)
        service = Path(written["service_path"])
        service.write_text(service.read_text() + "Nice=10\n")
        edited = service.read_bytes()
        plan = upgrade.plan_upgrade(self.settings(), backup_target=self.target(self.new))
        self.assertEqual("KEEP", plan["backup_units"][0]["action"])
        self.assertIn("changed since `backup schedule apply` wrote it", plan["backup_units"][0]["reason"])
        result = upgrade.apply_upgrade(self.settings(), confirm=plan["plan_digest"], backup_target=self.target(self.new))
        self.assertEqual([], result["backup_units_rewritten"])
        self.assertEqual(edited, service.read_bytes())
        self.assertEqual([], self.runner.calls)

    def test_a_unit_changed_after_the_plan_was_made_is_never_overwritten(self) -> None:
        written = self.schedule(self.old)
        service = Path(written["service_path"])
        plan = upgrade.plan_upgrade(self.settings(), backup_target=self.target(self.new))
        service.write_text(service.read_text().replace("--keep 7", "--keep 9"))
        changed = service.read_bytes()
        with self.assertRaises(ConfirmationRequired):
            upgrade.apply_upgrade(self.settings(), confirm=plan["plan_digest"], backup_target=self.target(self.new))
        self.assertEqual(changed, service.read_bytes())

    def test_a_unit_written_for_another_controller_is_not_listed(self) -> None:
        written = self.schedule(self.old)
        service = Path(written["service_path"])
        other = service.with_name(bs.NAME_PREFIX + "0123456789.service")
        other.write_bytes(service.read_bytes().replace(str(self.root.resolve()).encode(), b"/example/other-controller"))
        service.unlink()
        self.assertNotIn("backup_units", upgrade.plan_upgrade(self.settings(), backup_target=self.target(self.new)))

    def test_the_plan_entry_is_shown_in_words(self) -> None:
        self.schedule(self.old)
        text = render(("upgrade", "plan"), upgrade.plan_upgrade(self.settings(), backup_target=self.target(self.new)))
        self.assertIn("Backup units to change: 1", text)
        self.assertIn(f"runs another release's program; will run {self.new} instead of {self.old}", text)


class HealthTests(ReleaseWorld):
    def listed(self, now: datetime | None = None) -> dict:
        return bs.list_schedule(self.root, target=self.target(self.new), now=now)

    def test_a_fresh_schedule_with_a_good_last_run_is_healthy(self) -> None:
        self.schedule(self.new)
        self.runner.facts[f"{bs.schedule_name(self.root.resolve())}.service"] = "Result=success\nActiveState=inactive\nExecMainStatus=0\n"
        listed = self.listed()
        self.assertEqual(("HEALTHY", []), (listed["health"], listed["causes"]))
        self.assertIn("Health: healthy", render(("backup",), listed))

    def test_a_failed_last_run_is_degraded_with_the_cause(self) -> None:
        self.schedule(self.new)
        name = bs.schedule_name(self.root.resolve())
        self.runner.facts[f"{name}.service"] = "Result=exit-code\nActiveState=failed\nExecMainStatus=203\n"
        listed = self.listed()
        self.assertEqual("DEGRADED", listed["health"])
        self.assertEqual([f"the last scheduled run failed (systemd: result exit-code, exit status 203); see `journalctl --user -u {name}.service`"], listed["causes"])
        self.assertIn(["systemctl", "--user", "show", f"{name}.service", "--property=Result,ActiveState,ExecMainStatus"], self.runner.calls)

    def test_a_missing_program_is_degraded_with_the_cause(self) -> None:
        self.schedule(self.old)
        self.old.unlink()
        listed = self.listed()
        self.assertEqual("DEGRADED", listed["health"])
        self.assertEqual([f"the program the schedule runs, {self.old}, is missing (its release folder was removed); run `forgecommand upgrade plan` to point "
                          "the schedule at this release"], listed["causes"])
        text = render(("backup",), listed)
        self.assertIn("Health: degraded", text)
        self.assertIn(f"- the program the schedule runs, {self.old}, is missing", text)

    def test_no_scheduled_backup_for_two_periods_is_degraded(self) -> None:
        plan = self.schedule(self.new, every="weekly")
        written = datetime.now(UTC) - timedelta(days=15)
        os.utime(plan["service_path"], (written.timestamp(), written.timestamp()))
        listed = self.listed()
        self.assertEqual("DEGRADED", listed["health"])
        self.assertIn("no scheduled backup was written in the last 14 days (two weekly periods)", listed["causes"][0])
        self.assertEqual("HEALTHY", self.listed(now=datetime.now(UTC) - timedelta(days=2))["health"])

    def test_the_newest_scheduled_backup_decides_the_age(self) -> None:
        self.schedule(self.new)
        folder = Path(self.settings().runtime_dir) / "backups"
        backups.create_backup(self.settings(), dest_dir=folder, kind="SCHEDULED")
        self.assertEqual("HEALTHY", self.listed()["health"])
        later = self.listed(now=datetime.now(UTC) + timedelta(days=3))
        self.assertEqual("DEGRADED", later["health"])
        self.assertIn("the newest scheduled backup was written more than 2 days ago (two daily periods)", later["causes"][0])
        backups.create_backup(self.settings(), dest_dir=folder, kind="MANUAL")
        self.assertEqual("DEGRADED", self.listed(now=datetime.now(UTC) + timedelta(days=3))["health"], "a manual backup does not count")

    def test_doctor_reports_the_schedule_degraded_with_the_cause(self) -> None:
        self.schedule(self.old)
        self.old.unlink()
        with mock.patch.object(bs, "default_target", lambda: self.target(self.new)):
            report = doctor.run_doctor_read_only(self.root)
        check = next(item for item in report["checks"] if item["check_id"] == "backup.schedule")
        self.assertEqual("DEGRADED", check["status"])
        self.assertIn(f"scheduled backups are not working: the program the schedule runs, {self.old}, is missing", check["reason"])
        self.assertIn(f"[DEGRADED] backup.schedule: scheduled backups are not working: the program the schedule runs, {self.old}", doctor.format_doctor(report))

    def test_doctor_has_no_schedule_line_when_nothing_is_scheduled(self) -> None:
        with mock.patch.object(bs, "default_target", lambda: self.target(self.new)):
            report = doctor.run_doctor_read_only(self.root)
        self.assertNotIn("backup.schedule", [item["check_id"] for item in report["checks"]])
        self.assertEqual([], self.runner.calls)


if __name__ == "__main__":
    unittest.main()
