"""The setup wizard's service step takes an install from an older RUNNING release to this one with no hand step.

Nothing real runs: the one service command and the read-only probe are injected fakes, ``forgecommand`` (this release) is a fake program on a scratch PATH,
and the older release's own program is only ever named to the fake runner.  The database schema read is the fake program's canned ``upgrade plan`` answer
(there is no fixture that builds an older-schema database without the real migration runner, and the real plan is covered by the upgrade tests).
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import wizard_fakes as fakes
from tests.test_setup_wizard_install import Clock, Replies

UNIT = "forgecommand-workstation.service"
OLD, NEW = "forgecommand-aaaaaaa", "forgecommand-bbbbbbb"
DIGEST = "ab" * 32

FAKE = r'''#!{python}
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
fake = Path(os.environ["FAKE_DIR"])
if args[:1] != ["doctor"]:        # the doctor read after the start is not part of the ordered steps
    with open(fake / "order.log", "a") as handle:
        handle.write("new:" + " ".join(args) + "\n")


def out(value, code=0):
    print(json.dumps(value))
    sys.exit(code)


def fail(code, message):
    out({{"error": {{"code": code, "message": message}}, "schema_version": "1.0"}}, 1)


if args[:2] == ["upgrade", "plan"]:
    behind = (fake / "behind").exists()
    paused, drained = (fake / "paused").exists(), (fake / "drained").exists()
    plan = {{"status": "UPGRADE_REQUIRED" if behind else "UP_TO_DATE", "current_schema": 5 if behind else 6, "target_schema": 6,
            "pending_migrations": [{{"version": 6}}] if behind else [], "plan_digest": os.environ.get("FAKE_DIGEST", {digest!r}),
            "disk_space_sufficient": True, "free_bytes": 10 ** 9, "required_bytes_estimate": 10 ** 6, "backup_destination": "/example/backups",
            "paused": paused, "workers_drain": drained, "quiesced": paused and drained}}
    if (fake / "units").exists():
        plan["backup_units"] = [{{"path": "/example/units/backup-one.service", "action": "REWRITE", "from": "/example/old/forgecommand", "to": "/example/new/forgecommand",
                                  "sha256": "ef" * 32, "reason": "it runs another release's program"}}]
    if (fake / "kept-unit").exists():
        plan["backup_units"] = [{{"path": "/example/units/backup-one.service", "action": "KEEP", "reason": "it was changed by hand"}}]
    if (fake / "disk-full").exists():
        plan["disk_space_sufficient"] = False
    if (fake / "drift").exists() and (fake / "paused").exists():
        plan["plan_digest"] = "cd" * 32
    out(plan)
if args[:2] == ["upgrade", "apply"]:
    if args[args.index("--confirm") + 1] != {digest!r}:
        fail("CONFIRMATION_REQUIRED", "wrong digest")
    if "--force-quiesce" in args:
        fail("FORCED", "the wizard must never force")
    if (fake / "running").exists():
        fail("CONTROLLER_RUNNING", "the controller holds the lock")
    if (fake / "apply-fails").exists():
        fail("UPGRADE_FAILED", "the migration stopped")
    if not (fake / "behind").exists():
        out({{"status": "UP_TO_DATE", "backup_units_rewritten": ["/example/units/backup-one.service"]}})
    (fake / "behind").unlink()
    out({{"status": "APPLIED", "backup": "/example/backups/b1", "to_schema": 6}})
if args[:1] == ["doctor"]:
    if (fake / "doctor-unreadable").exists():
        fail("DOCTOR_FAILED", "no report")
    refused = (fake / "refused").read_text().split() if (fake / "refused").exists() else []
    out({{"checks": [{{"check_id": "policy.check_programs", "status": "DEGRADED" if refused else "HEALTHY", "evidence": {{"refused": refused}}}}]}}, 1 if refused else 0)
if args[:1] == ["status"]:
    if (fake / "running").exists():
        out({{"controller_version": "9.9.9", "rollout_mode": "SHADOW"}})
    fail("DATABASE_MISSING", "no answer")
fail("UNEXPECTED", "unexpected command " + " ".join(args))
'''


class UpgradeCase(unittest.TestCase):
    explicit = True

    def setUp(self) -> None:
        fakes.use_path_shim(self)
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        top = Path(self._temporary.name)
        self.fake, self.bin, self.home = top / "fake", top / "bin", top / "home"
        self.state = top / "xdg-state"
        for path in (self.fake, self.bin, self.home):
            path.mkdir(parents=True)
        (self.bin / "forgecommand").write_text(FAKE.format(python=sys.executable, digest=DIGEST))
        for name in ("forgecommand", "systemctl", "cat", "journalctl"):
            (self.bin / name).touch()
            (self.bin / name).chmod(0o755)
        self.releases = self.home / ".local/share/forgecommand"
        self.old_python = self.releases / OLD / "venv/bin/python"
        self.new_python = self.releases / NEW / "venv/bin/python"
        for python in (self.old_python, self.new_python):
            python.parent.mkdir(parents=True)
            python.touch()
        config = self.state / "forgecommand/config"
        config.mkdir(parents=True)
        (config / "controller.json").write_text(json.dumps({"schema_upgrade": "explicit"} if self.explicit else {}) + "\n")
        (self.fake / "behind").touch()
        (self.fake / "running").touch()
        self.running_program: str | None = str(self.old_python)       # what the service's main process was started as; None: cannot be read
        self.main_pid = "4242"
        self.start_runs = "new"                                        # "new": a start brings up this release; "old": the old program still runs
        self.start_code = 0
        self.stop_code = 0
        self.drain_code = 0
        self.old_spelling = False                                      # a release from before the rename knows only `workers-drain`
        self.workers: object = 0                                       # the old release's `status` count of workers doing work; None: no readable count; "failed": the command fails
        patcher = mock.patch.object(steps_module, "_own_interpreter", lambda: str(self.new_python))
        patcher.start()
        self.addCleanup(patcher.stop)

    def log(self, line: str) -> None:
        with (self.fake / "order.log").open("a") as handle:
            handle.write(line + "\n")

    def order(self) -> list[str]:
        path = self.fake / "order.log"
        return path.read_text().splitlines() if path.exists() else []

    def service(self, argv: list[str], env: dict[str, str]) -> tuple[int, str]:       # the injected service runner
        if argv[0] == str(self.old_python):
            words = " ".join(argv[argv.index("forgecommand.cli") + 1:])
            self.log("old:" + words)
            if words == "status --json":
                if self.workers == "failed":
                    return 1, "the old release could not read its database"
                return 0, json.dumps({"controller_version": "1.0.0"} if self.workers is None else {"active_worker_count": self.workers, "tasks": {}})
            if words == "workers drain" and self.old_spelling:
                return 2, "usage: forgecommand [-h] ... error: unrecognized arguments: drain"
            if words in ("workers drain", "workers-drain"):
                if self.drain_code:
                    return self.drain_code, "the old release refused"
                (self.fake / "drained").touch()
            else:
                (self.fake / "paused").touch()
            return 0, ""
        verb = argv[2]
        self.log("systemctl:" + " ".join(argv[2:]))
        if argv[0].endswith("journalctl"):
            return 0, "example log line"
        if verb == "stop":
            if self.stop_code:
                return self.stop_code, "stop refused"
            (self.fake / "running").unlink(missing_ok=True)
            self.running_program = None
        if verb in ("start", "enable"):
            if self.start_code:
                return self.start_code, "start refused"
            (self.fake / "running").touch()
            self.running_program = str(self.new_python if self.start_runs == "new" else self.old_python)
        return 0, ""

    def probe(self, argv: list[str], env: dict[str, str]) -> tuple[int, str]:
        if argv[1:3] == ["--user", "is-active"]:
            return (0, "active") if (self.fake / "running").exists() else (3, "inactive")
        if argv[1:3] == ["--user", "show"]:
            self.assertEqual(argv[3:], ["-p", "MainPID", "--value", UNIT])
            return 0, self.main_pid + "\n"
        if argv[0].endswith("cat"):
            if self.running_program is None:
                return 1, "No such file or directory"
            return 0, "\0".join([self.running_program, "-B", "-P", "-m", "forgecommand.cli", "serve", ""])
        raise AssertionError(f"unexpected probe {argv}")

    def go(self, *, answers: sw.Answers | None = None, reply: Replies | None = None, wait: int = 30) -> tuple[int, str]:
        clock = Clock()
        steps = steps_module.install_steps(run=self.service, clock=clock, sleep=clock.sleep, wait_seconds=wait, probe=self.probe)[3:]
        env = {"PATH": str(self.bin), "HOME": str(self.home), "XDG_STATE_HOME": str(self.state), "FAKE_DIR": str(self.fake), "TERM": "dumb"}
        out = io.StringIO()
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.home / "wizard-state", runner=sw.CommandRunner(env),
                             answers=answers, interactive=answers is None, read_line=reply, completion=lambda: sw.FactResult(True, "Test end."))
        return sw.run_wizard(session), out.getvalue()

    def yes(self) -> sw.Answers:
        return sw.Answers(confirmations={}, inputs={"service": {"upgrade_service": True}})

    def assert_nothing_stopped(self) -> None:
        self.assertEqual([], [line for line in self.order() if line.startswith(("systemctl:", "old:"))])
        self.assertTrue((self.fake / "running").exists())


class ExplicitUpgradeTests(UpgradeCase):
    def test_the_explicit_path_runs_each_command_in_order_and_never_forces_quiet(self) -> None:
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        steps = [line for line in self.order() if not line.startswith("new:status")]
        self.assertEqual(["new:upgrade plan --json", "old:pause", "old:workers drain", "old:status --json", "new:upgrade plan --json", "systemctl:stop " + UNIT,
                          f"new:upgrade apply --confirm {DIGEST} --json", "systemctl:daemon-reload", "systemctl:start " + UNIT], steps)
        self.assertNotIn("--force-quiesce", " ".join(self.order()))
        self.assertIn("The service now runs this release", text)
        self.assertIn("stays paused", text)
        self.assertIn("requalification", text)

    def test_the_plan_is_shown_once_before_the_single_yes_and_names_the_old_release(self) -> None:
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        shown = text.index("Nothing has been changed yet")
        self.assertIn(f"earlier release ({OLD})", text)
        self.assertLess(shown, text.index("Wait up to"))
        self.assertNotIn("never upgrades a database", text)             # the status refusal is not shown; the step says the older schema is what it upgrades
        self.assertLess(text.index("Wait up to"), text.index("Started."))
        self.assertNotIn(DIGEST, text)                                  # the digest and the commands stay in the kept plan file
        self.assertNotIn("systemctl --user", text)
        kept = (self.home / "wizard-state" / "setup-upgrade-plan.json").read_text()
        self.assertIn(f"upgrade apply --confirm {DIGEST}", kept)
        self.assertIn("schema 5 to 6", text)
        self.assertEqual(1, text.count("Nothing has been changed yet"))

    def test_declining_changes_nothing(self) -> None:
        code, text = self.go(reply=Replies("no"))
        self.assertNotEqual(0, code)
        self.assertIn("nothing was stopped or changed", text)
        self.assert_nothing_stopped()
        self.assertFalse((self.fake / "paused").exists())

    def test_an_answers_file_that_does_not_say_true_changes_nothing(self) -> None:
        code, text = self.go(answers=sw.Answers(confirmations={}, inputs={}))
        self.assertNotEqual(0, code)
        self.assert_nothing_stopped()

    def test_an_old_release_folder_that_is_gone_refuses_and_changes_nothing(self) -> None:
        self.old_python.unlink()
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("that release's folder is gone", text)
        self.assertIn("Restore that release folder", text)
        self.assert_nothing_stopped()

    def test_an_unknown_main_process_fails_closed_with_a_plain_reason(self) -> None:
        self.main_pid = "0"
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("did not name a main process", text)
        self.assert_nothing_stopped()

    def test_a_program_outside_any_release_folder_is_unknown_too(self) -> None:
        self.running_program = "/example/elsewhere/python"
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("not in a ForgeCommand release folder", text)
        self.assert_nothing_stopped()

    def test_an_unreadable_process_fails_closed(self) -> None:
        self.running_program = None
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("could not be read", text)
        self.assert_nothing_stopped()

    def test_a_release_that_knows_only_the_one_word_drain_is_drained_with_it(self) -> None:
        self.old_spelling = True
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        order = self.order()
        self.assertEqual(["old:pause", "old:workers drain", "old:workers-drain"], [line for line in order if line.startswith("old:") and "status" not in line])
        self.assertLess(order.index("old:workers-drain"), order.index("systemctl:stop " + UNIT))

    def test_a_drain_the_controller_refuses_is_not_retried_in_the_other_spelling(self) -> None:
        self.old_spelling = True
        self.drain_code = 1
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("nothing was stopped or changed", text)
        self.assertEqual([], [line for line in self.order() if line.startswith("systemctl:")])

    def test_a_refused_pause_or_drain_stops_nothing(self) -> None:
        self.drain_code = 1
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("nothing was stopped or changed", text)
        self.assertEqual([], [line for line in self.order() if line.startswith("systemctl:")])

    def test_a_database_that_changes_after_the_plan_was_shown_stops_before_the_stop(self) -> None:
        (self.fake / "drift").touch()
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("changed after the plan was shown", text)
        self.assertEqual([], [line for line in self.order() if line.startswith("systemctl:")])

    def test_not_enough_disk_space_refuses_before_anything_is_stopped(self) -> None:
        (self.fake / "disk-full").touch()
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("not enough free space", text)
        self.assert_nothing_stopped()

    def test_a_failed_database_upgrade_leaves_the_service_stopped_and_says_so(self) -> None:
        (self.fake / "apply-fails").touch()
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("the migration stopped", text)
        self.assertIn("STOPPED", text)
        self.assertNotIn("systemctl:start " + UNIT, self.order())

    def test_a_restart_that_still_runs_the_old_program_is_a_failure_that_names_it(self) -> None:
        self.start_runs = "old"
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("it is not this release", text)
        self.assertIn(f"release {OLD}", text)
        self.assertIn("still runs the old program", text)

    def test_a_start_that_fails_says_the_service_is_stopped_and_shows_the_log(self) -> None:
        self.start_code = 1
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("The service did not start. The service is STOPPED", text)
        self.assertIn("example log line", text)

    def test_a_stop_that_fails_upgrades_nothing(self) -> None:
        self.stop_code = 1
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("did not stop, so nothing was upgraded", text)
        self.assertEqual([], [line for line in self.order() if line.startswith("new:upgrade apply")])

    def test_a_service_that_already_runs_this_release_is_left_alone(self) -> None:
        self.running_program = str(self.new_python)
        code, text = self.go(answers=sw.Answers(confirmations={}, inputs={}))
        self.assertEqual(0, code, text)
        self.assertEqual([], [line for line in self.order() if line.startswith(("systemctl:", "old:"))])


class RefusedChecksNoteTests(UpgradeCase):
    def test_a_refused_catalog_check_is_a_note_naming_the_id_and_the_fix_and_the_step_still_succeeds(self) -> None:
        (self.fake / "refused").write_text("org-a/service/lint other/one\n")
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        self.assertIn("org-a/service/lint, other/one", text)
        self.assertIn("forgecommand policy set check org-a/service/lint -- PROGRAM", text)
        self.assertIn("forgecommand policy set check other/one --remove", text)
        self.assertIn("Admin page choose Policies > Checks, then Change or Remove", text)

    def test_the_stopped_service_path_notes_it_too(self) -> None:
        (self.fake / "paused").touch()
        (self.fake / "drained").touch()
        (self.fake / "refused").write_text("org-a/service/lint\n")
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        self.assertIn("org-a/service/lint", text)

    def test_a_healthy_report_says_nothing_and_an_unreadable_one_says_one_line(self) -> None:
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        self.assertNotIn("catalog checks will not run", text)
        self.assertNotIn("Run `forgecommand doctor` to see whether", text)

    def test_an_unreadable_doctor_never_fails_the_step(self) -> None:
        (self.fake / "doctor-unreadable").touch()
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        self.assertIn("Run `forgecommand doctor` to see whether any check in the check catalog will not run", text)


class RunningWorkTests(UpgradeCase):
    """R1: work that is still running is never interrupted; the controller stays paused and drained."""

    def assert_refused_before_the_stop(self, text: str) -> None:
        self.assertEqual([], [line for line in self.order() if line.startswith(("systemctl:", "new:upgrade apply"))])
        self.assertTrue((self.fake / "running").exists())
        self.assertTrue((self.fake / "paused").exists() and (self.fake / "drained").exists())       # it stays paused and drained
        self.assertIn("nothing was stopped", text)
        self.assertIn("stays paused and drained, so nothing new starts", text)
        self.assertIn("choose retry", text)

    def test_running_work_refuses_after_the_quiet_and_before_the_stop_and_says_how_many(self) -> None:
        self.workers = 3
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("3 workers are still running work", text)
        self.assertIn("once the running work has finished", text)
        self.assert_refused_before_the_stop(text)
        self.assertEqual(["old:pause", "old:workers drain", "old:status --json"], [line for line in self.order() if line.startswith("old:")])

    def test_one_running_worker_is_said_in_the_singular(self) -> None:
        self.workers = 1
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("1 worker is still running work", text)
        self.assert_refused_before_the_stop(text)

    def test_an_unknown_count_fails_closed_the_same_way(self) -> None:
        for value in (None, "failed", True, -1, "three"):
            with self.subTest(value=value):
                for name in ("paused", "drained", "order.log"):
                    (self.fake / name).unlink(missing_ok=True)
                self.workers = value
                code, text = self.go(answers=self.yes())
                self.assertNotEqual(0, code)
                self.assertIn("could not be learned whether any work is still running", text)
                self.assert_refused_before_the_stop(text)

    def test_the_implicit_mode_checks_too(self) -> None:
        (self.state / "forgecommand/config/controller.json").write_text("{}\n")
        self.workers = 2
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assert_refused_before_the_stop(text)

    def test_no_running_work_goes_on_and_the_plan_no_longer_says_work_is_interrupted(self) -> None:
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        self.assertIn("No work is running.", text)
        self.assertNotIn("is interrupted", text)
        self.assertIn("Work is never interrupted", text)


class StoppedServiceTests(UpgradeCase):
    """R2: the service is not running (a retry after a stop, or stopped by hand) and the database is behind, in explicit mode."""

    def setUp(self) -> None:
        super().setUp()
        (self.fake / "running").unlink()
        self.running_program = None

    def test_stopped_and_quiet_shows_the_plan_asks_once_applies_by_digest_then_starts_and_verifies(self) -> None:
        (self.fake / "paused").touch()
        (self.fake / "drained").touch()
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        steps = [line for line in self.order() if not line.startswith("new:status")]
        self.assertEqual(["new:upgrade plan --json", f"new:upgrade apply --confirm {DIGEST} --json", "systemctl:daemon-reload", "systemctl:enable --now " + UNIT], steps)
        self.assertEqual(1, text.count("Nothing has been changed yet"))
        self.assertIn(f"upgrade apply --confirm {DIGEST}", (self.home / "wizard-state" / "setup-upgrade-plan.json").read_text())
        self.assertLess(text.index("Wait up to"), text.index("Started."))
        self.assertIn("The service now runs this release", text)
        self.assertNotIn("--force-quiesce", " ".join(self.order()))
        self.assertEqual([], [line for line in self.order() if line.startswith("old:")])

    def test_stopped_and_quiet_declined_changes_nothing(self) -> None:
        (self.fake / "paused").touch()
        (self.fake / "drained").touch()
        code, text = self.go(reply=Replies("no"))
        self.assertNotEqual(0, code)
        self.assertIn("nothing was changed or started", text)
        self.assertEqual([], [line for line in self.order() if line.startswith(("systemctl:", "new:upgrade apply"))])

    def test_stopped_and_not_quiet_refuses_with_the_commands_and_runs_nothing(self) -> None:
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("not shown as paused and drained", text)
        self.assertIn("forgecommand pause", text)
        self.assertIn("forgecommand workers drain", text)
        self.assertIn("Nothing was changed", text)
        self.assertIn("choose retry", text)
        self.assertEqual([], [line for line in self.order() if line.startswith(("systemctl:", "old:", "new:upgrade apply"))])
        self.assertNotIn("--force-quiesce", " ".join(self.order()))

    def test_a_failed_apply_starts_nothing(self) -> None:
        (self.fake / "paused").touch()
        (self.fake / "drained").touch()
        (self.fake / "apply-fails").touch()
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("the migration stopped", text)
        self.assertEqual([], [line for line in self.order() if line.startswith("systemctl:")])

    def test_after_the_start_the_running_program_must_be_this_release(self) -> None:
        (self.fake / "paused").touch()
        (self.fake / "drained").touch()
        self.start_runs = "old"
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("it is not this release", text)
        self.assertIn(f"release {OLD}", text)

    def test_a_current_database_takes_the_plain_start_and_is_verified_too(self) -> None:
        (self.fake / "behind").unlink()
        self.start_runs = "old"
        code, text = self.go(answers=sw.Answers(confirmations={}, inputs={"service": {"start_service": True}}))
        self.assertNotEqual(0, code)
        self.assertEqual(["systemctl:daemon-reload", "systemctl:enable --now " + UNIT], [line for line in self.order() if line.startswith("systemctl:")])
        self.assertIn("it is not this release", text)

    def test_a_plain_start_of_this_release_still_succeeds(self) -> None:
        (self.fake / "behind").unlink()
        self.start_runs = "new"
        code, text = self.go(answers=sw.Answers(confirmations={}, inputs={"service": {"start_service": True}}))
        self.assertEqual(0, code, text)


class StaleBackupUnitTests(UpgradeCase):
    """A backup unit that runs another release's program is rewritten by the same confirmed change as `upgrade apply`, also when the schema is current."""

    def setUp(self) -> None:
        super().setUp()
        (self.fake / "behind").unlink()
        (self.fake / "units").touch()

    def test_a_running_old_release_with_a_current_schema_applies_the_plan_for_the_unit_only(self) -> None:
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        steps = [line for line in self.order() if not line.startswith("new:status")]
        self.assertEqual(["new:upgrade plan --json", "old:pause", "old:workers drain", "old:status --json", "new:upgrade plan --json", "systemctl:stop " + UNIT,
                          f"new:upgrade apply --confirm {DIGEST} --json", "systemctl:daemon-reload", "systemctl:start " + UNIT], steps)
        self.assertEqual(1, text.count("Nothing has been changed yet"))
        self.assertIn("scheduled backup", text)
        self.assertIn("Nothing to run for the database", text)
        self.assertNotIn("The database was upgraded", text)
        self.assertIn("rewritten", text)

    def test_declining_leaves_the_unit_and_the_service_alone(self) -> None:
        code, text = self.go(reply=Replies("no"))
        self.assertNotEqual(0, code)
        self.assertIn("scheduled backup", text)
        self.assertEqual([], [line for line in self.order() if line.startswith(("systemctl:", "old:", "new:upgrade apply"))])

    def test_a_stopped_service_with_a_current_schema_applies_by_digest_then_starts(self) -> None:
        (self.fake / "running").unlink()
        self.running_program = None
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        steps = [line for line in self.order() if not line.startswith("new:status")]
        self.assertEqual(["new:upgrade plan --json", f"new:upgrade apply --confirm {DIGEST} --json", "systemctl:daemon-reload", "systemctl:enable --now " + UNIT], steps)
        self.assertEqual(1, text.count("Nothing has been changed yet"))
        self.assertIn("scheduled backup", text)

    def test_a_unit_the_plan_keeps_adds_no_question_and_no_apply(self) -> None:
        (self.fake / "units").unlink()
        (self.fake / "kept-unit").touch()
        (self.fake / "running").unlink()
        self.running_program = None
        code, text = self.go(answers=sw.Answers(confirmations={}, inputs={"service": {"start_service": True}}))
        self.assertEqual(0, code, text)
        self.assertEqual([], [line for line in self.order() if line.startswith("new:upgrade apply")])
        self.assertNotIn("scheduled backup", text)


class RunnerAnswerTests(unittest.TestCase):
    def test_a_json_answer_on_standard_output_wins_over_guidance_on_standard_error(self) -> None:
        program = "import sys; print('guidance', file=sys.stderr); print('{\"active_worker_count\": 0}')"
        code, text = steps_module.run_systemctl([sys.executable, "-c", program], {"PATH": ""})
        self.assertEqual(0, code)
        self.assertEqual(0, json.loads(text)["active_worker_count"])

    def test_other_output_still_prefers_the_error_text(self) -> None:
        program = "import sys; print('out'); print('the error', file=sys.stderr); sys.exit(1)"
        self.assertEqual((1, "the error\n"), steps_module.run_systemctl([sys.executable, "-c", program], {"PATH": ""}))


class StoppedImplicitTests(UpgradeCase):
    explicit = False

    def test_implicit_mode_takes_the_plain_start_with_no_upgrade_command(self) -> None:
        (self.fake / "running").unlink()
        self.running_program = None
        code, text = self.go(answers=sw.Answers(confirmations={}, inputs={"service": {"start_service": True}}))
        self.assertEqual(0, code, text)
        self.assertEqual([], [line for line in self.order() if line.startswith(("new:upgrade apply", "old:"))])   # the read-only plan is read to see a stale backup unit


class ImplicitUpgradeTests(UpgradeCase):
    explicit = False

    def test_implicit_quiets_then_stops_reloads_starts_and_runs_no_upgrade_command(self) -> None:
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        changing = [line for line in self.order() if line.startswith(("old:", "systemctl:"))]
        self.assertEqual(["old:pause", "old:workers drain", "old:status --json", "systemctl:stop " + UNIT, "systemctl:daemon-reload", "systemctl:start " + UNIT], changing)
        self.assertEqual([], [line for line in self.order() if line.startswith("new:upgrade apply")])
        self.assertIn("migrates it itself", text)
        self.assertIn("The service now runs this release", text)

    def test_implicit_declined_changes_nothing(self) -> None:
        code, text = self.go(reply=Replies("no"))
        self.assertNotEqual(0, code)
        self.assert_nothing_stopped()


class WholeStatusAnswerTests(UpgradeCase):
    """R16: the running release's `status --json` is read whole by the real service runner (a long answer is not cut), and an unreadable count says why."""

    answer_text = ""                       # what the stand-in `status --json` prints
    answer_exit = 0

    def service(self, argv: list[str], env: dict[str, str]) -> tuple[int, str]:
        if argv[0] == str(self.old_python) and argv[-2:] == ["status", "--json"]:
            self.log("old:status --json")
            program = f"import sys; sys.stdout.write({self.answer_text!r}); sys.exit({self.answer_exit})"
            return steps_module.run_systemctl([sys.executable, "-c", program], env)      # the real reader of a child's answer
        return super().service(argv, env)

    def answer(self, count: object, padding: int = 0) -> str:
        return json.dumps({"active_worker_count": count, "attention": ["a neutral attention line " * 4] * padding})

    def test_the_runner_returns_a_long_json_answer_whole(self) -> None:
        text = self.answer(0, 80)
        self.assertGreater(len(text), 4000)
        code, back = steps_module.run_systemctl([sys.executable, "-c", f"import sys; sys.stdout.write({text!r})"], {})
        self.assertEqual(0, code)
        self.assertEqual(json.loads(text), json.loads(back))

    def test_a_json_answer_over_the_bound_is_said_plainly_not_handed_back_cut(self) -> None:
        program = f"import sys; sys.stdout.write('{{\"pad\": \"' + 'x' * {steps_module.JSON_ANSWER_LIMIT + 10} + '\"}}')"
        code, back = steps_module.run_systemctl([sys.executable, "-c", program], {})
        self.assertEqual(0, code)
        self.assertIn("larger than", back)
        self.assertRaises(ValueError, json.loads, back)

    def test_a_long_answer_with_no_work_goes_on(self) -> None:
        self.answer_text = self.answer(0, 80)
        self.assertGreater(len(self.answer_text), 4000)
        code, text = self.go(answers=self.yes())
        self.assertEqual(0, code, text)
        self.assertIn("No work is running.", text)

    def test_a_long_answer_with_running_work_still_refuses(self) -> None:
        self.answer_text = self.answer(2, 80)
        code, text = self.go(answers=self.yes())
        self.assertNotEqual(0, code)
        self.assertIn("2 workers are still running work", text)

    def test_each_unreadable_count_says_why(self) -> None:
        for answer, exit_code, why in ((self.answer(0), 3, "the command failed with exit 3"),
                                       ("{not json", 0, "the answer was not JSON"),
                                       (json.dumps({"controller_version": "1.0.0"}), 0, "the answer had no count of running workers")):
            with self.subTest(why=why):
                for name in ("paused", "drained", "order.log"):
                    (self.fake / name).unlink(missing_ok=True)
                self.answer_text, self.answer_exit = answer, exit_code
                code, text = self.go(answers=self.yes())
                self.assertNotEqual(0, code)
                self.assertIn("did not give a readable count: " + why, text)


if __name__ == "__main__":
    unittest.main()
