"""USE-14: ``setup reset`` plans, stops and removes the backup schedule's units for this controller, and prints its plan and result as plain lines."""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import backup_schedule as bs
from forgecommand import cli, setup_reset
from tests import test_setup_reset as base      # the module, not its test class: the class would be collected and run here as well

FakeRunner = base.FakeRunner


class ResetBackupUnitTests(unittest.TestCase):
    setUp = base.SetupResetTests.setUp
    apply_setup = base.SetupResetTests.apply_setup

    @staticmethod
    def _action(plan: dict, path: Path) -> dict:
        return next(e for e in plan["entries"] if e["path"] == str(path))

    def _units(self, root: Path | None = None, at: str = "03:00") -> tuple[str, Path, Path]:
        """Write a backup service and timer exactly as ``backup schedule apply`` renders them, into the scratch user unit folder."""
        root = root or self.roots["controller"]
        name = bs.schedule_name(root)
        folder = self.roots["unit"].parent
        folder.mkdir(parents=True, exist_ok=True)
        command = [str(self.bin / "forgecommand"), "--root", str(root), "backup", "create", "--scheduled", "--keep", "7"]
        service, timer = folder / f"{name}.service", folder / f"{name}.timer"
        service.write_text(bs.render_unit("service", root, name, command))
        timer.write_text(bs.render_unit("timer", root, name, f"*-*-* {at}:00"))
        return name, service, timer

    def _cli(self, runner: FakeRunner, *words: str) -> tuple[int, str]:
        out = io.StringIO()
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(setup_reset, "run_systemctl", runner), contextlib.redirect_stdout(out):
            code = cli.main(["setup", "reset", *words])
        return code, out.getvalue()

    def test_the_plan_lists_both_units_written_for_this_controller_and_none_for_another(self) -> None:
        name, service, timer = self._units()
        other_name, other_service, other_timer = self._units(self.base / "another controller")
        plan = setup_reset.build_plan(self.env)
        for path in (service, timer):
            entry = self._action(plan, path)
            self.assertEqual("REMOVE", entry["action"])
            self.assertEqual(setup_reset.look_path(path)[1], entry["sha256"])
            self.assertEqual(name, entry["backup_unit"])
        paths = {entry["path"] for entry in plan["entries"]}
        self.assertFalse({str(other_service), str(other_timer)} & paths)
        self.assertEqual(plan["digest"], setup_reset.build_plan(self.env)["digest"])
        timer.write_text(timer.read_text() + "# mine\n")
        self.assertNotEqual(plan["digest"], setup_reset.build_plan(self.env)["digest"])

    def test_confirm_stops_and_disables_the_timer_then_removes_both_files_and_reloads(self) -> None:
        name, service, timer = self._units()
        other_name, other_service, other_timer = self._units(self.base / "another controller")
        runner = FakeRunner()
        result = setup_reset.apply(self.env, setup_reset.build_plan(self.env, False, runner), runner)
        self.assertEqual([], result["problems"])
        self.assertFalse(service.exists() or timer.exists())
        self.assertTrue(other_service.exists() and other_timer.exists())
        self.assertIn(str(service), result["removed"])
        self.assertIn(str(timer), result["removed"])
        self.assertIn(["--user", "disable", "--now", f"{name}.timer"], runner.calls)
        self.assertEqual(["--user", "daemon-reload"], runner.calls[-1])
        self.assertLess(runner.calls.index(["--user", "disable", "--now", f"{name}.timer"]), len(runner.calls) - 1)

    def test_a_unit_someone_edited_is_kept_with_its_partner_and_named_and_the_timer_is_not_touched(self) -> None:
        name, service, timer = self._units()
        service.write_text(service.read_text() + "Environment=EXTRA=1\n")
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, False, runner)
        for path in (service, timer):
            self.assertEqual("KEEP", self._action(plan, path)["action"])
        self.assertIn("changed since", self._action(plan, service)["reason"])
        result = setup_reset.apply(self.env, plan, runner)
        self.assertTrue(service.exists() and timer.exists())
        self.assertIn(str(service), [item["path"] for item in result["kept"]])
        self.assertFalse([call for call in runner.calls if name in " ".join(call)])

    def test_a_file_with_the_header_but_a_different_shape_is_kept(self) -> None:
        name, service, timer = self._units()
        timer.write_text(timer.read_text().replace("OnCalendar=*-*-* 03:00:00", "OnCalendar=hourly"))
        plan = setup_reset.build_plan(self.env)
        self.assertEqual({"KEEP"}, {self._action(plan, path)["action"] for path in (service, timer)})

    def test_a_unit_that_changes_after_the_plan_is_kept_and_the_timer_is_not_stopped(self) -> None:
        name, service, timer = self._units()
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, False, runner)
        service.write_text(service.read_text() + "# edited after the plan\n")
        result = setup_reset.apply(self.env, plan, runner)
        self.assertTrue(service.exists() and timer.exists())
        self.assertTrue([text for text in result["problems"] if str(service) in text and "changed after the plan" in text], result["problems"])
        self.assertFalse([call for call in runner.calls if name in " ".join(call)])

    def test_when_the_timer_cannot_be_disabled_both_files_stay_and_the_reason_is_given(self) -> None:
        name, service, timer = self._units()
        runner = FakeRunner(answers={"disable": (1, "no bus")})
        result = setup_reset.apply(self.env, setup_reset.build_plan(self.env, False, runner), runner)
        self.assertTrue(service.exists() and timer.exists())
        self.assertTrue([text for text in result["problems"] if f"{name}.timer" in text and "no bus" in text], result["problems"])
        self.assertNotIn(str(service), result["removed"])

    def test_the_plain_plan_has_one_line_per_entry_with_what_and_why_and_no_digests_or_device_numbers(self) -> None:
        self.apply_setup()
        name, service, timer = self._units()
        runner = FakeRunner()
        plan = setup_reset.build_plan(self.env, False, runner)
        code, printed = self._cli(runner, "--plan")
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        lines = printed.splitlines()
        for entry in plan["entries"]:
            matching = [line for line in lines if f"{entry['path']}  (" in line and line.startswith("  ")]
            self.assertEqual(1, len(matching), (entry["path"], matching))
            self.assertTrue(matching[0].lstrip().startswith(entry["action"]), matching[0])
            self.assertIn(entry["what"], matching[0])
            self.assertIn(" ".join(entry["reason"].split()), matching[0])
        self.assertIn("  REMOVE", [line[:8] for line in lines if str(timer) in line])
        for word in ("device", "inode", "Sha256", "Digest:", "Systemd:"):
            self.assertNotIn(word, printed)
        self.assertEqual([], [chunk for chunk in re.findall(r"[0-9a-f]{40,}", printed) if chunk != plan["digest"]])
        shown = json.loads(self._cli(runner, "--plan", "--json")[1])
        entry = next(item for item in shown["entries"] if item["path"] == str(timer))
        self.assertEqual(setup_reset.look_path(timer)[1], entry["sha256"])
        self.assertEqual({"status", "entries", "digest", "data", "next"}, set(shown))

    def test_the_plain_result_says_it_finished_and_names_nothing_in_raw_fields(self) -> None:
        self.apply_setup()
        name, service, timer = self._units()
        runner = FakeRunner()
        digest = setup_reset.build_plan(self.env, False, runner)["digest"]
        code, printed = self._cli(runner, "--confirm", digest)
        self.assertEqual(cli.EXIT_OK, code, printed)
        self.assertRegex(printed, r"\nReset finished: \d+ removed, \d+ kept\.\n")
        for phrase in ("State:", "Done: no", "Set aside to", "Left to remove", "step stop", "exit code", "Service:"):
            self.assertNotIn(phrase, printed)
        self.assertIn(f"  Removed  {service}\n", printed)
        self.assertIn(f"  Removed  {timer}\n", printed)
        self.assertFalse(service.exists() or timer.exists())

    def test_when_a_unit_is_left_the_result_says_what_is_left_and_does_not_say_nothing_else_is_needed(self) -> None:
        self.apply_setup()
        name, service, timer = self._units()
        service.write_text(service.read_text() + "# mine\n")
        runner = FakeRunner()
        digest = setup_reset.build_plan(self.env, False, runner)["digest"]
        code, printed = self._cli(runner, "--confirm", digest)
        self.assertEqual(cli.EXIT_OK, code, printed)
        self.assertNotIn("Nothing else needs to be done", printed)
        self.assertRegex(printed, rf"Left in place[^\n]*{re.escape(str(service))}")
        self.assertRegex(printed, rf"Left in place[^\n]*{re.escape(str(timer))}")
        self.assertIn("Reset finished:", printed)

    def test_a_clean_reset_still_says_nothing_else_is_needed(self) -> None:
        self.apply_setup()
        for extra in list(self.roots["releases"].iterdir()):
            if extra != self.release:
                extra.rmdir()
        runner = FakeRunner()
        digest = setup_reset.build_plan(self.env, False, runner)["digest"]
        code, printed = self._cli(runner, "--confirm", digest)
        self.assertEqual(cli.EXIT_OK, code, printed)
        self.assertIn("Nothing else needs to be done", printed)

    def test_a_partial_reset_says_so_and_lists_the_problems(self) -> None:
        name, service, timer = self._units()
        runner = FakeRunner(answers={"disable": (1, "no bus")})
        digest = setup_reset.build_plan(self.env, False, runner)["digest"]
        code, printed = self._cli(runner, "--confirm", digest)
        self.assertEqual(cli.EXIT_REFUSED, code)
        self.assertRegex(printed, r"\nReset did not finish: \d+ removed, \d+ kept, 1 problem\.\n")
        self.assertIn("  Problem  ", printed)
        self.assertNotIn("Nothing else needs to be done", printed)

    def test_the_backup_result_says_what_the_backup_holds_in_readable_form(self) -> None:
        """SEC-13: no claim that secrets are never copied; the sentence names password hashes, sign-in token digests and work text."""
        from forgecommand.render import render
        said = "No password, token or key is copied in readable form. The backup does hold password hashes, digests of sign-in tokens and all work text, so store it as you would store the controller's data."
        for refs in ([], ["secret one"]):
            printed = render(("backup",), {"backup": "/scratch/b.tar", "schema_version": 3, "config_included": True, "excluded_secret_refs": refs})
            self.assertIn(said, printed)
            self.assertNotIn("Secrets are never copied", printed)
            self.assertEqual(bool(refs), "It lists which secret references it left out." in printed)


if __name__ == "__main__":
    unittest.main()
