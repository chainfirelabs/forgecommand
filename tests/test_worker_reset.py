"""`forgecommand-worker reset` undoes what setup wrote: the user unit and the progress record, behind a plan digest.

A pretend account (tests/user_unit_world.py) stands in for the home folder and systemctl; no real systemctl or sudo runs."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from forgecommand.worker import reset as worker_reset
from forgecommand.worker.main import build_parser
from forgecommand.worker.reset import ResetTarget, build_plan, run_reset
from forgecommand.worker.selftest import MODE_MODEL_HOST
from forgecommand.worker.setup import PROGRESS_NAME, read_progress, write_progress
from tests.user_unit_world import FakeAccount, fake_account

MACHINE = "example-machine"
UNIT_TEXT = "[Unit]\nDescription=ForgeCommand worker (example-machine)\n"
UNIT_NAME = f"forgecommand-worker-{MACHINE}.service"
SYSTEM_UNIT = "forgecommand-worker.service"


class ResetCase(unittest.TestCase):
    def setUp(self) -> None:
        self.account: FakeAccount = fake_account(self)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(os.path.realpath(self.temp.name))
        self.root = self.base / "root"
        self.mounts: list[str] | None = []
        self.services_present = False
        self.account.states = ["inactive"]

    def target(self) -> ResetTarget:
        return ResetTarget(unit=self.account.target, mounts=lambda: self.mounts, lexists=lambda path: self.services_present or os.path.lexists(path))

    def record(self, unit_text: str | None = UNIT_TEXT, *, machine_id: str | None = MACHINE, step: str = "unit-written") -> str | None:
        if unit_text is None:
            write_progress(self.root, step="enrolled", mode=MODE_MODEL_HOST, machine_id=machine_id)
            return None
        sha = hashlib.sha256(UNIT_TEXT.encode()).hexdigest()
        write_progress(self.root, step=step, mode=MODE_MODEL_HOST, machine_id=machine_id, unit={"name": UNIT_NAME, "sha256": sha})
        path = self.account.unit_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(unit_text, encoding="utf-8")
        return sha

    def args(self, **kw: object) -> argparse.Namespace:
        base = {"root": str(self.root), "json": False, "plan": False, "confirm": None}
        base.update(kw)
        return argparse.Namespace(**base)

    def run_it(self, **kw: object) -> tuple[int, str]:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = run_reset(self.args(**kw), target=self.target())
        return code, buffer.getvalue()

    def digest(self) -> str:
        return worker_reset._digest_of(build_plan(self.root, self.target()))

    def confirm(self) -> tuple[int, str]:
        return self.run_it(confirm=self.digest())

    def progress_exists(self) -> bool:
        return (self.root / PROGRESS_NAME).exists()


class UnitTests(ResetCase):
    def test_a_matching_unit_is_removed_in_order_and_the_record_goes_last(self) -> None:
        self.record()
        code, text = self.confirm()
        self.assertEqual(code, 0, text)
        self.assertIn("RESET_DONE", text)
        self.assertFalse(self.account.unit_path().exists())
        self.assertFalse(self.progress_exists())
        self.assertEqual(self.account.commands(), [f"systemctl --user stop {UNIT_NAME}", f"systemctl --user disable {UNIT_NAME}", f"systemctl --user is-active {UNIT_NAME}", "systemctl --user daemon-reload"])

    def test_a_changed_unit_is_kept_listed_and_the_record_stays(self) -> None:
        self.record()
        self.account.unit_path().write_text(UNIT_TEXT + "Environment=EDITED=1\n", encoding="utf-8")
        plan_code, plan = self.run_it(plan=True)
        self.assertEqual(plan_code, 4)
        self.assertRegex(plan, rf"KEEP\s+{self.account.unit_path()}")
        code, text = self.confirm()
        self.assertEqual(code, 1)
        self.assertIn("RESET_PARTIAL", text)
        self.assertTrue(self.account.unit_path().exists())
        self.assertTrue(self.progress_exists())
        self.assertNotIn("systemctl --user daemon-reload", self.account.commands())

    def test_still_active_keeps_everything(self) -> None:
        self.record()
        self.account.states = ["active"]
        code, text = self.confirm()
        self.assertEqual(code, 1)
        self.assertIn("RESET_PARTIAL", text)
        self.assertIn("still active", text)
        self.assertTrue(self.account.unit_path().exists())
        self.assertTrue(self.progress_exists())
        self.assertNotIn("systemctl --user daemon-reload", self.account.commands())

    def test_no_user_manager_keeps_everything(self) -> None:
        self.record()
        self.account.fail["systemctl --user stop"] = (1, "Failed to connect to bus: No medium found")
        code, text = self.confirm()
        self.assertEqual(code, 1)
        self.assertIn("RESET_PARTIAL", text)
        self.assertIn("no user service manager", text)
        self.assertTrue(self.account.unit_path().exists())
        self.assertTrue(self.progress_exists())
        self.assertEqual(self.account.commands(), [f"systemctl --user stop {UNIT_NAME}"])

    def test_systemctl_missing_keeps_everything(self) -> None:
        self.record()
        self.account.fail["systemctl --user stop"] = (127, "systemctl: No such file or directory")
        code, text = self.confirm()
        self.assertEqual(code, 1)
        self.assertTrue(self.account.unit_path().exists())
        self.assertTrue(self.progress_exists())

    def test_a_failed_disable_keeps_the_file(self) -> None:
        self.record()
        self.account.fail["systemctl --user disable"] = (1, "Access denied")
        code, text = self.confirm()
        self.assertEqual(code, 1)
        self.assertTrue(self.account.unit_path().exists())
        self.assertTrue(self.progress_exists())
        self.assertNotIn(f"systemctl --user is-active {UNIT_NAME}", self.account.commands())

    def test_a_failed_reload_is_partial_and_keeps_the_record(self) -> None:
        self.record()
        self.account.fail["systemctl --user daemon-reload"] = (1, "Connection reset")
        code, text = self.confirm()
        self.assertEqual(code, 1)
        self.assertIn("RESET_PARTIAL", text)
        self.assertFalse(self.account.unit_path().exists())
        self.assertTrue(self.progress_exists())

    def test_the_record_is_cleared_only_after_the_last_command(self) -> None:
        self.record()
        seen: list[bool] = []
        self.account.on["systemctl --user daemon-reload"] = lambda _argv: seen.append(self.progress_exists())
        self.confirm()
        self.assertEqual(seen, [True])
        self.assertFalse(self.progress_exists())

    def test_a_unit_that_is_already_gone_finishes_cleanly(self) -> None:
        self.record()
        self.account.unit_path().unlink()
        code, text = self.confirm()
        self.assertEqual(code, 0, text)
        self.assertFalse(self.progress_exists())

    def test_a_unit_that_is_a_link_is_never_removed(self) -> None:
        self.record()
        path = self.account.unit_path()
        path.unlink()
        other = self.base / "elsewhere"
        other.write_text(UNIT_TEXT, encoding="utf-8")
        path.symlink_to(other)
        code, _text = self.confirm()
        self.assertEqual(code, 1)
        self.assertTrue(other.exists())
        self.assertTrue(path.is_symlink())
        self.assertTrue(self.progress_exists())


class PlanTests(ResetCase):
    def test_plan_changes_nothing_and_runs_nothing(self) -> None:
        self.record()
        code, text = self.run_it(plan=True)
        self.assertEqual(code, 4)
        self.assertEqual(self.account.calls, [])
        self.assertTrue(self.account.unit_path().exists())
        self.assertTrue(self.progress_exists())
        self.assertRegex(text, rf"REMOVE\s+{self.account.unit_path()}")
        self.assertRegex(text, rf"REMOVE\s+{self.root / PROGRESS_NAME}")
        self.assertIn(f"Plan digest: {self.digest()}", text)

    def test_a_digest_mismatch_refuses_and_changes_nothing(self) -> None:
        self.record()
        code, text = self.run_it(confirm="0" * 64)
        self.assertEqual(code, 1)
        self.assertIn("RESET_REFUSED", text)
        self.assertEqual(self.account.calls, [])
        self.assertTrue(self.account.unit_path().exists())

    def test_a_unit_edited_after_the_plan_refuses(self) -> None:
        self.record()
        digest = self.digest()
        self.account.unit_path().write_text("edited\n", encoding="utf-8")
        code, text = self.run_it(confirm=digest)
        self.assertEqual(code, 1)
        self.assertIn("RESET_REFUSED", text)
        self.assertEqual(self.account.calls, [])

    def test_json_plan_carries_the_digest(self) -> None:
        self.record()
        _code, text = self.run_it(plan=True, json=True)
        self.assertEqual(json.loads(text)["digest"], self.digest())

    def test_the_parser_wants_exactly_one_of_plan_and_confirm(self) -> None:
        parser = build_parser()
        self.assertTrue(parser.parse_args(["reset", "--plan"]).plan)
        self.assertEqual(parser.parse_args(["reset", "--confirm", "abc"]).confirm, "abc")
        for bad in (["reset"], ["reset", "--plan", "--confirm", "abc"]):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                parser.parse_args(bad)


class ReleaseFolderTests(ResetCase):
    """``reset --plan`` names the worker's release folders (the installer's folders under the data home), failed and ``.old`` ones too, and prints the command that removes each."""

    def folders(self) -> dict[str, Path]:
        area = self.account.home / ".local" / "share" / "forgecommand-worker"
        made = {}
        for name, marker in (("forgecommand-1.0.0", True), ("forgecommand-0.9.0.old", True), ("forgecommand-0.9.5", False)):
            folder = area / name
            folder.mkdir(parents=True)
            if marker:
                (folder / "INSTALLED").write_text("marker\n")
            made[name] = folder
        return made

    def test_the_plan_lists_every_release_folder_and_prints_its_removal_command(self) -> None:
        self.record()
        made = self.folders()
        code, text = self.run_it(plan=True)
        self.assertEqual(code, 4)
        for folder in made.values():
            self.assertRegex(text, rf"KEEP\s+{folder}\b")
            self.assertIn(f"rm -rf --one-file-system -- {folder}", text)
        self.assertTrue(all(folder.exists() for folder in made.values()))

    def test_the_release_folders_are_part_of_the_plan_digest(self) -> None:
        self.record()
        before = self.digest()
        self.folders()
        self.assertNotEqual(before, self.digest())


class NoRecordTests(ResetCase):
    def test_no_record_stops_and_removes_nothing_but_still_prints_the_manual_line(self) -> None:
        self.root.mkdir()
        code, text = self.confirm()
        self.assertEqual(code, 0, text)
        self.assertEqual(self.account.calls, [])
        self.assertIn(f"rm -rf --one-file-system -- {self.root}", text)
        self.assertNotIn("sudo", text)

    def test_a_record_without_a_unit_changes_nothing(self) -> None:
        self.record(None)
        before = read_progress(self.root)
        code, text = self.confirm()
        self.assertEqual(code, 0, text)
        self.assertEqual(self.account.calls, [])
        self.assertEqual(read_progress(self.root), before)
        self.assertIn(f"rm -rf --one-file-system -- {self.root}", text)

    def test_an_unreadable_record_is_left_alone(self) -> None:
        self.root.mkdir()
        (self.root / PROGRESS_NAME).write_text("{}", encoding="utf-8")
        os.chmod(self.root / PROGRESS_NAME, 0o644)
        code, _text = self.confirm()
        self.assertEqual(code, 0)
        self.assertTrue(self.progress_exists())


class ManualLineTests(ResetCase):
    def test_the_services_line_needs_a_machine_id_and_an_existing_file(self) -> None:
        line = f"sudo rm -- /etc/forgecommand-worker/machines/{MACHINE}/services.json"
        self.record()
        self.assertNotIn(line, "\n".join(build_plan(self.root, self.target())["manual"]))
        self.services_present = True
        self.assertIn(line, build_plan(self.root, self.target())["manual"])
        self.record(None, machine_id=None)
        self.assertNotIn("sudo", "\n".join(build_plan(self.root, self.target())["manual"]))

    def test_the_services_line_is_printed_never_run(self) -> None:
        self.record()
        self.services_present = True
        _code, text = self.confirm()
        self.assertIn(f"sudo rm -- /etc/forgecommand-worker/machines/{MACHINE}/services.json", text)
        self.assertTrue(all(call[0] == "systemctl" for call in self.account.calls))

    def test_a_symlinked_root_gets_no_rm_line(self) -> None:
        real = self.base / "real"
        real.mkdir()
        self.root.symlink_to(real)
        plan = build_plan(self.root, self.target())
        self.assertEqual(plan["manual"], [])
        self.assertIn("symbolic link", " ".join(plan["notes"]))

    def test_a_root_under_a_symlinked_parent_gets_no_rm_line(self) -> None:
        real = self.base / "real"
        (real / "root").mkdir(parents=True)
        (self.base / "link").symlink_to(real)
        plan = build_plan(self.base / "link" / "root", self.target())
        self.assertEqual(plan["manual"], [])

    def test_a_mount_under_the_root_gets_no_rm_line(self) -> None:
        self.root.mkdir()
        self.mounts = ["/", str(self.root / "models")]
        plan = build_plan(self.root, self.target())
        self.assertEqual(plan["manual"], [])
        self.assertIn("mount point", " ".join(plan["notes"]))

    def test_an_unreadable_mount_table_gets_no_rm_line(self) -> None:
        self.root.mkdir()
        self.mounts = None
        self.assertEqual(build_plan(self.root, self.target())["manual"], [])

    def test_home_and_the_top_of_the_file_system_get_no_rm_line(self) -> None:
        self.assertEqual(build_plan(Path("/"), self.target())["manual"], [])
        home = Path(os.path.realpath(self.account.home))
        self.assertEqual(build_plan(home, self.target())["manual"], [])

    def test_a_root_that_contains_home_gets_no_rm_line(self) -> None:
        home = Path(os.path.realpath(self.account.home))
        plan = build_plan(home.parent, self.target())
        self.assertEqual(plan["manual"], [])
        self.assertIn("contains it", " ".join(plan["notes"]))

    def test_a_root_that_contains_the_unit_folder_gets_no_rm_line(self) -> None:
        elsewhere = self.base / "config-home"
        (elsewhere / "systemd" / "user").mkdir(parents=True)
        self.account.env["XDG_CONFIG_HOME"] = str(elsewhere)
        plan = build_plan(elsewhere, self.target())
        self.assertEqual(plan["manual"], [])
        self.assertIn("user units", " ".join(plan["notes"]))

    def test_a_root_that_contains_the_machine_wide_settings_gets_no_rm_line(self) -> None:
        self.assertEqual(build_plan(Path("/etc"), self.target())["manual"], [])

    def test_the_note_is_right_with_and_without_a_services_list(self) -> None:
        self.root.mkdir()
        self.assertNotIn("shown above", " ".join(build_plan(self.root, self.target())["notes"]))
        self.record()
        self.services_present = True
        self.assertIn("shown above", " ".join(build_plan(self.root, self.target())["notes"]))

    def test_a_clean_root_gets_the_rm_line(self) -> None:
        self.root.mkdir()
        self.assertEqual(build_plan(self.root, self.target())["manual"], [f"rm -rf --one-file-system -- {self.root}"])


class NeverTheSystemUnitTests(ResetCase):
    def test_no_command_or_printed_line_names_the_system_unit_or_another_worker_unit(self) -> None:
        self.record()
        self.services_present = True
        for scenario in ("ok", "active", "changed"):
            self.account.calls.clear()
            self.record()
            self.account.states = ["active"] if scenario == "active" else ["inactive"]
            if scenario == "changed":
                self.account.unit_path().write_text("edited\n", encoding="utf-8")
            plan = build_plan(self.root, self.target())
            _code, text = self.confirm()
            for argv in self.account.calls:
                self.assertEqual(argv[:2], ["systemctl", "--user"])
                self.assertTrue(argv[-1] == UNIT_NAME or argv[-1] == "daemon-reload", argv)
            for line in plan["manual"]:
                self.assertNotIn(SYSTEM_UNIT, line)
                self.assertNotIn("rmtree", line)
            self.assertNotIn(SYSTEM_UNIT, text, scenario)

    def test_the_other_files_under_etc_and_other_units_are_untouched(self) -> None:
        self.record()
        other = self.account.unit_path("another-machine")
        other.write_text("other\n", encoding="utf-8")
        self.confirm()
        self.assertTrue(other.exists())


if __name__ == "__main__":
    unittest.main()
