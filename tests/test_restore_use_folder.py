"""FC-SOURCE-RESTORE: ``forgecommand restore use-folder`` points the installed user service at a restored folder.

A real backup (with configuration) and a real ``restore apply --into`` build the folder; the service runs through a fake runner (no real systemctl);
the home, state and config folders are a scratch area.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest import mock

from forgecommand import backups, cli, restore_use_folder as ruf
from forgecommand.config import Settings
from tests import fast_fixtures
from tests.test_operations import OperationsWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FakeService:
    def __init__(self, fail_on: str | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail_on = fail_on

    def __call__(self, argv: list[str], env: dict[str, str]) -> tuple[int, str]:
        self.calls.append(argv[1:])
        return (1, "boom") if self.fail_on and self.fail_on in argv else (0, "")


class UseFolderWorld(OperationsWorld):
    def setUp(self) -> None:
        super().setUp()
        home = Path(self.temp.name) / "home"
        self.unit_dir = home / ".config/systemd/user"
        self.unit_dir.mkdir(parents=True)
        env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"), "XDG_STATE_HOME": str(home / ".local/state")}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.write_unit(self.root)
        self.service = FakeService()
        service_patch = mock.patch.object(ruf, "run_service", self.service)
        service_patch.start()
        self.addCleanup(service_patch.stop)
        self.runtime = Path(self.settings().database).parent.parent
        (self.runtime / "state" / "machine-ca").mkdir(parents=True)
        (self.runtime / "state" / "machine-ca" / "ca.key").write_text("secret-ca")
        (self.runtime / "state" / "machine-ca").chmod(0o700)
        (self.runtime / "state" / "machine-ca" / "ca.key").chmod(0o600)
        (self.runtime / "state" / "credential-key").write_text("secret-key")
        (self.runtime / "state" / "credential-key").chmod(0o600)
        (self.runtime / "requests").mkdir()
        (self.runtime / "requests" / "r1.json").write_text("{}")
        (self.runtime / "requests").chmod(0o700)
        self.folder = self.restore_here()

    def write_unit(self, root: Path) -> None:
        (self.unit_dir / ruf.UNIT_NAME).write_text(
            f"[Unit]\nDescription=ForgeCommand (loopback)\n\n[Service]\nType=simple\nExecStart=/home/x/.local/bin/forgecommand --root {root} serve --host 127.0.0.1 --port 8765\n")

    def restore_here(self, name: str = "controller-restored", *, config: bool = True) -> Path:
        result = backups.create_backup(self.settings(), include_config=config)
        target = Path(self.temp.name) / name
        plan = backups.restore_plan(result["backup"], target, local_root=self.root)
        backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
        return target

    def run_cli(self, *arguments: str, answer: str | None = None) -> tuple[int, str]:
        output = io.StringIO()   # stdout and stderr together: the plan lines go to stderr when the result is JSON
        ask = mock.patch("forgecommand.terminal_input.terminal_ask", side_effect=(lambda _q: answer or "")) if answer is not None else contextlib.nullcontext()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output), ask:
            code = cli.main(["restore", "use-folder", *arguments])
        return code, output.getvalue()

    def audit_events(self, root: Path) -> list[str]:
        with closing(sqlite3.connect(Path(Settings.from_root(root).database))) as connection:
            return [row[0] for row in connection.execute("SELECT event_type FROM audit_events")]


class UseFolderTests(UseFolderWorld):
    def test_plan_exits_4_and_changes_nothing(self) -> None:
        code, text = self.run_cli(str(self.folder), "--plan")
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, 4)
        self.assertEqual(4, code)
        for word in ("state/machine-ca", "state/credential-key", "requests", "before-restore-", "Emergency stop", "ON"):
            self.assertIn(word, text)
        self.assertTrue((self.root / "config").is_dir() and self.folder.is_dir())
        self.assertEqual([], self.service.calls)
        self.assertEqual([], [p for p in self.root.parent.iterdir() if "before-restore" in p.name])

    def test_declining_changes_nothing(self) -> None:
        code, text = self.run_cli(str(self.folder), answer="n")
        self.assertEqual(0, code)
        self.assertIn("Nothing was changed", text)
        self.assertEqual([], self.service.calls)
        self.assertTrue(self.folder.is_dir())

    def test_swap_carries_items_with_modes_keeps_restored_and_records_history(self) -> None:
        (self.folder / ".runtime" / "requests").mkdir(parents=True, exist_ok=True)
        (self.folder / ".runtime" / "requests" / "own.json").write_text("restored")
        old_runtime_marker = self.root / "marker.txt"
        old_runtime_marker.write_text("old root")
        code, text = self.run_cli(str(self.folder), "--yes", "--reason", "drill")
        self.assertEqual(0, code, text)
        self.assertEqual([["--user", "stop", ruf.UNIT_NAME], ["--user", "start", ruf.UNIT_NAME]], self.service.calls)
        asides = [p for p in self.root.parent.iterdir() if ".before-restore-" in p.name]
        self.assertEqual(1, len(asides))
        self.assertEqual("old root", (asides[0] / "marker.txt").read_text())
        self.assertFalse(self.folder.exists())
        self.assertFalse((self.root / "marker.txt").exists())
        runtime = ruf._runtime(self.root)
        self.assertEqual("secret-ca", (runtime / "state/machine-ca/ca.key").read_text())
        self.assertEqual(0o700, (runtime / "state/machine-ca").stat().st_mode & 0o777)
        self.assertEqual(0o600, (runtime / "state/machine-ca/ca.key").stat().st_mode & 0o777)
        self.assertEqual(0o600, (runtime / "state/credential-key").stat().st_mode & 0o777)
        self.assertEqual("restored", (runtime / "requests/own.json").read_text())      # kept as restored
        self.assertEqual("{}", (runtime / "requests/r1.json").read_text())      # (USE-09: the backup holds the request records, so the restore wrote it)
        self.assertIn("requests", json.loads(text[text.index("{"):])["kept_as_restored"])
        self.assertIn(ruf.EVENT, self.audit_events(self.root))
        self.assertIn(f"forgecommand restore use-folder {asides[0]}", text)
        self.assertIn("clear-emergency-stop", text)

    def test_config_files_absent_in_the_folder_are_carried(self) -> None:
        folder = self.restore_here("no-config", config=False)
        (folder / "config").mkdir(exist_ok=True)
        self.assertTrue(self.run_cli(str(folder), "--plan")[0] == 4)
        code, text = self.run_cli(str(folder), "--yes")
        self.assertEqual(0, code, text)
        self.assertTrue((self.root / "config" / "controller.json").is_file())

    def test_no_carry_lists_and_copies_nothing(self) -> None:
        code, text = self.run_cli(str(self.folder), "--yes", "--no-carry")
        self.assertEqual(0, code, text)
        self.assertIn("Not carried over", text)
        self.assertFalse((ruf._runtime(self.root) / "state/machine-ca").exists())

    def test_the_way_back_works(self) -> None:
        self.assertEqual(0, self.run_cli(str(self.folder), "--yes")[0])
        aside = next(p for p in self.root.parent.iterdir() if ".before-restore-" in p.name)
        (aside / "mark").write_text("x")
        code, text = self.run_cli(str(aside), "--yes")
        self.assertEqual(0, code, text)
        self.assertTrue((self.root / "mark").exists())
        self.assertEqual(1, len([p for p in self.root.parent.iterdir() if ".before-restore-" in p.name]))   # the first aside is now the root; the restored root is the new aside

    def test_a_failed_second_rename_puts_the_original_back(self) -> None:
        real = os.rename
        def flaky(source: object, destination: object) -> None:
            if Path(str(source)) == self.folder:
                raise OSError(18, "boom")
            real(source, destination)
        (self.root / "marker.txt").write_text("old root")
        with mock.patch("os.rename", flaky):
            code, text = self.run_cli(str(self.folder), "--yes")
        self.assertNotEqual(0, code)
        self.assertIn("old root is back", text)
        self.assertEqual("old root", (self.root / "marker.txt").read_text())
        self.assertTrue(self.folder.is_dir())
        self.assertEqual("start", self.service.calls[-1][1])

    def test_a_service_that_will_not_stop_changes_nothing(self) -> None:
        self.service.fail_on = "stop"
        code, _ = self.run_cli(str(self.folder), "--yes")
        self.assertNotEqual(0, code)
        self.assertTrue(self.folder.is_dir())


class RefusalTests(UseFolderWorld):
    def refused(self, *arguments: str) -> str:
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = cli.main(["restore", "use-folder", *arguments, "--plan"])
        self.assertEqual(1, code, output.getvalue())
        self.assertEqual([], self.service.calls)
        self.assertTrue(self.folder.is_dir() and self.root.is_dir())
        return output.getvalue()

    def test_no_unit(self) -> None:
        (self.unit_dir / ruf.UNIT_NAME).unlink()
        self.assertIn("No ForgeCommand service is installed", self.refused(str(self.folder)))

    def test_unit_not_ours(self) -> None:
        (self.unit_dir / ruf.UNIT_NAME).write_text("[Service]\nExecStart=/usr/bin/other --root /x\n")
        self.assertIn("not one ForgeCommand's setup wrote", self.refused(str(self.folder)))

    def test_same_folder(self) -> None:
        self.assertIn("already the folder the service runs", self.refused(str(self.root)))

    def test_not_a_restored_controller(self) -> None:
        empty = Path(self.temp.name) / "empty"
        empty.mkdir()
        self.assertIn("not a restored controller", self.refused(str(empty)))

    def test_a_link(self) -> None:
        link = Path(self.temp.name) / "link"
        link.symlink_to(self.folder)
        self.assertIn("is a link", self.refused(str(link)))

    def test_other_filesystem(self) -> None:
        with mock.patch.object(ruf, "_same_device", return_value=False):
            self.assertIn("estore into a folder beside the root", self.refused(str(self.folder)))
