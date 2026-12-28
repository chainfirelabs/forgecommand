"""A state folder on unqualified storage (overlayfs): the wizard refuses before it writes, and reset still works to undo an install (HO-INST-01).  Fake filesystem type, no service manager."""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, config_seed

OVERLAYFS = 0x794C7630


def run_cli(argv: list[str], home: Path, magic: int | None = OVERLAYFS) -> tuple[int, str, str]:
    """The real CLI in this process as a native install with HOME in a scratch folder; ``magic`` fakes the statfs type."""
    from forgecommand import setup_reset
    out, err = io.StringIO(), io.StringIO()
    environment = {key: value for key, value in os.environ.items() if key not in ("FORGECOMMAND_PACKAGED_INSTALL", "FORGECOMMAND_SEED", "XDG_STATE_HOME", "XDG_CONFIG_HOME")}
    environment["HOME"] = str(home)
    for name, folder in (("XDG_STATE_HOME", ".local/state"), ("XDG_CONFIG_HOME", ".config"), ("XDG_DATA_HOME", ".local/share"), ("XDG_CACHE_HOME", ".cache")):
        environment[name] = str(home / folder)       # every default location is inside the scratch home: nothing under the real home is read or removed
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, environment, clear=True))
        stack.enter_context(patch.object(config_seed, "filesystem_magic", return_value=magic))
        stack.enter_context(patch.object(setup_reset, "run_systemctl", lambda argv, env: (1, "Failed to connect to bus: No such file or directory")))     # never a real service manager
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(err))
        try:
            status = cli.main(argv)
        except SystemExit as exc:
            status = exc.code if isinstance(exc.code, int) else 1
    return status, out.getvalue(), err.getvalue()


class UnqualifiedStateFolder(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Path(self.directory.name)

    def test_the_wizard_refuses_before_anything_is_written_even_while_the_state_folder_does_not_exist(self) -> None:
        self.assertFalse((self.home / ".local" / "state").exists())
        with patch("forgecommand.setup_wizard.run_from_arguments", side_effect=AssertionError("the wizard must not start")) as wizard:
            status, _out, err = run_cli(["setup", "wizard", "--plain"], self.home)
        self.assertFalse(wizard.called)
        self.assertEqual(78, status, err)
        self.assertIn("unsupported storage", err)
        self.assertIn("overlayfs", err)
        self.assertIn(str(self.home / ".local" / "state" / "forgecommand"), err, "it names the folder the wizard would write")
        self.assertIn("FORGECOMMAND_ROOT", err, "the next step names what the wizard honours")
        self.assertIn("Nothing was changed", err)
        self.assertEqual([], [path for path in self.home.rglob("*")], "nothing was created")

    def test_the_wizard_resume_is_refused_the_same_way(self) -> None:
        with patch("forgecommand.setup_wizard.run_from_arguments", side_effect=AssertionError("the wizard must not start")):
            status, _out, err = run_cli(["setup", "wizard", "--resume", "--plain"], self.home)
        self.assertEqual(78, status, err)
        self.assertIn(str(self.home / ".local" / "state" / "forgecommand"), err)

    def test_the_wizard_checks_the_folder_forgecommand_root_names(self) -> None:
        elsewhere = self.home / "elsewhere"
        with patch.dict(os.environ, {"FORGECOMMAND_ROOT": str(elsewhere)}), patch("forgecommand.setup_wizard.run_from_arguments", side_effect=AssertionError("the wizard must not start")):
            status, _out, err = run_cli(["setup", "wizard", "--plain"], self.home)
        self.assertEqual(78, status, err)
        self.assertIn(str(elsewhere), err)

    def test_reset_plan_runs_on_unqualified_storage_and_writes_nothing(self) -> None:
        root = self.home / "state"
        root.mkdir()
        status, out, err = run_cli(["--root", str(root), "--json", "setup", "reset", "--plan"], self.home)
        self.assertEqual(4, status, err + out)
        self.assertEqual("PLAN", json.loads(out)["status"])
        self.assertEqual([], list(root.rglob("*")), "the state tree is untouched")

    def test_reset_confirm_runs_on_unqualified_storage(self) -> None:
        root = self.home / "state"
        root.mkdir()
        _status, out, _err = run_cli(["--root", str(root), "--json", "setup", "reset", "--plan"], self.home)
        digest = json.loads(out)["digest"]
        status, out, err = run_cli(["--root", str(root), "--json", "setup", "reset", "--confirm", digest], self.home)
        self.assertEqual(0, status, err + out)
        self.assertIn(json.loads(out)["status"], {"RESET", "RESET_PARTIAL"})


if __name__ == "__main__":
    unittest.main()
