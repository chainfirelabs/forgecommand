"""USE-02 and USE-03: a mistyped command gets one short refusal, and a missing controller root is said once with the way to install."""
from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli


def run_main(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            status = cli.main(list(argv))
        except SystemExit as exit_:
            status = int(exit_.code or 0)
    return status, out.getvalue(), err.getvalue()


class MistypedCommandTests(unittest.TestCase):
    def test_a_close_typo_names_the_command(self) -> None:
        status, _out, err = run_main("stat")
        self.assertEqual(2, status)
        lines = err.strip().splitlines()
        self.assertIn("forgecommand: 'stat' is not a command. Did you mean:", lines[-2])
        self.assertIn("status", lines[-2])
        self.assertEqual("Run forgecommand --help to see the commands.", lines[-1])
        self.assertNotIn("invalid choice", err)
        self.assertLess(len(err), 400)

    def test_no_close_match_leaves_out_the_suggestion(self) -> None:
        status, _out, err = run_main("zzqqxx")
        self.assertEqual(2, status)
        self.assertIn("forgecommand: 'zzqqxx' is not a command.\n", err)
        self.assertNotIn("Did you mean", err)
        self.assertIn("Run forgecommand --help to see the commands.", err)
        self.assertLess(len(err), 400)

    def test_at_most_three_suggestions(self) -> None:
        _status, _out, err = run_main("stat")
        said = err.split("Did you mean:")[1].splitlines()[0].rstrip("?").split(",")
        self.assertLessEqual(len(said), 3)

    def test_a_mistyped_subcommand_of_a_group_gets_the_same_refusal(self) -> None:
        status, _out, err = run_main("task", "lst")
        self.assertEqual(2, status)
        self.assertIn("is not a command.", err)
        self.assertIn("'lst'", err)
        self.assertIn("list", err)
        self.assertNotIn("invalid choice", err)
        self.assertLess(len(err), 400)

    def test_a_bad_option_value_still_lists_the_allowed_values(self) -> None:
        status, _out, err = run_main("backup", "schedule", "plan", "--every", "hourly")
        self.assertEqual(2, status)
        self.assertIn("hourly", err)
        self.assertIn("daily", err)
        self.assertIn("weekly", err)
        self.assertNotIn("is not a command", err)

    def test_a_hidden_command_is_never_suggested(self) -> None:
        with patch.object(cli, "_HIDDEN_COMMANDS", frozenset({"status"})):
            _status, _out, err = run_main("stat")
        self.assertNotIn("status", err.split("Did you mean:")[1] if "Did you mean:" in err else "")

    def test_other_argparse_errors_are_unchanged(self) -> None:
        status, _out, err = run_main("status", "--no-such-option")
        self.assertEqual(2, status)
        self.assertIn("unrecognized arguments", err)


class MissingRootTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        patcher = patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.missing = Path(self._tmp.name) / "no-such-root"

    def test_the_refusal_says_the_path_once_and_how_to_install(self) -> None:
        status, out, _err = run_main("--root", str(self.missing), "status")
        self.assertEqual(1, status)
        self.assertEqual(1, out.count(str(self.missing)))
        self.assertIn("or run ./install.sh from the ForgeCommand source folder to install one (the install guide is docs/guides/install.md)", out)
        self.assertNotIn("install the workstation first", out)
        self.assertIn("CONTROLLER_ROOT_MISSING", out)

    def test_next_steps_list_both_ways_forward(self) -> None:
        _status, out, _err = run_main("--root", str(self.missing), "status")
        steps = out.split("What to do next:")[1]
        self.assertIn("1. ", steps)
        self.assertIn("2. ", steps)
        self.assertIn("--root", steps)
        self.assertIn("./install.sh", steps)

    def test_the_not_logged_note_does_not_repeat_the_reason(self) -> None:
        _status, out, _err = run_main("--root", str(self.missing), "status")
        self.assertIn("(Result not logged: there is no controller root to log to.)", out)
        self.assertEqual(1, out.count(str(self.missing)))

    def test_doctor_uses_the_same_code(self) -> None:
        status, out, _err = run_main("--root", str(self.missing), "doctor")
        self.assertEqual(1, status)
        self.assertIn("CONTROLLER_ROOT_MISSING", out)
        self.assertNotIn("DOCTOR_UNAVAILABLE", out)
        self.assertEqual(1, out.count(str(self.missing)))


if __name__ == "__main__":
    unittest.main()
