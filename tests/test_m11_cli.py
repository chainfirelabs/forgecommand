"""M11-CLI: the command line never shows a traceback, a mistyped backup verb writes nothing,
every argument has help text, and no former product or model name reaches a user."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import forgecommand.cli as cli
from tests import fast_fixtures

REPO = Path(__file__).resolve().parents[1]

# Read-only commands that read the configuration and/or the database.
READ_ONLY = (
    ("status",), ("doctor",), ("task", "list"), ("task", "show", "nope"), ("events",),
    ("repo", "list"), ("backup", "verify", "nowhere"), ("objective", "list"),
)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def run(root: Path, *words: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(["--root", str(root), *words])
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


class Roots(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.home = base / "home"
        self.home.mkdir()
        env = mock.patch.dict(os.environ, {"HOME": str(self.home), "FORGECOMMAND_DEBUG": ""}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        self.placeholder = base / "placeholder"
        shutil.copytree(REPO / "config", self.placeholder / "config")
        (self.placeholder / ".runtime" / "state").mkdir(parents=True)
        self.valid = base / "valid"
        shutil.copytree(REPO / "config", self.valid / "config")
        controller = self.valid / "config" / "controller.json"
        controller.write_text(controller.read_text().replace("/absolute/path/CHANGE_ME/omp-config", str(base)).replace("/absolute/path/CHANGE_ME/omp", "/usr/bin/true"))
        (self.valid / ".runtime" / "state").mkdir(parents=True)
        shutil.copyfile(fast_fixtures.template_database(), self.valid / ".runtime" / "state" / "controller.sqlite3")
        self.garbage = base / "garbage"
        shutil.copytree(self.valid / "config", self.garbage / "config")
        state = self.garbage / ".runtime" / "state"
        state.mkdir(parents=True)
        (state / "controller.sqlite3").write_bytes(b"this is not a database " * 400)


class NoTracebackTests(Roots):
    def check(self, root: Path) -> None:
        for words in READ_ONLY:
            with self.subTest(root=root.name, words=" ".join(words)):
                try:
                    code, out, err = run(root, "--json", *words)
                except Exception as exc:  # noqa: BLE001 - this is the failure being tested
                    self.fail(f"{' '.join(words)} raised {type(exc).__name__}: {exc}")
                self.assertNotIn("Traceback", out + err)
                if code != 0:
                    self.assertIn(code, (1, 3), f"{words}: exit {code}: {(out + err)[:300]}")
                    json.loads(out)

    def test_placeholder_configuration_root(self) -> None:
        self.check(self.placeholder)

    def test_garbage_database_root(self) -> None:
        self.check(self.garbage)

    def test_unexpected_error_is_internal_error_exit_3(self) -> None:
        with mock.patch.object(cli, "_main", side_effect=RuntimeError("boom")):
            code, out, err = run(self.valid, "--json", "status")
        self.assertEqual(3, code)
        self.assertEqual("INTERNAL_ERROR", json.loads(out)["error"]["code"])
        self.assertNotIn("Traceback", out + err)

    def test_database_error_is_database_error_exit_3(self) -> None:
        import sqlite3
        with mock.patch.object(cli, "_main", side_effect=sqlite3.DatabaseError("file is not a database")):
            code, out, _err = run(self.placeholder, "--json", "task", "list")
        self.assertEqual(3, code)
        self.assertEqual("DATABASE_ERROR", json.loads(out)["error"]["code"])


class BackupVerbTests(Roots):
    def test_mistyped_verbs_refuse_and_write_nothing(self) -> None:
        cwd = Path(self.temp.name) / "cwd"
        cwd.mkdir()
        previous = Path.cwd()
        os.chdir(cwd)
        self.addCleanup(os.chdir, previous)
        for verb in ("list", "creat"):
            with self.subTest(verb=verb):
                code, out, err = run(self.valid, "backup", verb)
                self.assertNotEqual(0, code)
                self.assertEqual([], list(cwd.iterdir()), f"backup {verb} created a file")
                self.assertIn("verify", out + err)


class HelpWalkTests(unittest.TestCase):
    def test_every_argument_of_every_command_has_help(self) -> None:
        cli.build_parser()
        arguments = cli.recorded_arguments()
        missing = [f"{prog} {action.dest}" for prog, action in arguments if not (action.help or "").strip()]
        self.assertGreater(len({prog for prog, _action in arguments}), 100)    # the walk reached the sub-commands
        self.assertEqual([], missing, f"{len(missing)} without help, first: {missing[:15]}")


class NamesTests(Roots):
    def test_refusal_code_is_not_the_old_name(self) -> None:
        code, out, _err = run(self.valid, "--json", "task", "show", "nope")
        self.assertNotEqual(0, code)
        self.assertNotEqual("CONDUCTOR_ERROR", json.loads(out)["error"]["code"])

    def test_status_json_has_no_qwen_key(self) -> None:
        code, out, _err = run(self.valid, "--json", "status")
        self.assertNotIn("qwen", out.lower())


if __name__ == "__main__":
    unittest.main()
