"""L-CLI: the command-line Low findings from the pre-release review.

First-run refusals say what to do (HO-CLI-02, CLI-09), doctor stays quiet about other controllers' folders (HO-CLI-03),
usage errors are short and the top-level help is grouped (CLI-08), the user documents carry plain headings and working
anchors (CLI-10, CLI-11), the worker has --version (CLI-12), bare `gc` does not cite a version (CLI-13), and the exit-code
table lists every code the command line can return (CLI-14)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import forgecommand.cli as cli
from forgecommand import __version__, render, user_docs
from forgecommand.worker import main as worker_main
from tests import fast_fixtures

REPO = Path(__file__).resolve().parents[1]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def run(root: Path | None, *words: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    argv = [*(["--root", str(root)] if root is not None else []), *words]
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


class Roots(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        home = base / "home"
        home.mkdir()
        env = mock.patch.dict(os.environ, {"HOME": str(home), "FORGECOMMAND_DEBUG": "", "FORGECOMMAND_OUTPUT": "text"}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        self.empty = base / "empty"
        self.empty.mkdir()
        self.nodb = base / "nodb"          # a valid configuration, no state directory, no database
        shutil.copytree(REPO / "config", self.nodb / "config")
        controller = self.nodb / "config" / "controller.json"
        controller.write_text(controller.read_text().replace("/absolute/path/CHANGE_ME/omp-config", str(base)).replace("/absolute/path/CHANGE_ME/omp", "/usr/bin/true"))
        self.valid = base / "valid"
        shutil.copytree(self.nodb, self.valid)
        (self.valid / ".runtime" / "state").mkdir(parents=True)
        shutil.copyfile(fast_fixtures.template_database(), self.valid / ".runtime" / "state" / "controller.sqlite3")


class FirstRun(Roots):
    def test_doctor_on_a_root_without_a_database_says_start_the_controller(self) -> None:           # HO-CLI-02
        _, out, _ = run(self.nodb, "doctor")
        self.assertNotIn("upgrade plan", out)
        self.assertIn("start the controller once", out.lower())

    def test_account_create_without_a_state_folder_says_what_to_do(self) -> None:                    # HO-CLI-02
        _, out, _ = run(self.nodb, "account", "create", "x", "--role", "admin")
        self.assertIn("start the controller", out)

    def test_first_account_next_steps_name_the_setup_code(self) -> None:                             # HO-CLI-02
        text = render.render(("account", "create"), {"name": "Ann", "role": "admin", "first_account": True, "unattached_devices": []})
        self.assertIn("account setup-code", text)

    def test_a_folder_that_is_not_a_controller_root_names_the_wizard(self) -> None:                  # CLI-09
        code, out, err = run(self.empty, "status")
        self.assertEqual(1, code)
        self.assertNotIn("Errno", out + err)
        self.assertIn("forgecommand setup wizard", out)
        self.assertIn("--root", out)

    def test_a_missing_database_names_the_command_that_creates_it(self) -> None:                     # CLI-09
        _, out, _ = run(self.nodb, "status")
        self.assertIn("DATABASE_MISSING", out)
        self.assertIn("forgecommand serve", out)


class DoctorRunnerFolders(Roots):
    def test_other_controllers_folders_are_not_in_the_summary(self) -> None:                         # HO-CLI-03
        usage = SimpleNamespace(directories=0, bytes=0, live=0, dead=0, unknown=0, other_controllers=1403, other_controllers_bytes=39000000,
                                degraded=False, to_object=dict)
        with mock.patch("forgecommand.runner_cleanup.runner_usage", return_value=usage):
            _, out, _ = run(self.valid, "doctor", "--json")
        reasons = [check["reason"] for check in json.loads(out)["checks"] if check["check_id"] == "runtime.runner_directories"]
        self.assertEqual(1, len(reasons), out[:300])
        self.assertNotIn("1403", reasons[0])
        self.assertNotIn("usually left by tests", reasons[0])


class Usage(Roots):
    def test_a_late_usage_error_prints_the_subcommands_short_usage(self) -> None:                    # CLI-08
        code, _, err = run(self.valid, "pause", "--reason", "x")
        self.assertEqual(2, code)
        self.assertTrue(err.startswith("usage: forgecommand pause"), err[:200])
        self.assertNotIn("assistant-adapter", err)

    def test_a_missing_command_does_not_print_the_command_list_twice(self) -> None:                  # CLI-08
        code, _, err = run(None)
        self.assertEqual(2, code)
        self.assertLessEqual(err.count("assistant-adapter"), 0, err[:300])
        self.assertIn("COMMAND", err)

    def test_top_level_help_is_grouped(self) -> None:                                                # CLI-08
        _, out, _ = run(None, "--help")
        for heading in ("Start and status", "Work and review", "Administration"):
            self.assertIn(heading, out)
        self.assertIn("forgecommand COMMAND --help", out)

    def test_a_subcommand_usage_error_still_names_the_subcommand(self) -> None:                      # CLI-08
        _, _, err = run(self.valid, "task", "approve")
        self.assertTrue(err.startswith("usage: forgecommand task approve"), err[:200])


class Worker(unittest.TestCase):
    def test_worker_version(self) -> None:                                                           # CLI-12
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            worker_main.build_parser().parse_args(["--version"])
        self.assertEqual(0, caught.exception.code)
        self.assertIn(__version__, out.getvalue())


class BareGc(Roots):
    def test_bare_gc_points_at_plan_and_apply(self) -> None:                                         # CLI-13
        code, out, err = run(self.valid, "gc")
        self.assertEqual(1, code)
        self.assertIn("gc plan", out + err)
        self.assertNotIn("0.1", out + err)

    def test_gc_dry_run_still_previews(self) -> None:                                                # CLI-13
        code, out, _ = run(self.valid, "gc", "--dry-run")
        self.assertEqual(0, code)
        self.assertIn("Candidates", out)


def _manifest() -> list[str]:
    return [line.strip() for line in (REPO / "docs" / "USER-DOCS.txt").read_text().splitlines() if line.strip() and not line.startswith("#")]


def _headings(path: str) -> list[tuple[int, str, str]]:
    """(line, text, anchor) of every ## and ### heading outside code fences; the anchor is the heading slug, with -1, -2 on repeats counted over all headings."""
    found, fenced, seen = [], False, {}
    for number, line in enumerate((REPO / path).read_text().splitlines(), 1):
        if line.startswith("```"):
            fenced = not fenced
        match = None if fenced else re.match(r"^(#{1,6})[ \t]+(.*?)[ \t]*$", line)
        if match:
            text = match.group(2)
            base = user_docs.heading_slug(text.replace("`", ""))
            count = seen.get(base, 0)
            seen[base] = count + 1
            if len(match.group(1)) in (2, 3):
                found.append((number, text, base if count == 0 else f"{base}-{count}"))
    return found


class Documents(unittest.TestCase):
    def test_headings_carry_no_development_ids(self) -> None:                                        # CLI-10
        bad = [f"{path}:{number}: {text}" for path in _manifest() for number, text, _ in _headings(path)
               if re.search(r"\((?:FC-|Stage |P\d+-\d+)|ECO-D-|\bD-0\d\d\b", text)]
        self.assertEqual([], bad[:10], f"{len(bad)} headings carry development ids")

    def test_in_document_anchors_resolve(self) -> None:                                              # CLI-11
        shipped = set(_manifest())
        anchors = {path: {anchor for _, _, anchor in _headings(path)} for path in shipped}
        broken = []
        for path in sorted(shipped):
            for number, line in enumerate((REPO / path).read_text().splitlines(), 1):
                for target in re.findall(r"\]\(([^)\s]*#[^)\s]+)\)", line):
                    base, _, anchor = target.partition("#")
                    if re.match(r"^[a-z]+:", base):
                        continue
                    resolved = os.path.normpath(os.path.join(os.path.dirname(path), base)) if base else path
                    if resolved in shipped and anchor not in anchors[resolved]:
                        broken.append(f"{path}:{number} -> {target}")
        self.assertEqual([], broken)

    def test_setup_boundary_link_points_at_a_real_heading(self) -> None:                             # CLI-11
        text = (REPO / "docs" / "workstation-setup.md").read_text()
        self.assertNotIn("#initial-deployment-on-a-new-workstation", text)
        self.assertIn("(guides/install.md#install-with-one-command)", text)
        self.assertIn("install-with-one-command", {anchor for _, _, anchor in _headings("docs/guides/install.md")})

    def test_exit_code_table_lists_every_code_the_command_line_returns(self) -> None:                # CLI-14
        table = (REPO / "docs" / "guides" / "administer-from-the-cli.md").read_text()
        for code in (cli.EXIT_OK, cli.EXIT_REFUSED, cli.EXIT_USAGE, cli.EXIT_INTERNAL, cli.EXIT_CONFIRMATION_REQUIRED, 78):
            self.assertRegex(table, rf"(?m)^\| {code} \|", f"exit code {code} is missing from the table")


if __name__ == "__main__":
    unittest.main()
