"""The suite never looks for ForgeCommand's state, configuration or data in the folders of the person who runs it."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw

from tests import private_home

ROOT = Path(__file__).resolve().parents[1]
ELSEWHERE = "/nonexistent-person-home"      # outside every temporary folder, and not there: reading through it finds nothing
REPORT = "import json, os, tests; print(json.dumps({name: os.environ.get(name) for name in ('HOME', *tests.private_home.FOLDER_VARIABLES)}))"


class WizardSessionFolders(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)

    def session(self, env: dict[str, str] | None) -> sw.Session:
        return sw.Session(steps=[], look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.base / "wizard-state",
                          runner=sw.CommandRunner(env), interactive=False)

    def test_a_runner_given_an_empty_environment_resolves_every_folder_in_a_temporary_one(self) -> None:
        self.assertEqual([], private_home.folders_outside_temporary(sw.CommandRunner({}).environment))

    def test_a_runner_given_the_process_environment_resolves_every_folder_in_a_temporary_one(self) -> None:
        self.assertEqual([], private_home.folders_outside_temporary(sw.CommandRunner().environment))

    def test_the_dashboard_sentence_reads_the_listener_record_only_below_a_temporary_folder(self) -> None:
        asked: list[str] = []

        def settings(root: Path) -> None:       # the first read of the controller's folder; refusing it makes the sentence say there is no address
            asked.append(str(root))
            raise OSError("not read in this test")

        with mock.patch("forgecommand.config.Settings.from_root", side_effect=settings):
            self.session({"PATH": ""}).dashboard_sentence()       # no HOME; the empty PATH keeps the launcher lookup out of the person's folders
        self.assertEqual([True], [private_home.is_temporary(folder) for folder in asked], asked)

    def test_the_guard_fails_a_session_that_resolves_a_folder_outside_a_temporary_one(self) -> None:
        for env in ({"HOME": ELSEWHERE}, {"HOME": str(self.base), "XDG_STATE_HOME": ELSEWHERE}, {"HOME": str(self.base), "FORGECOMMAND_ROOT": ELSEWHERE}):
            with self.subTest(env=env), self.assertRaises(private_home.StateOutsideTemporaryFolder):
                self.session(env).dashboard_sentence()

    def test_a_session_in_a_temporary_home_or_with_a_given_sentence_is_let_through(self) -> None:
        self.assertIn("dashboard", self.session({"HOME": str(self.base), "PATH": ""}).dashboard_sentence())
        session = self.session({"HOME": ELSEWHERE})
        session.next_dashboard = "Then open the dashboard: https://example.test"
        self.assertEqual("Then open the dashboard: https://example.test", session.dashboard_sentence())


class PrivateHome(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)

    def imported(self, **folders: str) -> dict[str, str | None]:
        """The folder variables a new interpreter has after it imports the tests package."""
        env = {name: value for name, value in os.environ.items() if name not in private_home.FOLDER_VARIABLES}
        env.update(folders)
        env["PYTHONPATH"] = os.pathsep.join(["src", os.environ.get("PYTHONPATH", "")])
        done = subprocess.run([sys.executable, "-c", REPORT], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(0, done.returncode, done.stderr)
        return json.loads(done.stdout.splitlines()[-1])

    def test_importing_the_suite_replaces_folders_that_are_not_temporary(self) -> None:
        found = self.imported(HOME=ELSEWHERE, **{name: f"{ELSEWHERE}/{name.lower()}" for name in private_home.FOLDER_VARIABLES})
        self.assertTrue(private_home.is_temporary(found["HOME"] or ""), found)
        self.assertEqual([None] * len(private_home.FOLDER_VARIABLES), [found[name] for name in private_home.FOLDER_VARIABLES], found)

    def test_importing_the_suite_keeps_temporary_folders_a_test_chose(self) -> None:
        chosen = {name: str(self.base / name.lower()) for name in ("HOME", *private_home.FOLDER_VARIABLES)}
        self.assertEqual(chosen, self.imported(**chosen))

    def test_a_harness_that_runs_a_helper_inside_its_own_sandbox_keeps_the_folders_it_gave(self) -> None:
        from tests import test_guide_commands

        chosen = {name: f"{ELSEWHERE}/{name.lower()}" for name in ("HOME", *private_home.FOLDER_VARIABLES)}
        self.assertEqual(chosen, self.imported(FC_TEST_SANDBOX_FOLDERS="1", **chosen))
        self.assertIn("FC_TEST_SANDBOX_FOLDERS=1 ", test_guide_commands.assessment_step_fixture("error"))

    def test_git_still_finds_the_global_identity_from_the_private_home(self) -> None:
        original, private = self.base / 'original "home"', self.base / "private"
        original.mkdir()
        private.mkdir()
        (original / ".gitconfig").write_text("[user]\n\tname = Example Person\n", encoding="utf-8")
        private_home.keep_git_identity({}, str(original), str(private))
        env = {"HOME": str(private), "PATH": os.environ.get("PATH", os.defpath), "GIT_CONFIG_NOSYSTEM": "1"}
        done = subprocess.run(["git", "config", "--get", "user.name"], cwd=self.base, env=env, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual("Example Person", done.stdout.strip(), done.stderr)

    def test_a_test_that_needs_a_tool_from_the_persons_home_still_finds_it(self) -> None:
        from tests import test_web_https_browser

        browser = self.base / ".cache" / "ms-playwright" / "chromium-1" / "chrome-linux" / "chrome"
        browser.parent.mkdir(parents=True)
        browser.write_text("#!/bin/sh\n", encoding="utf-8")
        browser.chmod(0o700)
        with mock.patch.dict(os.environ, {"FORGECOMMAND_TEST_CHROMIUM": ""}), mock.patch("pwd.getpwuid", return_value=mock.Mock(pw_dir=str(self.base))):
            self.assertEqual(str(browser), test_web_https_browser.find_chromium())


if __name__ == "__main__":
    unittest.main()
