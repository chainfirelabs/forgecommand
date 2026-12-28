"""RC-ADD-PROJECT-ONE-STEP-1 part (a): the plan for a folder that does not exist yet and for a Git repository that has no commit (the empty first commit).

Real temporary folders; discovery runs in its real child process.  The plan writes nothing and runs no Git command in the folder, which each test checks.  No network, no live controller, no port.
"""
from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import project_add as pa
from forgecommand import project_init as pi
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.test_project_add import GIT_ENV, AddWorld

SETUP = pi.SETUP_EMPTY


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def tree(folder: Path) -> list[str]:
    return sorted(str(item.relative_to(folder)) for item in folder.rglob("*"))


class EmptyWorld(AddWorld):
    def eplan(self, path: Path, target: str = "local/new", **more: Any) -> dict[str, Any]:
        """The plan, with the two things a plan must never do made loud: running Git, and storing a commit."""
        with mock.patch.object(pi, "_git", side_effect=AssertionError("a plan ran Git")), mock.patch("forgecommand.folder_import.stream_commit", side_effect=AssertionError("a plan stored a commit")):
            return self.plan(path, target, setup=SETUP, **more)

    def git(self, folder: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(folder), *args], capture_output=True, env=GIT_ENV, check=True)

    def refusal(self, path: Path, words: str, **more: Any) -> str:
        with self.assertRaises(ConductorError) as caught:
            self.eplan(path, **more)
        self.assertIn(words, str(caught.exception))
        return str(caught.exception)


class NewFolder(EmptyWorld):
    def test_a_missing_last_name_inside_the_location_is_planned_and_nothing_is_made(self) -> None:
        before = tree(self.projects)
        plan = self.eplan(self.projects / "brand-new")
        self.assertEqual(before, tree(self.projects))
        self.assertFalse((self.projects / "brand-new").exists())
        setup = plan["setup"]
        self.assertEqual((setup["kind"], setup["branch"], setup["creates_folder"], setup["author"]), ("new-folder", "main", True, "ForgeCommand <forgecommand@localhost>"))
        self.assertEqual(plan["inputs"]["setup"], setup)
        self.assertIn("setup", pa.public(plan))
        self.assertTrue(plan["local_only"])
        self.assertEqual(plan["entry"]["local_checkout"], str(self.projects / "brand-new"))

    def test_the_plan_names_every_git_command_and_none_is_init_or_commit(self) -> None:
        commands = self.eplan(self.projects / "brand-new")["setup"]["commands"]
        self.assertEqual([item.split(":")[0] for item in commands], ["git fast-import", "git ls-tree", "git read-tree"])
        self.assertTrue(all(not item.startswith(("git init", "git commit", "git add")) for item in commands))
        self.assertIn("No file is added or staged", self.eplan(self.projects / "brand-new")["setup"]["words"])

    def test_the_digest_follows_the_name_the_choice_and_the_parent(self) -> None:
        first = self.eplan(self.projects / "one")["digest"]
        self.assertEqual(first, self.eplan(self.projects / "one")["digest"])
        self.assertNotEqual(first, self.eplan(self.projects / "two", "local/two")["digest"])
        (self.projects / "two").mkdir()
        self.assertNotEqual(self.eplan(self.projects / "two", "local/two")["setup"]["kind"], "new-folder")

    def test_without_the_choice_a_missing_folder_is_still_refused(self) -> None:
        with self.assertRaises(ConductorError) as caught:
            self.plan(self.projects / "brand-new", "local/new")
        self.assertIn("could not be read", str(caught.exception))
        self.assertFalse((self.projects / "brand-new").exists())

    def test_a_missing_parent_is_refused(self) -> None:
        self.refusal(self.projects / "no-such" / "brand-new", "directly inside a folder that is already there")

    def test_a_link_in_the_way_is_refused(self) -> None:
        (self.projects / "real").mkdir()
        (self.projects / "link").symlink_to(self.projects / "real")
        self.refusal(self.projects / "link", "symbolic link")
        self.refusal(self.projects / "link" / "brand-new", "symbolic link")

    def test_outside_the_approved_location_is_refused(self) -> None:
        outside = Path(self.temp.name).resolve() / "elsewhere"
        outside.mkdir()
        self.refusal(outside / "brand-new", "not inside a folder that has been approved")
        self.assertEqual([], tree(outside))

    def test_the_location_itself_is_refused(self) -> None:
        self.refusal(self.projects, "approved location itself")

    def test_names_kept_for_internal_use_are_refused(self) -> None:
        self.refusal(self.projects / ".git", "keeps for itself")
        self.refusal(self.projects / (".forgecommand-init-" + "0" * 32), "keeps for itself")

    def test_a_folder_that_holds_the_controllers_own_state_is_refused(self) -> None:
        mine = self.projects / "ctl"
        self.set_settings(runtime_dir=type(self.controller.settings.runtime_dir)(str(mine)))
        self.refusal(mine, "controller's own folders")
        self.refusal(mine / "inner", "directly inside a folder that is already there")
        self.assertFalse(mine.exists())

    def test_another_file_system_is_refused(self) -> None:
        (self.projects / "group").mkdir()
        group_inode = (self.projects / "group").stat().st_ino
        real = os.fstat

        def fake(descriptor: int) -> os.stat_result:
            found = real(descriptor)
            if found.st_ino == self.projects.stat().st_ino:
                parts = list(found)
                parts[2] += 1       # st_dev
                return os.stat_result(parts)
            return found
        self.assertNotEqual(group_inode, self.projects.stat().st_ino)
        with mock.patch.object(pa.os, "fstat", fake):
            self.refusal(self.projects / "group" / "brand-new", "another file system")
        self.assertEqual([], tree(self.projects / "group"))

    def test_the_two_setup_choices_together_and_an_unknown_choice_are_refused(self) -> None:
        with self.assertRaises(ConductorError) as caught:
            self.plan(self.projects / "x", "local/x", setup=SETUP, init=True)
        self.assertIn("Two ways to set up Git", str(caught.exception))
        with self.assertRaises(ConductorError) as caught:
            self.plan(self.projects / "x", "local/x", setup="something-else")
        self.assertIn("not one ForgeCommand offers", str(caught.exception))


class ExistingFolders(EmptyWorld):
    def test_an_empty_folder_with_no_git_gets_the_no_repository_plan(self) -> None:
        folder = self.projects / "empty"
        folder.mkdir()
        plan = self.eplan(folder)
        self.assertEqual((plan["setup"]["kind"], plan["setup"]["creates_folder"]), ("no-repository", False))
        self.assertEqual(tree(folder), [])

    def test_a_folder_with_files_and_no_git_is_planned_without_reading_the_files(self) -> None:
        folder = self.projects / "files"
        folder.mkdir()
        (folder / "a.txt").write_text("alpha\n")
        plan = self.eplan(folder)
        self.assertEqual(plan["setup"]["kind"], "no-repository")
        self.assertEqual(tree(folder), ["a.txt"])
        self.assertNotIn("count", plan["setup"])

    def test_a_repository_with_no_commit_is_refused_without_the_choice_and_planned_with_it(self) -> None:
        folder = self.projects / "unborn"
        folder.mkdir()
        self.git(folder, "init", "-b", "trunk")
        before = tree(folder)
        with self.assertRaises(ConductorError) as caught:
            self.plan(folder, "local/unborn")
        self.assertIn("has no commits yet", str(caught.exception))
        plan = self.eplan(folder, "local/unborn")
        self.assertEqual((plan["setup"]["kind"], plan["setup"]["branch"]), ("no-commit", "trunk"))
        self.assertEqual([item.split(":")[0] for item in plan["setup"]["commands"]], ["git rev-parse", "git fast-import", "git ls-tree"])
        self.assertEqual(plan["entry"]["default_branch"], "trunk")
        self.assertEqual(before, tree(folder))

    def test_a_repository_with_commits_runs_no_git_command_and_has_no_setup(self) -> None:
        plan = self.eplan(self.alpha, "example/alpha")
        self.assertIsNone(plan["setup"])
        self.assertNotIn("setup", pa.public(plan))

    def test_a_repository_with_a_remote_and_no_commit_keeps_its_refusal(self) -> None:
        folder = self.projects / "remote-unborn"
        folder.mkdir()
        self.git(folder, "init", "-b", "main")
        self.git(folder, "remote", "add", "origin", "https://example.test/example/remote-unborn.git")
        with self.assertRaises(ConductorError):
            self.eplan(folder, "example/remote-unborn")


if __name__ == "__main__":
    unittest.main()
