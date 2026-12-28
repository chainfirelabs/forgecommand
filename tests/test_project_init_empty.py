"""RC-ADD-PROJECT-ONE-STEP-1 part (b): ``project_init.perform_empty``, the empty first commit, with real Git in throwaway folders.

It never runs ``git init`` or ``git commit`` and adds nothing: the repository is built in a temporary folder and moved to ``.git`` (no Git before), or one commit is stored in a repository that has none.
No network, no live controller, no port.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import project_init as pi
from forgecommand.folder_import import FolderChanged

GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
WHEN = 1_700_000_000
BUILT = pi.empty_plan(pi.KIND_NO_REPOSITORY, "main")


def tree(folder: Path) -> list[str]:
    return sorted(str(item.relative_to(folder)) for item in folder.rglob("*") if ".git" not in item.relative_to(folder).parts)


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.folder = self.root / "project"
        self.folder.mkdir()
        self.fd = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        pi.HOOK = None
        self.addCleanup(setattr, pi, "HOOK", None)

    def git(self, *args: str) -> str:
        return subprocess.run(["git", "-C", str(self.folder), *args], capture_output=True, env=GIT_ENV, check=True).stdout.decode()

    def git_fails(self, *args: str) -> bool:
        return subprocess.run(["git", "-C", str(self.folder), *args], capture_output=True, env=GIT_ENV, check=False).returncode != 0

    def run_recording(self, work: Any) -> set[str]:
        """Run ``work`` and return the Git subcommands it started (the argument after the options)."""
        seen: set[str] = set()
        real = subprocess.Popen

        def watch(command: Any, *args: Any, **kwargs: Any) -> Any:
            words = list(command)
            if words and words[0] == "git":
                self.assertTrue(any(item.startswith("--git-dir=/proc/self/fd/") for item in words), words)
                self.assertEqual(kwargs.get("cwd"), "/")
                rest = [item for index, item in enumerate(words) if item != "-c" and (index == 0 or words[index - 1] != "-c") and not item.startswith("--git-dir")]
                seen.add(rest[1])
            return real(command, *args, **kwargs)
        with mock.patch.object(subprocess, "Popen", watch):
            work()
        return seen

    def assert_one_empty_commit(self, branch: str = "main") -> None:
        self.assertEqual(self.git("rev-list", "--count", branch).strip(), "1")
        self.assertEqual(self.git("log", "-1", "--format=%an <%ae>|%cn <%ce>|%s", branch).strip(), "ForgeCommand <forgecommand@localhost>|ForgeCommand <forgecommand@localhost>|First commit")
        self.assertEqual(self.git("ls-tree", "-r", "--name-only", branch), "")
        self.assertEqual(self.git("diff", "--cached", "--name-only"), "")


class Built(World):
    def test_a_folder_with_no_git_gets_one_empty_commit_and_its_files_are_untouched(self) -> None:
        (self.folder / "a.txt").write_text("alpha\n")
        (self.folder / "sub").mkdir()
        (self.folder / "sub" / "b.txt").write_text("beta\n")
        before = tree(self.folder)
        seen = self.run_recording(lambda: pi.perform_empty(self.fd, BUILT, when=WHEN))
        self.assertEqual(seen, {"fast-import", "ls-tree", "read-tree"})
        self.assertEqual(before, tree(self.folder))
        self.assertEqual((self.folder / "a.txt").read_text(), "alpha\n")
        self.assert_one_empty_commit()
        self.assertIn("?? a.txt", self.git("status", "--porcelain"))       # the files are not added: they are still untracked
        self.assertEqual([item for item in os.listdir(self.folder) if item.startswith(".forgecommand-init-")], [])

    def test_an_empty_folder_works_and_the_journal_hooks_run(self) -> None:
        events: list[tuple[str, int, int]] = []
        name = pi.new_temp_name()
        identity = pi.perform_empty(self.fd, BUILT, when=WHEN, temp_name=name, on_created=lambda dev, ino: events.append(("created", dev, ino)), on_moved=lambda dev, ino: events.append(("moved", dev, ino)))
        self.assertEqual([item[0] for item in events], ["created", "moved"])
        self.assertEqual(events[0][1:], events[1][1:])
        self.assertEqual(identity, events[1][1:])
        self.assertEqual(identity, (os.stat(self.folder / ".git").st_dev, os.stat(self.folder / ".git").st_ino))
        self.assert_one_empty_commit()

    def test_a_folder_that_already_has_a_git_is_refused_and_left_alone(self) -> None:
        (self.folder / ".git").mkdir()
        with self.assertRaises(pi.GitAppeared):
            pi.perform_empty(self.fd, BUILT, when=WHEN)
        self.assertEqual(os.listdir(self.folder), [".git"])

    def test_a_git_that_appears_during_the_setup_is_left_alone_and_our_folder_is_removed(self) -> None:
        pi.HOOK = lambda stage: (self.folder / ".git").mkdir() if stage == "before-rename" else None
        with self.assertRaises(pi.GitAppeared):
            pi.perform_empty(self.fd, BUILT, when=WHEN)
        self.assertEqual(os.listdir(self.folder), [".git"])

    def test_a_crash_between_the_temporary_folder_and_the_commit_is_rolled_back_and_the_setup_can_run_again(self) -> None:
        def crash(stage: str) -> None:
            if stage == "created":
                raise OSError(5, "disk went away")
        pi.HOOK = crash
        with self.assertRaises(pi.ProjectInitError) as caught:
            pi.perform_empty(self.fd, BUILT, when=WHEN)
        self.assertIn("the folder is as it was", str(caught.exception))
        self.assertEqual(os.listdir(self.folder), [])
        pi.HOOK = None
        pi.perform_empty(self.fd, BUILT, when=WHEN)
        self.assert_one_empty_commit()

    def test_a_crash_after_the_commit_is_stored_removes_what_was_built(self) -> None:
        def crash(stage: str) -> None:
            if stage == "built":
                raise OSError(5, "disk went away")
        pi.HOOK = crash
        with self.assertRaises(pi.ProjectInitError):
            pi.perform_empty(self.fd, BUILT, when=WHEN)
        self.assertEqual(os.listdir(self.folder), [])

    def test_a_time_that_is_not_a_time_is_refused_before_anything_is_made(self) -> None:
        with self.assertRaises(pi.ProjectInitError):
            pi.perform_empty(self.fd, BUILT, when="yesterday-ish")
        self.assertEqual(os.listdir(self.folder), [])


class NewFolder(World):
    def test_the_folder_is_made_set_up_and_rolled_back_in_order(self) -> None:
        parent_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent_fd)
        made_fd, identity = pi.make_folder(parent_fd, "fresh")
        self.addCleanup(os.close, made_fd)
        self.assertTrue((self.root / "fresh").is_dir())
        pi.perform_empty(made_fd, pi.empty_plan(pi.KIND_NEW_FOLDER, "main"), when=WHEN)
        self.assertEqual(subprocess.run(["git", "-C", str(self.root / "fresh"), "rev-list", "--count", "main"], capture_output=True, env=GIT_ENV, check=True).stdout.strip(), b"1")
        self.assertIn("could not remove the folder it made", pi.remove_made_folder(parent_fd, "fresh", identity) or "")       # rmdir refuses a folder that holds a .git
        self.assertTrue((self.root / "fresh" / ".git").is_dir())

    def test_an_empty_made_folder_is_removed_and_a_replaced_one_is_not(self) -> None:
        parent_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent_fd)
        made_fd, identity = pi.make_folder(parent_fd, "fresh")
        os.close(made_fd)
        self.assertIsNone(pi.remove_made_folder(parent_fd, "fresh", identity))
        self.assertFalse((self.root / "fresh").exists())
        other_fd, other = pi.make_folder(parent_fd, "again")
        os.close(other_fd)
        os.rename(self.root / "again", self.root / "again-old")       # (kept, so the new folder cannot reuse its inode number)
        (self.root / "again").mkdir()
        self.assertIn("left it alone", pi.remove_made_folder(parent_fd, "again", other) or "")
        self.assertTrue((self.root / "again").is_dir())

    def test_a_name_that_exists_is_not_made_again(self) -> None:
        parent_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent_fd)
        with self.assertRaises(pi.ProjectInitError):
            pi.make_folder(parent_fd, "project")


class NoCommit(World):
    def setUp(self) -> None:
        super().setUp()
        self.git("init", "-q", "-b", "trunk")
        self.plan = pi.empty_plan(pi.KIND_NO_COMMIT, "trunk")

    def test_one_empty_commit_goes_on_the_branch_head_names(self) -> None:
        (self.folder / "a.txt").write_text("alpha\n")
        seen = self.run_recording(lambda: pi.perform_empty(self.fd, self.plan, when=WHEN))
        self.assertEqual(seen, {"rev-parse", "fast-import", "ls-tree"})
        self.assert_one_empty_commit("trunk")
        self.assertEqual(self.git("symbolic-ref", "HEAD").strip(), "refs/heads/trunk")
        self.assertIn("?? a.txt", self.git("status", "--porcelain"))

    def test_the_commit_is_taken_back_by_removing_the_branch_file_it_made(self) -> None:
        identity = pi.perform_empty(self.fd, self.plan, when=WHEN)
        self.assertIsNone(pi.remove_commit(self.fd, "trunk", identity))
        self.assertTrue(self.git_fails("rev-parse", "--verify", "--quiet", "HEAD^{commit}"))
        pi.perform_empty(self.fd, self.plan, when=WHEN)       # resumable: the same setup runs again
        self.assert_one_empty_commit("trunk")

    def test_a_branch_file_that_is_not_ours_is_left_alone(self) -> None:
        identity = pi.perform_empty(self.fd, self.plan, when=WHEN)
        ref = self.folder / ".git" / "refs" / "heads" / "trunk"
        ref.rename(self.folder / "elsewhere")
        ref.write_text((self.folder / "elsewhere").read_text())
        self.assertIn("left it alone", pi.remove_commit(self.fd, "trunk", identity) or "")
        self.assertTrue(ref.exists())

    def test_a_commit_that_appeared_since_the_plan_is_refused_and_nothing_changes(self) -> None:
        self.git("-c", "user.name=T", "-c", "user.email=t@example.test", "commit", "-q", "--allow-empty", "-m", "someone's own")
        head = self.git("rev-parse", "HEAD")
        with self.assertRaises(FolderChanged):
            pi.perform_empty(self.fd, self.plan, when=WHEN)
        self.assertEqual(self.git("rev-parse", "HEAD"), head)

    def test_a_branch_that_is_not_the_plans_is_refused(self) -> None:
        self.git("symbolic-ref", "HEAD", "refs/heads/other")
        with self.assertRaises(FolderChanged):
            pi.perform_empty(self.fd, self.plan, when=WHEN)
        self.assertTrue(self.git_fails("rev-parse", "--verify", "--quiet", "HEAD^{commit}"))

    def test_a_git_that_is_a_link_is_refused(self) -> None:
        os.rename(self.folder / ".git", self.root / "moved-git")
        (self.folder / ".git").symlink_to(self.root / "moved-git")
        with self.assertRaises(pi.ProjectInitError):
            pi.perform_empty(self.fd, self.plan, when=WHEN)
        self.assertEqual(os.listdir(self.root / "moved-git" / "refs" / "heads"), [])


class Plans(unittest.TestCase):
    def test_the_branch_names_are_checked(self) -> None:
        for bad in ("", "-x", "a..b", "a b", "/a", "a/", "x.lock", "a\nb"):
            with self.assertRaises(pi.ProjectInitError, msg=repr(bad)):
                pi.empty_plan(pi.KIND_NO_COMMIT, bad)
        with self.assertRaises(pi.ProjectInitError):
            pi.empty_plan("somewhere-else", "main")
        self.assertEqual(pi.empty_plan(pi.KIND_NO_COMMIT, "feature/x").branch, "feature/x")


if __name__ == "__main__":
    unittest.main()
