"""R21-WIZARD-INPUT: a checkout with no commit, or whose origin has no branch or no recorded default branch, is refused in words that fit it.

Temporary folders and local checkouts only; no network, no live controller."""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgecommand.errors import ConfigurationError
from forgecommand.repositories import discover_repository

from tests.test_repo_add_confirm import World

REMOTE = "https://gitlab.example.test/team/project.git"
AWKWARD = "a project's checkout"


ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}


def git(path: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, env=ENV)


def words(body: dict) -> str:
    return json.dumps(body)


def make_local(parent: Path, name: str, commit: bool = True) -> Path:
    path = parent / name
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    if commit:
        git(path, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "--allow-empty", "-m", "start")
    return path


def commit(path: Path) -> None:
    git(path, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "--allow-empty", "-m", "start")


def command_in(message: str, start: str) -> list[str]:
    """The command of the message that begins with ``start``, as a shell would split it (it ends at the first comma, bracket or the sentence's end)."""
    begin = message.index(start)
    found = shlex.shlex(message[begin:], posix=True, punctuation_chars=",()")
    found.whitespace_split = True
    taken: list[str] = []
    for token in found:
        if token and set(token) <= set(",()"):
            break
        taken.append(token)
    return taken


class DiscoveryWords(unittest.TestCase):
    def setUp(self) -> None:
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.base = Path(held.name).resolve()

    def clone_of_an_empty_remote(self) -> Path:
        bare = self.base / "remote.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True, capture_output=True, env=ENV)
        checkout = self.base / AWKWARD
        subprocess.run(["git", "clone", "-q", str(bare), str(checkout)], check=True, capture_output=True, env=ENV)
        return checkout

    def with_branches(self, *branches: str) -> Path:
        """A checkout with one commit that can see these branches of origin and records no default branch."""
        checkout = make_local(self.base, AWKWARD)
        git(checkout, "remote", "add", "origin", REMOTE)
        for branch in branches:
            git(checkout, "update-ref", f"refs/remotes/origin/{branch}", "HEAD")
        return checkout

    def refusal(self, checkout: Path) -> str:
        with self.assertRaises(ConfigurationError) as caught:
            discover_repository(checkout)
        return str(caught.exception)

    def test_a_clone_of_an_empty_remote_says_there_are_no_commits(self) -> None:
        checkout = self.clone_of_an_empty_remote()
        message = self.refusal(checkout)
        self.assertIn("has no commits yet", message)
        self.assertIn("make a first commit", message)
        self.assertIn(f"git -C {shlex.quote(str(checkout))} push -u origin HEAD", message)
        self.assertIn("then try again", message)
        self.assertNotIn("set-head", message)

    def test_commits_but_no_branch_of_origin_says_so(self) -> None:
        checkout = self.with_branches()
        message = self.refusal(checkout)
        self.assertIn("sees no branch of 'origin'", message)
        self.assertIn(f"git -C {shlex.quote(str(checkout))} push -u origin HEAD", message)
        self.assertIn(f"git -C {shlex.quote(str(checkout))} fetch origin", message)
        self.assertNotIn("set-head", message)
        self.assertNotIn("no commits yet", message)

    def test_after_the_first_push_the_exact_set_head_command_is_named_and_works(self) -> None:
        checkout = self.clone_of_an_empty_remote()
        commit(checkout)
        git(checkout, "push", "-q", "-u", "origin", "main")
        message = self.refusal(checkout)
        self.assertIn("refs/remotes/origin/HEAD is not set", message)
        self.assertIn(f"git -C {shlex.quote(str(checkout))} remote set-head origin main", message)
        self.assertNotIn("--auto", message)
        command = command_in(message, "git -C ")
        self.assertEqual(["git", "-C", str(checkout), "remote", "set-head", "origin", "main"], command)
        subprocess.run(command, check=True, capture_output=True, env=ENV)
        self.assertEqual("main", discover_repository(checkout)["default_branch"])

    def test_a_branch_name_a_shell_would_read_is_quoted(self) -> None:
        branch = "x;touch$(id)'y"
        checkout = self.with_branches(branch)
        message = self.refusal(checkout)
        self.assertIn(f"remote set-head origin {shlex.quote(branch)}", message)
        self.assertEqual(["git", "-C", str(checkout), "remote", "set-head", "origin", branch], command_in(message, "git -C "))

    def test_main_among_several_branches_is_the_obvious_one(self) -> None:
        for main in ("main", "master"):
            with self.subTest(main):
                checkout = self.with_branches("feature/one", main)
                message = self.refusal(checkout)
                self.assertIn(f"remote set-head origin {main}", message)
                self.assertNotIn("--auto", message)
                git(checkout, "remote", "remove", "origin")
                checkout.rename(self.base / f"done-{main}")

    def test_several_branches_with_none_obvious_keeps_auto(self) -> None:
        for branches in (("develop", "release/1.0"), ("main", "master")):
            with self.subTest(branches):
                checkout = self.with_branches(*branches)
                message = self.refusal(checkout)
                quoted = shlex.quote(str(checkout))
                self.assertIn(f"git -C {quoted} remote set-head origin --auto", message)
                self.assertIn(f"git -C {quoted} remote set-head origin BRANCH", message)
                git(checkout, "remote", "remove", "origin")
                checkout.rename(self.base / f"done-{branches[0]}")

    def test_a_default_branch_recorded_outside_origin_names_the_branch_it_sees(self) -> None:
        checkout = self.with_branches("trunk")
        git(checkout, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/main")
        message = self.refusal(checkout)
        self.assertIn("'refs/heads/main'", message)
        self.assertIn("not one of its branches", message)
        self.assertIn(f"git -C {shlex.quote(str(checkout))} remote set-head origin trunk", message)
        self.assertNotIn("--auto", message)

    def test_a_default_branch_recorded_for_a_repository_with_no_commit(self) -> None:
        checkout = self.clone_of_an_empty_remote()
        git(checkout, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
        self.assertIn("has no commits yet", self.refusal(checkout))


class CommandLineWords(World):
    def test_repo_add_of_a_clone_of_an_empty_remote(self) -> None:
        checkout = make_local(self.checkouts, "empty", commit=False)
        git(checkout, "remote", "add", "origin", REMOTE)
        status, body = self.run_cli("repo", "add", str(checkout), "--plan", "--visibility", "private")
        self.assertEqual(1, status, body)
        self.assertIn("has no commits yet", words(body))
        self.assertIn("push -u origin HEAD", words(body))
        self.assertNotIn("set-head", words(body))
        self.assertFalse(self.registry.exists())

    def test_repo_add_of_a_local_only_checkout_with_no_commit(self) -> None:
        checkout = make_local(self.checkouts, "bare words", commit=False)
        status, body = self.run_cli("repo", "add", str(checkout), "--plan", "--visibility", "private")
        self.assertEqual(1, status, body)
        message = body["error"]["message"]
        self.assertEqual("NO_COMMITS", body["error"]["code"])
        self.assertIn("has no commits yet", message)
        self.assertIn(f"git -C {shlex.quote(str(checkout.resolve()))} commit", message)
        self.assertIsNone(re.search(r"\bpush\b", message), "there is no remote to push to")


if __name__ == "__main__":
    unittest.main()
