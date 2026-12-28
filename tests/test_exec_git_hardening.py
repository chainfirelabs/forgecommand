"""Controller Git and repository discovery (review findings EXEC-05, EXEC-06 and EXEC-09).

Each test names the promise it holds: every controller Git call runs under the same hardened settings and refuses a repository setting that
names a program; a default branch with a slash in its name is registered as it is; a configuration that cannot be read is refused, not passed.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import config_refusals, environment_contracts, new_projects, retention
from forgecommand.errors import ConfigurationError
from forgecommand.gitops import GitCoordinator, RepositoryConfigurationRefused
from forgecommand.repositories import discover_repository

ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}


def git(path: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@example.test", *args], check=True, capture_output=True, env=ENV,
                          timeout=60).stdout.decode().strip()


def make_repo(path: Path, branch: str = "main") -> Path:
    path.mkdir(parents=True)
    git(path, "init", "-q", "-b", branch)
    (path / "a.txt").write_text("a\n")
    git(path, "add", "a.txt")
    git(path, "commit", "-q", "-m", "one")
    return path


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name)


class RetentionGitTests(World):
    """EXEC-05: the clean-up's own Git status honours no repository-local program setting."""

    def test_a_repository_fsmonitor_program_is_not_run_by_the_clean_up_status(self) -> None:
        repo = make_repo(self.base / "repo")
        marker = self.base / "ran"
        hook = self.base / "fsmonitor.sh"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
        hook.chmod(0o700)
        git(repo, "config", "core.fsmonitor", str(hook))
        code, _out = retention.run_git(["status", "--porcelain", "--untracked-files=all"], repo)
        self.assertFalse(marker.exists(), "the repository's fsmonitor program never runs")
        self.assertNotEqual(0, code, "a refused setting reads as an unreadable worktree, so the worktree is kept")

    def test_a_plain_status_still_reads(self) -> None:
        repo = make_repo(self.base / "repo")
        (repo / "b.txt").write_text("b\n")
        code, out = retention.run_git(["status", "--porcelain", "--untracked-files=all"], repo)
        self.assertEqual((0, "?? b.txt"), (code, out.strip()))


class InspectGitTests(World):
    """EXEC-05: the read-only inspection reads no global Git configuration and runs under the hardened settings."""

    def test_inspect_git_reads_are_hardened(self) -> None:
        repo = make_repo(self.base / "repo")
        seen: list[tuple[list[str], dict]] = []

        def record(argv, **kwargs):
            seen.append((list(argv), dict(kwargs.get("env") or {})))
            return subprocess.CompletedProcess(argv, 1, "", "")
        with patch("forgecommand.environment_contracts.subprocess.run", side_effect=record), self.assertRaises(ConfigurationError):
            environment_contracts.inspect_filesystem(repo)
        argv, env = seen[0]
        self.assertEqual(("/dev/null", "0"), (env.get("GIT_CONFIG_GLOBAL"), env.get("GIT_TERMINAL_PROMPT")))
        self.assertIn("core.fsmonitor=false", argv)


class NewProjectGitTests(World):
    """EXEC-05: a new project's first commit does not take Git settings from the service environment."""

    def test_service_environment_git_variables_are_not_inherited(self) -> None:
        path = self.base / "project"
        new_projects.make_folder(path)
        with patch.dict(os.environ, {"GIT_AUTHOR_NAME": "Someone Else", "GIT_COMMITTER_NAME": "Someone Else"}):
            commit = new_projects.start_repository(path, "2026-01-01T00:00:00+00:00")
        self.assertEqual(f"{new_projects.GIT_IDENTITY[0]}|{new_projects.GIT_IDENTITY[0]}", git(path, "log", "-1", "--format=%an|%cn", commit))

    def test_the_planning_copy_and_the_project_get_the_same_commit(self) -> None:
        when = "2026-01-01T00:00:00+00:00"
        first = new_projects.scratch_repository(self.base / "scratch" / "copy", when)
        new_projects.make_folder(self.base / "real")
        self.assertEqual(first, new_projects.start_repository(self.base / "real", when))


class DefaultBranchTests(World):
    """EXEC-06: discovery keeps the whole name of a default branch such as ``release/1.0``."""

    def test_a_slash_named_default_branch_is_discovered_as_it_is(self) -> None:
        upstream = make_repo(self.base / "upstream", branch="release/1.0")
        git(upstream, "branch", "1.0")      # (a branch named like the last part must not be taken instead)
        clone = self.base / "clone"
        subprocess.run(["git", "clone", "-q", str(upstream), str(clone)], check=True, capture_output=True, env=ENV, timeout=60)
        git(clone, "remote", "set-url", "origin", "git@gitlab.example.test:example/clone.git")
        self.assertEqual("release/1.0", discover_repository(clone)["default_branch"])


class ConfigurationListingTests(World):
    """EXEC-09: a configuration that cannot be listed is refused, and finalization uses the one matcher."""

    def test_a_configuration_that_cannot_be_listed_is_refused(self) -> None:
        not_a_repo = self.base / "plain"
        not_a_repo.mkdir()
        with self.assertRaises(RepositoryConfigurationRefused) as caught:
            GitCoordinator().refuse_repository_filters(not_a_repo)
        self.assertIn("could not be read", str(caught.exception))

    def test_a_readable_configuration_passes(self) -> None:
        GitCoordinator().refuse_repository_filters(make_repo(self.base / "repo"))

    def test_the_one_matcher_covers_what_finalization_refused(self) -> None:
        self.assertEqual(["core.attributesfile", "hook.pre.event"], config_refusals.refused_config_names(["core.attributesFile", "hook.pre.event", "user.name"]))

    def test_finalization_refuses_an_include(self) -> None:
        repo = make_repo(self.base / "repo")
        git(repo, "config", "include.path", str(self.base / "elsewhere"))
        base = git(repo, "rev-parse", "HEAD")
        (repo / "a.txt").write_text("changed\n")
        with self.assertRaisesRegex(Exception, "candidate finalization refuses.*include.path"):
            GitCoordinator().finalize_controller_candidate(repo, base_sha=base, expected_paths=["a.txt"], allowed_scope=["a.txt"], message="x")


if __name__ == "__main__":
    unittest.main()
