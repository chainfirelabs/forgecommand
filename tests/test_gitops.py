import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.errors import ConductorError, ValidationFailure, WriteScopeViolation
from forgecommand.gitops import GitCoordinator


class GitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.email", "test@example.invalid"], check=True)
        (self.repo / "a.txt").write_text("a\n")
        subprocess.run(["git", "-C", self.repo, "add", "a.txt"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "base"], check=True)
        self.base = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "HEAD"], text=True).strip()

    def tearDown(self):
        self.temp.cleanup()

    def test_scope_and_lineage(self):
        (self.repo / "b.py").write_text("print('b')\n")
        subprocess.run(["git", "-C", self.repo, "add", "b.py"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "candidate"], check=True)
        head = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "HEAD"], text=True).strip()
        candidate = GitCoordinator().validate_candidate(self.repo, self.base, head, ["*.py"])
        self.assertEqual(candidate.changed_files, ("b.py",))
        with self.assertRaises(ConductorError):
            GitCoordinator().validate_candidate(self.repo, self.base, head, ["docs/**"])

    def _commit_all(self, message):
        subprocess.run(["git", "-C", self.repo, "add", "-A"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", message], check=True)
        return subprocess.check_output(["git", "-C", self.repo, "rev-parse", "HEAD"], text=True).strip()

    def _protected_base(self):
        (self.repo / "protected").mkdir()
        (self.repo / "protected" / "x").write_text("protected content that is long enough for rename detection\n" * 4)
        base = self._commit_all("protected base")
        return base

    def test_out_of_scope_rename_is_a_scope_violation(self):
        base = self._protected_base()
        (self.repo / "src").mkdir()
        subprocess.run(["git", "-C", self.repo, "mv", "protected/x", "src/x"], check=True)
        head = self._commit_all("rename out of protected tree")
        coordinator = GitCoordinator()
        with self.assertRaisesRegex(WriteScopeViolation, "protected/x"):
            coordinator.validate_candidate(self.repo, base, head, ["src/*"])
        self.assertEqual(sorted(coordinator.changed_files(self.repo, base, head)), ["protected/x", "src/x"])

    def test_out_of_scope_deletion_is_a_scope_violation(self):
        base = self._protected_base()
        (self.repo / "protected" / "x").unlink()
        (self.repo / "src").mkdir()
        (self.repo / "src" / "ok.py").write_text("ok = 1\n")
        head = self._commit_all("delete protected file")
        with self.assertRaisesRegex(WriteScopeViolation, "protected/x"):
            GitCoordinator().validate_candidate(self.repo, base, head, ["src/*"])

    def test_in_scope_rename_still_passes(self):
        (self.repo / "src").mkdir()
        (self.repo / "src" / "old.py").write_text("value = 1\n" * 20)
        base = self._commit_all("in-scope base")
        subprocess.run(["git", "-C", self.repo, "mv", "src/old.py", "src/new.py"], check=True)
        head = self._commit_all("in-scope rename")
        candidate = GitCoordinator().validate_candidate(self.repo, base, head, ["src/*"])
        self.assertEqual(sorted(candidate.changed_files), ["src/new.py", "src/old.py"])

    def test_integrate_candidate_requires_full_hex_sha_and_merges_exact_sha(self):
        subprocess.run(["git", "-C", self.repo, "checkout", "-q", "-b", "feature"], check=True)
        (self.repo / "b.txt").write_text("b\n")
        candidate = self._commit_all("feature")
        subprocess.run(["git", "-C", self.repo, "checkout", "-q", "main"], check=True)
        coordinator = GitCoordinator()
        for movable in ("feature", "HEAD", candidate[:12], candidate.upper(), ""):
            with self.assertRaises(ValidationFailure):
                coordinator.integrate_candidate(
                    self.repo, candidate_base=self.base, candidate_sha=movable, integration_head=self.base,
                )
        self.assertEqual(coordinator.resolve(self.repo, "HEAD"), self.base)
        merged = coordinator.integrate_candidate(
            self.repo, candidate_base=self.base, candidate_sha=candidate, integration_head=self.base,
        )
        self.assertEqual(merged, candidate)

    def test_deterministic_branch_name(self):
        self.assertEqual(GitCoordinator.branch_name("TASK-12", 2), "agent/TASK-12/attempt-2")

    def test_controller_finalization_supplies_identity_when_global_config_is_disabled(self):
        target = self.repo / "docs" / "qualification.md"
        target.parent.mkdir()
        target.write_text("verified\n")
        candidate = GitCoordinator().finalize_controller_candidate(
            self.repo,
            base_sha=self.base,
            expected_paths=["docs/qualification.md"],
            allowed_scope=["docs/**"],
            message="controller qualification candidate",
        )
        self.assertEqual(candidate.changed_files, ("docs/qualification.md",))
        identity = subprocess.check_output(
            ["git", "-C", self.repo, "show", "-s", "--format=%an <%ae>", candidate.result_sha],
            text=True,
        ).strip()
        self.assertEqual(identity, "ForgeCommand <forgecommand@localhost>")

    def test_a_renamed_file_can_be_finalized_and_both_paths_are_in_the_candidate(self):
        subprocess.run(["git", "-C", self.repo, "mv", "a.txt", "b.txt"], check=True)
        candidate = GitCoordinator().finalize_controller_candidate(
            self.repo, base_sha=self.base, expected_paths=["a.txt", "b.txt"], allowed_scope=["*.txt"], message="rename a file",
        )
        self.assertEqual(sorted(candidate.changed_files), ["a.txt", "b.txt"])

    def test_status_is_rechecked_against_repository_filters(self):
        subprocess.run(["git", "-C", self.repo, "config", "filter.x.clean", "cat"], check=True)
        with self.assertRaises(ConductorError):
            GitCoordinator()._run_hardened(self.repo, "status", "--porcelain")
        with self.assertRaises(ConductorError):
            GitCoordinator().worktree_snapshot(self.repo)

    def test_worktree_snapshot_still_works_on_a_normal_repository(self):
        snapshot = GitCoordinator().worktree_snapshot(self.repo)
        self.assertEqual(snapshot["head_sha"], self.base)
        self.assertEqual(snapshot["status_porcelain"], "")

    def test_review_diff_disables_external_and_textconv_helpers(self):
        (self.repo / "a.txt").write_text("candidate\n")
        subprocess.run(["git", "-C", self.repo, "commit", "-am", "candidate"], check=True)
        candidate = subprocess.check_output(
            ["git", "-C", self.repo, "rev-parse", "HEAD"], text=True,
        ).strip()
        coordinator = GitCoordinator()
        observed = {}
        actual_run = subprocess.run

        def capture(argv, **kwargs):
            observed["argv"], observed["env"] = argv, kwargs["env"]
            return actual_run(argv, **kwargs)

        with patch("forgecommand.gitops.subprocess.run", side_effect=capture):
            diff = coordinator.review_diff_bytes(self.repo, self.base, candidate)

        self.assertIn(b"+candidate", diff)
        self.assertIn("--no-ext-diff", observed["argv"])
        self.assertIn("--no-textconv", observed["argv"])
        self.assertIn("diff.external=false", observed["argv"])
        self.assertEqual(observed["env"]["GIT_CONFIG_GLOBAL"], "/dev/null")


    # ---- F-019: hooks, global config, and filter drivers never run ----
    def _aux(self) -> Path:
        aux = tempfile.TemporaryDirectory()
        self.addCleanup(aux.cleanup)
        return Path(aux.name)

    @staticmethod
    def _hook(directory: Path, name: str, marker: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        hook = directory / name
        hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
        hook.chmod(0o755)

    def _head(self, repo=None) -> str:
        return subprocess.check_output(["git", "-C", repo or self.repo, "rev-parse", "HEAD"], text=True).strip()

    def test_repo_and_global_hooks_do_not_run_for_worktree_and_integration(self):
        aux = self._aux()
        local_marker, global_marker = aux / "local", aux / "global"
        for name in ("post-checkout", "post-merge", "pre-merge-commit", "commit-msg", "reference-transaction"):
            self._hook(self.repo / ".git" / "hooks", name, local_marker)
            self._hook(aux / "ghooks", name, global_marker)
        gconfig = aux / "gitconfig"
        gconfig.write_text(f"[core]\n\thooksPath = {aux / 'ghooks'}\n")
        nohook = ["-c", "core.hooksPath=/dev/null"]
        (self.repo / "b.txt").write_text("b\n")
        subprocess.run(["git", "-C", self.repo, *nohook, "add", "b.txt"], check=True)
        subprocess.run(["git", "-C", self.repo, *nohook, "commit", "-qm", "c1", "--no-verify"], check=True)
        cand = self._head()
        coordinator = GitCoordinator()
        quiet = {"GIT_CONFIG_GLOBAL": "/dev/null"}
        with patch.dict("os.environ", {"GIT_CONFIG_GLOBAL": str(gconfig)}):
            wt = aux / "wt"
            coordinator.create_worktree(self.repo, wt, "agent/x", self.base)
            self.assertTrue((wt / "a.txt").exists())
            with patch.dict("os.environ", quiet):  # test setup commit only
                (wt / "c.txt").write_text("c\n")
                subprocess.run(["git", "-C", wt, *nohook, "add", "c.txt"], check=True)
                subprocess.run(["git", "-C", wt, *nohook, "commit", "-qm", "wt", "--no-verify"], check=True)
            head = coordinator.resolve(wt, "HEAD")
            merged = coordinator.integrate_candidate(
                wt, candidate_base=self.base, candidate_sha=cand, integration_head=head,
            )
            self.assertNotEqual(merged, head)
            self.assertEqual(len(subprocess.check_output(["git", "-C", wt, "rev-list", "--parents", "-1", "HEAD"], text=True).split()), 3)
        self.assertFalse(local_marker.exists())
        self.assertFalse(global_marker.exists())

    def test_attribute_selected_local_filter_driver_is_refused_and_does_not_run(self):
        aux = self._aux()
        marker = aux / "filter.marker"
        (self.repo / ".gitattributes").write_text("*.txt filter=evil\n")
        subprocess.run(["git", "-C", self.repo, "add", ".gitattributes"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "attrs"], check=True)
        head = self._head()
        subprocess.run(["git", "-C", self.repo, "config", "filter.evil.smudge", f"touch {marker}; cat"], check=True)
        with self.assertRaisesRegex(ValidationFailure, "filter"):
            GitCoordinator().create_worktree(self.repo, aux / "wt", "agent/y", head)
        self.assertFalse(marker.exists())
        self.assertFalse((aux / "wt").exists())

    def _driver_script(self, aux: Path, marker: Path) -> Path:
        script = aux / "driver.sh"
        script.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
        script.chmod(0o755)
        return script

    def test_a_driver_or_include_added_after_registration_is_refused_before_dispatch_and_integration(self):
        aux = self._aux()
        marker = aux / "driver.marker"
        script = self._driver_script(aux, marker)
        coordinator = GitCoordinator()
        wt = aux / "wt"
        coordinator.create_worktree(self.repo, wt, "agent/pre", self.base)
        (wt / "a.txt").write_text("left\n")
        subprocess.run(["git", "-C", wt, "commit", "-qam", "left"], check=True)
        head = coordinator.resolve(wt, "HEAD")
        (self.repo / "b.txt").write_text("b\n")
        cand = self._commit_all("cand")
        subprocess.run(["git", "-C", self.repo, "reset", "-q", "--hard", self.base], check=True)
        (self.repo / ".gitattributes").write_text("*.txt merge=evil\n")
        for key, value, words in (("merge.evil.driver", f"{script} %O %A %B", "merge.evil.driver"), ("include.path", "../other", "include.path"),
                                  ("core.sshCommand", str(script), "core.sshcommand"), ("diff.evil.textconv", str(script), "diff.evil.textconv")):
            with self.subTest(key):
                subprocess.run(["git", "-C", self.repo, "config", key, value], check=True)
                with self.assertRaisesRegex(ValidationFailure, words):
                    coordinator.create_worktree(self.repo, aux / "wt2", "agent/post", self.base)
                with self.assertRaisesRegex(ValidationFailure, words):
                    coordinator.integrate_candidate(wt, candidate_base=self.base, candidate_sha=cand, integration_head=head)
                with self.assertRaisesRegex(ValidationFailure, words):
                    coordinator._run_hardened(self.repo, "checkout", "-q", "--detach", self.base)
                with self.assertRaisesRegex(ValidationFailure, words):
                    coordinator.combine_commits(self.repo, [self.base, cand], message="m")
                self.assertFalse(marker.exists())
                self.assertFalse((aux / "wt2").exists())
                subprocess.run(["git", "-C", self.repo, "config", "--unset-all", key], check=True)
        coordinator.create_worktree(self.repo, aux / "wt3", "agent/clean", self.base)     # nothing refused once the settings are gone

    def test_hardened_git_blocks_the_ext_transport_and_lazy_fetch(self):
        self.assertIn("protocol.ext.allow=never", GitCoordinator._FINALIZATION_CONFIG)
        self.assertIn("protocol.ext.allow=never", GitCoordinator._REVIEW_CONFIG)
        self.assertEqual(GitCoordinator._FINALIZATION_ENV["GIT_NO_LAZY_FETCH"], "1")
        self.assertEqual(GitCoordinator._REVIEW_ENV["GIT_NO_LAZY_FETCH"], "1")

    def test_global_filter_driver_is_not_loaded(self):
        aux = self._aux()
        marker = aux / "filter.marker"
        gconfig = aux / "gitconfig"
        gconfig.write_text(f'[filter "evil"]\n\tsmudge = touch {marker}; cat\n')
        (self.repo / ".gitattributes").write_text("*.txt filter=evil\n")
        subprocess.run(["git", "-C", self.repo, "add", ".gitattributes"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "attrs"], check=True)
        head = self._head()
        with patch.dict("os.environ", {"GIT_CONFIG_GLOBAL": str(gconfig)}):
            GitCoordinator().create_worktree(self.repo, aux / "wt", "agent/z", head)
        self.assertTrue((aux / "wt" / "a.txt").exists())
        self.assertFalse(marker.exists())

    def test_every_controller_git_call_uses_the_hardened_environment(self):
        coordinator = GitCoordinator()
        seen = []
        actual = subprocess.run

        def capture(argv, **kwargs):
            seen.append((argv, kwargs.get("env")))
            return actual(argv, **kwargs)

        with patch("forgecommand.gitops.subprocess.run", side_effect=capture):
            coordinator.resolve(self.repo, "HEAD")
            coordinator.worktree_snapshot(self.repo)
            coordinator.is_ancestor(self.repo, self.base, self.base)
            coordinator.branch_exists(self.repo, "main")
            coordinator.tracked_files(self.repo)
            coordinator.diff_text(self.repo, self.base, self.base)
        self.assertTrue(seen)
        for argv, env in seen:
            self.assertIsNotNone(env)
            self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
            self.assertEqual(env["GIT_ATTR_NOSYSTEM"], "1")
            self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
            self.assertIn("core.hooksPath=/dev/null", argv)


class ConflictMarkerSizeIsPinnedTests(unittest.TestCase):
    """A committed .gitattributes cannot raise the conflict-marker size of a controller merge (CVE-2026-105437 workaround)."""

    HUGE = "* conflict-marker-size=1000000\n"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "repo"
        self._git("init", "-q", "-b", "main", str(self.repo), cwd=Path(self.temp.name))
        (self.repo / ".gitattributes").write_text(self.HUGE)
        (self.repo / "f.txt").write_text("base\n")
        self.base = self._commit("base")
        self._git("checkout", "-q", "-b", "side")
        (self.repo / "f.txt").write_text("side\n")
        self.side = self._commit("side")
        self._git("checkout", "-q", "main")
        (self.repo / "f.txt").write_text("main\n")
        self.main = self._commit("main")

    def tearDown(self):
        self.temp.cleanup()

    def _git(self, *args, cwd=None):
        return subprocess.run(
            ["git", "-C", str(cwd or self.repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
            check=True, capture_output=True, text=True,
        ).stdout.strip()

    def _commit(self, message):
        self._git("add", "-A")
        self._git("commit", "-qm", message)
        return self._git("rev-parse", "HEAD")

    def _info_attributes(self):
        return Path(self._git("rev-parse", "--path-format=absolute", "--git-path", "info/attributes"))

    def _marker_lines(self, text):
        return [line for line in text.splitlines() if len(line) >= 7 and line[0] in "<=>|" and line[:7] == line[0] * 7]

    def _assert_markers_have_length_seven(self, text):
        markers = self._marker_lines(text)
        self.assertTrue(markers, "the merge produced no conflict markers")
        for line in markers:
            self.assertEqual(len(line.split(" ")[0]), 7, f"conflict marker of length {len(line.split(' ')[0])}")

    def test_merge_uses_marker_size_seven_despite_committed_attributes(self):
        from forgecommand.errors import MergeConflict
        with self.assertRaises(MergeConflict):
            GitCoordinator().integrate_candidate(
                self.repo, candidate_base=self.base, candidate_sha=self.side, integration_head=self.main,
            )
        self._assert_markers_have_length_seven((self.repo / "f.txt").read_text())

    def test_merge_in_linked_worktree_uses_marker_size_seven(self):
        linked = Path(self.temp.name) / "linked"
        self._git("worktree", "add", "-q", "--detach", str(linked), self.main)
        completed = GitCoordinator().run_hardened(linked, "merge", "--no-verify", "--no-ff", "--no-edit", self.side, check=False)
        self.assertNotEqual(completed.returncode, 0)
        self._assert_markers_have_length_seven((linked / "f.txt").read_text())

    def _merge_tree_blob(self, repo):
        completed = GitCoordinator().run_hardened(repo, "merge-tree", "--write-tree", "--no-messages", self.main, self.side, check=False)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        tree = completed.stdout.decode().splitlines()[0].strip()
        return subprocess.run(["git", "-C", str(repo), "cat-file", "-p", f"{tree}:f.txt"], check=True, capture_output=True, text=True).stdout

    def test_merge_tree_uses_marker_size_seven(self):
        self._assert_markers_have_length_seven(self._merge_tree_blob(self.repo))

    def test_merge_tree_in_bare_repository_uses_marker_size_seven(self):
        bare = Path(self.temp.name) / "bare.git"
        self._git("clone", "-q", "--bare", str(self.repo), str(bare), cwd=Path(self.temp.name))
        self._assert_markers_have_length_seven(self._merge_tree_blob(bare))

    def test_existing_info_attributes_content_is_kept_and_line_is_added_once(self):
        path = self._info_attributes()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# operator rules\n*.bin binary")   # no trailing newline
        self._merge_tree_blob(self.repo)
        self._merge_tree_blob(self.repo)
        text = path.read_text()
        self.assertTrue(text.startswith("# operator rules\n*.bin binary\n"), text)
        self.assertEqual(text.splitlines()[-1], "* conflict-marker-size=7")
        self.assertEqual(text.count("* conflict-marker-size=7"), 1)

    def test_pin_is_moved_back_to_the_last_line(self):
        path = self._info_attributes()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("* conflict-marker-size=7\n*.txt conflict-marker-size=500\n")
        self._assert_markers_have_length_seven(self._merge_tree_blob(self.repo))
        self.assertEqual(path.read_text().splitlines()[-1], "* conflict-marker-size=7")
        self.assertIn("*.txt conflict-marker-size=500", path.read_text())

    def test_linked_info_attributes_is_refused(self):
        from forgecommand.gitops import RepositoryConfigurationRefused
        path = self._info_attributes()
        path.parent.mkdir(parents=True, exist_ok=True)
        target = Path(self.temp.name) / "elsewhere"
        target.write_text("kept\n")
        path.symlink_to(target)
        with self.assertRaises(RepositoryConfigurationRefused):
            GitCoordinator().run_hardened(self.repo, "merge-tree", "--write-tree", self.main, self.side, check=False)
        self.assertEqual(target.read_text(), "kept\n")

    def test_other_subcommands_do_not_write_info_attributes(self):
        GitCoordinator().run_hardened(self.repo, "status", "--porcelain")
        self.assertFalse(self._info_attributes().exists())


if __name__ == "__main__":
    unittest.main()


class DefaultBranchIsResolvedAsABranchTests(unittest.TestCase):
    """A tag (or other ref) named like the default branch must never become the base of work or the integration head."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        def run(*args):
            return subprocess.run(["git", "-C", self.repo, *args], check=True, capture_output=True)
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        run("config", "user.name", "Test")
        run("config", "user.email", "test@example.invalid")
        run("commit", "-q", "--allow-empty", "-m", "old")
        self.old = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "HEAD"], text=True).strip()
        run("commit", "-q", "--allow-empty", "-m", "tip")
        self.tip = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "HEAD"], text=True).strip()
        self.run_git = run

    def tearDown(self):
        self.temp.cleanup()

    def test_a_tag_named_like_the_default_branch_is_refused_with_the_fix(self):
        from forgecommand.errors import ConfigurationError
        from forgecommand.repositories import local_default_branch_problem
        from forgecommand.repository_context import scan_repository
        self.assertEqual(self.tip, scan_repository("o/r", self.repo, "main")[0])
        self.run_git("tag", "main", self.old)
        with self.assertRaises(ConfigurationError) as raised:
            scan_repository("o/r", self.repo, "main")
        self.assertIn("tag", str(raised.exception))
        self.assertIn(f"git -C {self.repo} tag -d main", str(raised.exception))
        problem = local_default_branch_problem(self.repo, "main")
        self.assertIsNotNone(problem, "registration and doctor must refuse a default branch a tag shadows")
        self.assertIn(f"git -C {self.repo} tag -d main", problem)
        self.assertNotIn("config", problem)

    def test_a_ref_directly_under_refs_that_shadows_the_branch_is_refused(self):
        from forgecommand.errors import ConfigurationError
        from forgecommand.repository_context import scan_repository
        self.run_git("update-ref", "refs/main", self.old)
        with self.assertRaises(ConfigurationError) as raised:
            scan_repository("o/r", self.repo, "main")
        self.assertIn(f"git -C {self.repo} update-ref -d refs/main", str(raised.exception))

    def test_a_name_that_is_only_a_tag_is_never_taken_for_the_branch(self):
        from forgecommand.errors import ConductorError as Refused
        from forgecommand.repository_context import scan_repository
        self.run_git("tag", "release", self.old)
        with self.assertRaises((Refused, subprocess.CalledProcessError)):
            scan_repository("o/r", self.repo, "release")
