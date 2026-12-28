"""The local pre-push check (scripts/hooks/pre-push), exercised through real pushes between scratch repositories.

Every test builds a throwaway repository and a bare "remote" next to it, installs the hook the way the documentation
says (``git config core.hooksPath scripts/hooks``, in the scratch repository only), and pushes.  The scratch trees hold
small stand-ins for the two test modules the hook runs, so the tests are fast and need no network, controller or server.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "scripts" / "hooks" / "pre-push"
# Built from parts so this file itself never holds the retired product name the scan looks for.
RETIRED_NAME = "her" + "dr"
# The ruff version the hook and pyproject.toml both name (a test below keeps the two equal).
PINNED_RUFF = "0.17.3"

STUB_TEST = '''\
import unittest
from pathlib import Path

class Stub(unittest.TestCase):
    def test_marker(self):
        import os, time
        here = Path(__file__).parent
        if here.joinpath("sleep_{name}").exists():
            Path(os.environ["STARTED_FILE"]).write_text("started")
            time.sleep(60)
        self.assertFalse(here.joinpath("fail_{name}").exists(), "stand-in failure for {name}")
'''


class PrePushCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pre push ")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "PYTHON"))}
        self.env.update(
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
            GIT_AUTHOR_NAME="Example Author", GIT_AUTHOR_EMAIL="author@example.test",
            GIT_COMMITTER_NAME="Example Author", GIT_COMMITTER_EMAIL="author@example.test",
            TMPDIR=str(self.base),
        )
        # A stand-in `ruff` that reports the pinned version and passes, ahead of any real one, so these tests do not depend on what the machine has installed.
        self.stand_in_bin = self.base / "stand-in-bin"
        self.stand_in_bin.mkdir()
        self.install_ruff(self.stand_in_bin, version=PINNED_RUFF, exit_code=0)
        self.env["PATH"] = f"{self.stand_in_bin}{os.pathsep}{self.env.get('PATH', '')}"
        # The scratch tree lives in a directory whose name holds a space: every path must be quoted.
        self.repo = self.base / "work tree"
        self.remote = self.base / "remote repo.git"
        self._init_repo(self.repo, self.remote)

    # -- helpers --------------------------------------------------------------------------------------------------

    @staticmethod
    def install_ruff(directory: Path, *, version: str, exit_code: int, output: str = "") -> None:
        """A stand-in `ruff`: `--version` prints the given version; `check` prints the output and exits with the given code."""
        program = directory / "ruff"
        program.write_text(f"#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'ruff {version}'; exit 0; fi\n[ -z '{output}' ] || echo '{output}'\nexit {exit_code}\n")
        program.chmod(0o755)

    def git(self, *args: str, cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(["git", *args], cwd=cwd or self.repo, env=self.env, text=True, capture_output=True)
        if check and result.returncode != 0:
            self.fail(f"git {' '.join(args)} failed: {result.stderr}")
        return result

    def _init_repo(self, repo: Path, remote: Path) -> None:
        subprocess.run(["git", "init", "-q", "--bare", str(remote)], env=self.env, check=True)
        repo.mkdir()
        self.git("init", "-q", "-b", "main", cwd=repo)
        (repo / "scripts" / "hooks").mkdir(parents=True)
        shutil.copy2(HOOK, repo / "scripts" / "hooks" / "pre-push")
        shutil.copy2(ROOT / "scripts" / "legacy_brand_scan.py", repo / "scripts" / "legacy_brand_scan.py")
        shutil.copy2(ROOT / "scripts" / "legacy_brand_classification.json", repo / "scripts" / "legacy_brand_classification.json")
        (repo / "src").mkdir()
        (repo / "src" / "module.py").write_text("VALUE = 1\n")
        (repo / "tests").mkdir()
        (repo / "tests" / "__init__.py").write_text("")
        for name in ("neutrality_scan", "legacy_brand_scan"):
            (repo / "tests" / f"test_{name}.py").write_text(STUB_TEST.format(name=name))
        self.git("add", "-A", cwd=repo)
        self.git("commit", "-q", "-m", "base", cwd=repo)
        self.git("remote", "add", "origin", str(remote), cwd=repo)
        # The documented install step, in this scratch repository only.
        self.git("config", "core.hooksPath", "scripts/hooks", cwd=repo)

    def commit(self, path: str, text: str, message: str = "change", cwd: Path | None = None) -> None:
        root = cwd or self.repo
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        self.git("add", "-A", cwd=root)
        self.git("commit", "-q", "-m", message, cwd=root)

    def push(self, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return self.git("push", *args, cwd=cwd, check=False)

    def remote_has(self, branch: str) -> bool:
        return self.git("rev-parse", "--verify", "-q", f"refs/heads/{branch}", cwd=self.remote, check=False).returncode == 0

    def tree_state(self, cwd: Path | None = None) -> tuple[str, list[str]]:
        root = cwd or self.repo
        status = self.git("status", "--porcelain", "--ignored", cwd=root).stdout
        bytecode = sorted(str(p) for p in root.rglob("__pycache__"))
        return status, bytecode

    def assert_refused(self, result: subprocess.CompletedProcess[str], check: str) -> None:
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"FAILED  {check}", result.stderr)
        self.assertIn("why it matters:", result.stderr)
        self.assertIn("to see it again:", result.stderr)
        self.assertIn("push refused", result.stderr)
        self.assertIn("full gate", result.stderr)


class PassAndRefuse(PrePushCase):
    def test_clean_tree_passes_and_pushes(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("src/module.py", "VALUE = 2\n")
        result = self.push("origin", "work")
        self.assertEqual(result.returncode, 0, result.stderr)
        for check in ("compile", "whitespace", "brand", "neutrality", "ruff"):
            self.assertIn(f"ok      {check}", result.stderr)
        self.assertTrue(self.remote_has("work"))

    def test_compile_failure_refuses(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("src/broken.py", "def broken(:\n    pass\n")
        result = self.push("origin", "work")
        self.assert_refused(result, "compile")
        self.assertFalse(self.remote_has("work"))

    def test_whitespace_failure_refuses(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("notes.txt", "trailing space \n")
        result = self.push("origin", "work")
        self.assert_refused(result, "whitespace")
        self.assertIn("trailing whitespace", result.stderr)
        self.assertFalse(self.remote_has("work"))

    def test_retired_name_refuses(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("notes/extra.txt", f"mentions {RETIRED_NAME} here\n")
        result = self.push("origin", "work")
        self.assert_refused(result, "brand")
        self.assertFalse(self.remote_has("work"))

    def test_each_scan_module_failure_refuses(self) -> None:
        for name in ("neutrality_scan", "legacy_brand_scan"):
            with self.subTest(module=name):
                self.git("checkout", "-q", "-B", f"work-{name}", "main")
                self.commit("tests/" + f"fail_{name}", "x\n")
                result = self.push("origin", f"work-{name}")
                self.assert_refused(result, "neutrality")
                self.assertIn(f"stand-in failure for {name}", result.stderr)
                self.assertFalse(self.remote_has(f"work-{name}"))

    def test_all_failures_are_reported_together(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("src/broken.py", "def broken(:\n")
        self.commit("notes.txt", "trailing \n")
        result = self.push("origin", "work")
        self.assertIn("FAILED  compile", result.stderr)
        self.assertIn("FAILED  whitespace", result.stderr)
        self.assertIn("failed: compile whitespace", result.stderr)

    def test_no_verify_bypasses(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("notes.txt", "trailing \n")
        self.assertEqual(self.push("--no-verify", "origin", "work").returncode, 0)
        self.assertTrue(self.remote_has("work"))


class WhatIsPushed(PrePushCase):
    """The source checks judge the pushed commit, not the state of the checkout."""

    def test_a_broken_commit_pushed_by_refspec_from_a_clean_checkout_is_refused(self) -> None:
        self.git("checkout", "-q", "-b", "side")
        self.commit("src/broken.py", "def broken(:\n")
        self.git("checkout", "-q", "main")
        self.assertEqual(self.git("status", "--porcelain").stdout, "")
        result = self.push("origin", "side:side")
        self.assert_refused(result, "compile")
        self.assertFalse(self.remote_has("side"))

    def test_each_source_check_judges_the_pushed_commit_not_the_checkout(self) -> None:
        for name, path, text, check in (
            ("brand", "notes/extra.txt", f"mentions {RETIRED_NAME}\n", "brand"),
            ("neutrality", "tests/fail_neutrality_scan", "x\n", "neutrality"),
        ):
            with self.subTest(check=name):
                self.git("checkout", "-q", "-B", f"side-{name}", "main")
                self.commit(path, text)
                self.git("checkout", "-q", "main")
                self.assert_refused(self.push("origin", f"side-{name}:side-{name}"), check)
                self.assertFalse(self.remote_has(f"side-{name}"))

    def test_uncommitted_edits_neither_fail_nor_pass_a_push(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("src/module.py", "VALUE = 5\n")
        # A broken edit and a broken new file that are not being pushed.
        (self.repo / "src" / "module.py").write_text("def broken(:\n")
        (self.repo / "src" / "untracked.py").write_text("def broken(:\n")
        before = self.tree_state()
        result = self.push("origin", "work")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.remote_has("work"))
        self.assertEqual(self.tree_state(), before)
        self.assertEqual((self.repo / "src" / "module.py").read_text(), "def broken(:\n")
        # And a clean working tree does not rescue a broken pushed commit.
        self.git("checkout", "-q", "--", "src/module.py")
        (self.repo / "src" / "untracked.py").unlink()
        self.commit("src/module.py", "def broken(:\n")
        self.git("checkout", "-q", "HEAD~1", "--", "src/module.py")
        self.assert_refused(self.push("origin", "work"), "compile")

    def test_several_refs_are_each_checked(self) -> None:
        self.git("checkout", "-q", "-b", "good")
        self.commit("good.txt", "fine\n")
        self.git("checkout", "-q", "-b", "bad", "main")
        self.commit("src/broken.py", "def broken(:\n")
        result = self.push("origin", "good", "bad")
        self.assert_refused(result, "compile")
        self.assertIn("checking good", result.stderr)
        self.assertIn("checking bad", result.stderr)
        self.assertIn("failed: compile (bad);", result.stderr)
        # The refused push moved neither ref.
        self.assertFalse(self.remote_has("good"))
        self.assertFalse(self.remote_has("bad"))

    def test_two_refs_that_are_both_clean_pass(self) -> None:
        self.git("checkout", "-q", "-b", "one")
        self.commit("one.txt", "fine\n")
        self.git("checkout", "-q", "-b", "two", "main")
        self.commit("two.txt", "fine\n")
        result = self.push("origin", "one", "two")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.remote_has("one") and self.remote_has("two"))

    def test_an_interrupt_leaves_no_scratch_directory(self) -> None:
        self.git("checkout", "-q", "-b", "slow")
        self.commit("tests/sleep_neutrality_scan", "x\n")
        tip = self.git("rev-parse", "HEAD").stdout.strip()
        started = self.base / "started"
        env = dict(self.env, STARTED_FILE=str(started))
        process = subprocess.Popen(
            [str(self.repo / "scripts" / "hooks" / "pre-push"), "origin", str(self.remote)], cwd=self.repo, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True, start_new_session=True,
        )
        try:
            process.stdin.write(f"refs/heads/slow {tip} refs/heads/slow {'0' * 40}\n")
            process.stdin.close()
            deadline = time.monotonic() + 30
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(started.exists(), "the stand-in test never started")
            self.assertTrue(any(p.name.startswith("pre-push.") for p in self.base.iterdir()))
            os.killpg(process.pid, signal.SIGINT)   # what Ctrl-C sends: the hook and its children
            process.wait(timeout=30)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual([p.name for p in self.base.iterdir() if p.name.startswith("pre-push.")], [])


class Ranges(PrePushCase):
    def test_deletion_runs_no_content_checks(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("notes.txt", "fine\n")
        self.assertEqual(self.push("origin", "work").returncode, 0)
        # Break the checked-out tree; a deletion must still go through and say it checked nothing.
        self.commit("src/broken.py", "def broken(:\n")
        result = self.push("origin", "--delete", "work")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("nothing to check", result.stderr)
        self.assertNotIn("ok      compile", result.stderr)
        self.assertFalse(self.remote_has("work"))

    def test_deleting_by_empty_source_refspec_runs_no_content_checks(self) -> None:
        for branch in ("gone-a", "gone-b"):
            self.git("checkout", "-q", "-B", branch, "main")
            self.commit(f"{branch}.txt", "fine\n")
            self.assertEqual(self.push("origin", branch).returncode, 0)
        self.commit("src/broken.py", "def broken(:\n")
        result = self.push("origin", ":gone-a")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("nothing to check", result.stderr)
        self.assertNotIn("checking", result.stderr)
        self.assertFalse(self.remote_has("gone-a"))
        # A deletion together with a clean branch checks only the branch.
        self.git("checkout", "-q", "-B", "fresh", "main")
        self.commit("fresh.txt", "fine\n")
        result = self.push("origin", ":gone-b", "fresh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("checking fresh", result.stderr)
        self.assertNotIn("checking gone-b", result.stderr)
        self.assertFalse(self.remote_has("gone-b"))
        self.assertTrue(self.remote_has("fresh"))

    def test_update_checks_only_the_new_commits(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("old.txt", "old trailing \n")
        self.assertEqual(self.push("--no-verify", "origin", "work").returncode, 0)
        self.commit("new.txt", "clean\n")
        result = self.push("origin", "work")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.commit("newer.txt", "dirty \n")
        self.assert_refused(self.push("origin", "work"), "whitespace")

    def test_new_branch_is_checked_against_the_remote_main(self) -> None:
        # main already carries an old whitespace error on the remote; a new branch must not be blamed for it.
        self.commit("old.txt", "old trailing \n", cwd=self.repo)
        self.assertEqual(self.push("--no-verify", "origin", "main").returncode, 0)
        self.git("fetch", "-q", "origin")
        self.git("checkout", "-q", "-b", "clean-branch")
        self.commit("fresh.txt", "clean\n")
        result = self.push("origin", "clean-branch")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.git("checkout", "-q", "-b", "dirty-branch", "main")
        self.commit("fresh2.txt", "dirty \n")
        self.assert_refused(self.push("origin", "dirty-branch"), "whitespace")

    def test_new_branch_without_a_remote_main_checks_the_whole_branch(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("early.txt", "early trailing \n")
        self.commit("late.txt", "clean\n")
        self.assertFalse(self.remote_has("main"))
        self.assert_refused(self.push("origin", "work"), "whitespace")
        self.assertFalse(self.remote_has("work"))
        # A first push of a clean branch is accepted.
        self.git("checkout", "-q", "-b", "clean", "main")
        self.assertEqual(self.push("origin", "clean").returncode, 0)

    def test_a_push_to_a_url_remote_has_no_tracking_refs_and_checks_the_whole_branch(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("early.txt", "early trailing \n")
        self.assert_refused(self.push(str(self.remote), "work"), "whitespace")


class Invariants(PrePushCase):
    def test_a_run_leaves_the_tree_unchanged(self) -> None:
        self.git("checkout", "-q", "-b", "work")
        self.commit("src/module.py", "VALUE = 3\n")
        before = self.tree_state()
        self.assertEqual(before[1], [])
        self.assertEqual(self.push("origin", "work").returncode, 0)
        self.assertEqual(self.tree_state(), before)
        self.commit("src/broken.py", "def broken(:\n")
        before = self.tree_state()
        self.assertNotEqual(self.push("origin", "work").returncode, 0)
        self.assertEqual(self.tree_state(), before)
        # The scratch directory the hook used is gone.
        self.assertEqual([p.name for p in self.base.iterdir() if p.name.startswith("pre-push.")], [])

    def test_a_linked_worktree_uses_it_the_same_way(self) -> None:
        worktree = self.base / "linked"
        self.git("worktree", "add", "-q", "-b", "wt-clean", str(worktree), "main")
        self.commit("src/module.py", "VALUE = 4\n", cwd=worktree)
        result = self.push("origin", "wt-clean", cwd=worktree)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ok      compile", result.stderr)
        self.assertTrue(self.remote_has("wt-clean"))
        self.assertEqual(self.tree_state(worktree)[1], [])

        self.git("worktree", "add", "-q", "-b", "wt-dirty", str(self.base / "linked2"), "main")
        other = self.base / "linked2"
        self.commit("notes.txt", "trailing \n", cwd=other)
        self.assert_refused(self.push("origin", "wt-dirty", cwd=other), "whitespace")
        self.assertFalse(self.remote_has("wt-dirty"))

    def test_the_hook_is_executable_and_neutral(self) -> None:
        self.assertTrue(os.access(HOOK, os.X_OK), "scripts/hooks/pre-push must be executable (mode 100755)")
        text = HOOK.read_text()
        self.assertTrue(text.startswith("#!/bin/sh\n"))
        # Offline by construction: no network client is named, and nothing starts a server.
        for word in ("curl", "wget", "ssh ", "nc ", "forgecommand serve", "docker"):
            self.assertNotIn(word, text, word)
        # One obvious list holds the checks.
        self.assertIn('\nCHECKS="compile whitespace brand neutrality ruff state_docs"\n', text)

    def test_the_hook_in_this_checkout_is_tracked_executable(self) -> None:
        result = subprocess.run(["git", "ls-files", "-s", "scripts/hooks/pre-push"], cwd=ROOT, text=True, capture_output=True)
        if result.returncode != 0 or not result.stdout.strip():
            self.skipTest("not yet tracked in this checkout")
        self.assertTrue(result.stdout.startswith("100755"), result.stdout)


class RuffCheck(PrePushCase):
    """FC-37.4 (D-107): the lint check runs when the pinned ruff is installed, is visibly skipped when ruff is missing, and refuses a different version."""

    def push_a_change(self) -> subprocess.CompletedProcess[str]:
        self.git("checkout", "-q", "-b", "work")
        self.commit("src/module.py", "VALUE = 2\n")
        return self.push("origin", "work")

    def test_a_lint_finding_refuses_the_push_and_shows_the_output(self) -> None:
        self.install_ruff(self.stand_in_bin, version=PINNED_RUFF, exit_code=1, output="src/module.py:1:1: F821 Undefined name")
        result = self.push_a_change()
        self.assert_refused(result, "ruff")
        self.assertIn("F821 Undefined name", result.stderr)
        self.assertIn(f"pip install ruff=={PINNED_RUFF}", result.stderr)
        self.assertFalse(self.remote_has("work"))

    def test_a_different_ruff_version_is_refused_with_the_version_to_install(self) -> None:
        self.install_ruff(self.stand_in_bin, version="9.9.9", exit_code=0)
        result = self.push_a_change()
        self.assert_refused(result, "ruff")
        self.assertIn("ruff 9.9.9", result.stderr)
        self.assertIn(f"ruff {PINNED_RUFF}", result.stderr)
        self.assertFalse(self.remote_has("work"))

    def test_a_missing_ruff_is_skipped_visibly_and_the_push_goes_ahead(self) -> None:
        # A PATH of only the tools the hook needs, so no real ruff can be found.
        tools = self.base / "plain-bin"
        tools.mkdir()
        for name in ("git", "tar", "python3", "sh", "date", "awk", "sed", "head", "mktemp", "rm", "mv", "cat", "mkdir", "cut", "sort", "uniq", "grep", "basename", "dirname", "env", "tr", "sleep", "kill", "touch", "wc", "ls", "id", "tail"):
            found = shutil.which(name)
            if found:
                (tools / name).symlink_to(found)
        self.env["PATH"] = str(tools)
        result = self.push_a_change()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SKIPPED ruff", result.stderr)
        self.assertIn("ruff is not installed", result.stderr)
        self.assertNotIn("ok      ruff", result.stderr)
        self.assertTrue(self.remote_has("work"))

    def test_the_hook_and_pyproject_name_the_same_ruff_version(self) -> None:
        import re
        import tomllib
        pinned = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["ruff"]["required-version"]
        self.assertEqual(f"=={PINNED_RUFF}", pinned)
        self.assertEqual(PINNED_RUFF, re.search(r"(?m)^RUFF_VERSION=(\S+)$", HOOK.read_text(encoding="utf-8")).group(1))


if __name__ == "__main__":
    unittest.main()
