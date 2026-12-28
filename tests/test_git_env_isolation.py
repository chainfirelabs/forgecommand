"""The suite never writes into a real repository's git config, even when git's repository variables are inherited."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLEAN = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _git(*args: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, env=env or CLEAN, capture_output=True, text=True, check=True)


def _scratch_with_worktree(base: Path) -> tuple[Path, Path, Path]:
    repo = base / "scratch"
    repo.mkdir()
    _git("init", "-q", "-b", "main", str(repo))
    _git("-C", str(repo), "-c", "user.name=S", "-c", "user.email=s@example.invalid", "commit", "-q", "--allow-empty", "-m", "x")
    wt = base / "wt"
    _git("-C", str(repo), "worktree", "add", "-q", str(wt), "-b", "side")
    return repo, wt, repo / ".git" / "worktrees" / "wt"


def _load_runner():
    spec = importlib.util.spec_from_file_location("run_tests_parallel_under_test", ROOT / "scripts" / "run_tests_parallel.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class GitEnvIsolationTests(unittest.TestCase):
    def test_suite_leaves_git_dir_repository_config_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, wt, gitdir = _scratch_with_worktree(Path(tmp))
            config = repo / ".git" / "config"
            before = config.read_bytes()
            env = dict(CLEAN, GIT_DIR=str(gitdir), PYTHONPATH=str(wt / "src"))
            # Run the suite from the scratch worktree's copy of the tests so nothing resolves to the real checkout's tests.
            done = subprocess.run(
                [sys.executable, "-m", "unittest", "-q", "tests.test_repository_context"], cwd=ROOT, env=dict(env, PYTHONPATH=str(ROOT / "src")),
                capture_output=True, text=True, timeout=600, check=False,
            )
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertEqual(config.read_bytes(), before)

    def test_without_the_scrub_the_leak_is_real(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, _wt, gitdir = _scratch_with_worktree(Path(tmp))
            config = repo / ".git" / "config"
            before = config.read_bytes()
            env = dict(CLEAN, GIT_DIR=str(gitdir))
            victim = Path(tmp) / "victim"
            subprocess.run(["git", "init", "-q", "-b", "main", str(victim)], env=env, capture_output=True, check=True)
            subprocess.run(["git", "-C", str(victim), "config", "user.name", "Test"], env=env, capture_output=True, check=True)
            self.assertNotEqual(config.read_bytes(), before)

    def test_runner_children_env_has_no_git_redirects(self) -> None:
        runner = _load_runner()
        env = runner.clean_git_env({"GIT_DIR": "x", "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "a", "GIT_CONFIG_VALUE_0": "b", "GIT_CONFIG_GLOBAL": "g", "PATH": "p"})
        self.assertEqual(env, {"GIT_CONFIG_GLOBAL": "g", "PATH": "p"})

    def test_runner_fails_when_a_test_writes_the_checkout_config(self) -> None:
        runner = _load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "checkout"
            (root / "tests").mkdir(parents=True)
            (root / "src").mkdir()
            _git("init", "-q", "-b", "main", str(root))
            (root / "tests" / "test_leaky.py").write_text(
                "import subprocess, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_it(self):\n"
                f"        subprocess.run(['git', '-C', {str(root)!r}, 'config', 'user.name', 'Leak'], check=True)\n",
                encoding="utf-8",
            )
            runner.ROOT = root
            runner.TESTS = root / "tests"
            err, out = io.StringIO(), io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                code = runner.main(["--workers", "1", "test_leaky"])
            self.assertEqual(code, 1, out.getvalue())
            self.assertIn("own git config changed", err.getvalue())
            self.assertIn("user.name=Leak", err.getvalue())

    def test_runner_ignores_branch_sections_another_worktree_adds(self) -> None:
        runner = _load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "checkout"
            (root / "tests").mkdir(parents=True)
            (root / "src").mkdir()
            _git("init", "-q", "-b", "main", str(root))
            (root / "tests" / "test_branchy.py").write_text(
                "import subprocess, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_it(self):\n"
                f"        subprocess.run(['git', '-C', {str(root)!r}, 'config', 'branch.side.remote', 'origin'], check=True)\n",
                encoding="utf-8",
            )
            runner.ROOT = root
            runner.TESTS = root / "tests"
            err, out = io.StringIO(), io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                code = runner.main(["--workers", "1", "test_branchy"])
            self.assertEqual(code, 0, err.getvalue())
            self.assertNotIn("own git config changed", err.getvalue())


if __name__ == "__main__":
    unittest.main()
