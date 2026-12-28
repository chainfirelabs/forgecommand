"""The parallel test runner prints the whole FAIL and ERROR blocks of a failed module, not just the last lines of its output."""
from __future__ import annotations

import importlib.util
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location("run_tests_parallel", Path(__file__).resolve().parents[1] / "scripts" / "run_tests_parallel.py")
runner = importlib.util.module_from_spec(_SPEC)
sys.modules["run_tests_parallel"] = runner
_SPEC.loader.exec_module(runner)

OUTPUT = """.F.E
======================================================================
FAIL: test_a (tests.test_x.Case.test_a)
----------------------------------------------------------------------
Traceback (most recent call last):
  File "x.py", line 1, in test_a
AssertionError: 1 != 2

======================================================================
ERROR: test_b (tests.test_x.Case.test_b)
----------------------------------------------------------------------
Traceback (most recent call last):
KeyError: 'b'

----------------------------------------------------------------------
Ran 4 tests in 0.1s

FAILED (failures=1, errors=1)
"""


class SkipOnlyTests(unittest.TestCase):
    def test_a_module_that_only_skipped_passes_and_is_reported_skip_only(self) -> None:
        skipped = runner.Outcome(module="m", returncode=0, tests=0, skipped=2)
        self.assertTrue(skipped.skip_only)
        self.assertTrue(skipped.ok)

    def test_a_module_with_no_test_and_no_skip_still_fails(self) -> None:
        self.assertFalse(runner.Outcome(module="m", returncode=0, tests=0, skipped=0).ok)
        self.assertFalse(runner.Outcome(module="m", returncode=0, tests=0, skipped=0, problem="no tests were run").ok)

    def test_a_failing_or_timed_out_skip_only_module_still_fails(self) -> None:
        self.assertFalse(runner.Outcome(module="m", returncode=1, tests=0, skipped=2).ok)
        self.assertFalse(runner.Outcome(module="m", returncode=0, tests=0, skipped=2, timed_out=True).ok)

    def test_a_module_that_ran_tests_is_not_skip_only(self) -> None:
        self.assertFalse(runner.Outcome(module="m", returncode=0, tests=3, skipped=1).skip_only)


class JointTreeTests(unittest.TestCase):
    """R-S2: --require-joint fails unless every named tree is at the checkout's HEAD."""

    def run_with(self, heads: dict[str, str], env: dict[str, str]) -> tuple[str, str | None]:
        def fake(argv, **_kw):
            return mock.Mock(stdout=heads.get(argv[2], "") + "\n", stderr="not a repository")
        with mock.patch.object(runner.subprocess, "run", side_effect=fake):
            return runner.joint_tree_problem(env, Path("/co"))

    def joint_env_after_main(self, preset: dict[str, str]) -> dict[str, str]:
        seen: dict[str, str] = {}

        def stop(env, _root):
            seen.update({k: v for k, v in env.items() if k.startswith("FC_PX11_")})
            return "stub", "stop here"

        with mock.patch.dict(os.environ, preset, clear=False), mock.patch.object(runner, "joint_tree_problem", side_effect=stop):
            for name in ("FC_PX11_CONTROLLER_TREE", "FC_PX11_WORKER_TREE"):
                if name not in preset:
                    os.environ.pop(name, None)
            with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(1, runner.main(["--require-joint", "--memory-max", "0", "test_gate_tools"]))
        return seen

    def test_require_joint_defaults_both_trees_to_this_checkout(self) -> None:
        seen = self.joint_env_after_main({})
        self.assertEqual(str(runner.ROOT), seen.get("FC_PX11_CONTROLLER_TREE"))
        self.assertEqual(str(runner.ROOT), seen.get("FC_PX11_WORKER_TREE"))

    def test_require_joint_keeps_a_tree_that_is_already_set(self) -> None:
        seen = self.joint_env_after_main({"FC_PX11_CONTROLLER_TREE": "/elsewhere"})
        self.assertEqual("/elsewhere", seen.get("FC_PX11_CONTROLLER_TREE"))

    def test_trees_at_the_checkout_commit_pass_and_all_three_are_printed(self) -> None:
        shown, problem = self.run_with({"/co": "aaa", "/c": "aaa", "/w": "aaa"}, {"FC_PX11_CONTROLLER_TREE": "/c", "FC_PX11_WORKER_TREE": "/w"})
        self.assertIsNone(problem)
        self.assertEqual("checkout aaa, controller tree aaa, worker tree aaa", shown)

    def test_a_worker_tree_at_another_commit_fails(self) -> None:
        _shown, problem = self.run_with({"/co": "aaa", "/w": "bbb"}, {"FC_PX11_WORKER_TREE": "/w"})      # mutant: only presence is checked
        self.assertIn("worker tree", problem or "")

    def test_a_controller_tree_at_another_commit_or_unresolvable_fails(self) -> None:
        self.assertIn("controller tree", self.run_with({"/co": "aaa", "/c": "bbb"}, {"FC_PX11_CONTROLLER_TREE": "/c"})[1] or "")
        self.assertIn("controller tree", self.run_with({"/co": "aaa"}, {"FC_PX11_CONTROLLER_TREE": "/c"})[1] or "")

    def test_an_unset_tree_is_not_compared(self) -> None:
        self.assertIsNone(self.run_with({"/co": "aaa"}, {})[1])


class FailureLinesTests(unittest.TestCase):
    def test_every_failing_test_keeps_its_header_and_traceback(self) -> None:
        text = "\n".join(runner.failure_lines(OUTPUT + "noise\n" * 200))
        self.assertIn("FAIL: test_a (tests.test_x.Case.test_a)", text)
        self.assertIn("ERROR: test_b (tests.test_x.Case.test_b)", text)
        self.assertIn("AssertionError: 1 != 2", text)
        self.assertIn("KeyError: 'b'", text)
        self.assertNotIn("Ran 4 tests", text)

    def test_output_without_a_failure_block_falls_back_to_its_last_lines(self) -> None:
        lines = runner.failure_lines("\n".join(f"line {number}" for number in range(100)))
        self.assertEqual(60, len(lines))
        self.assertEqual("line 99", lines[-1])

    def test_a_very_long_failure_is_cut_with_a_plain_note(self) -> None:
        out = runner.failure_lines("FAIL: t (m.c.t)\n" + "x\n" * 500, limit=50)
        self.assertEqual(51, len(out))
        self.assertIn("more lines", out[-1])



class _Flushed(io.StringIO):
    """Keeps what had been written at each flush: what a reader of a killed job's log would have."""

    def __init__(self) -> None:
        super().__init__()
        self.seen: list[str] = []

    def flush(self) -> None:
        self.seen.append(self.getvalue())


class EarlyFailureTests(unittest.TestCase):
    """A job killed part way through has already printed the detail of every module that failed."""

    def run_two(self) -> tuple[str, list[str], str]:
        order: list[str] = []

        def fake(path, *_args, **_kwargs):
            order.append(path.stem)
            if len(order) == 1:
                return runner.Outcome(module=path.stem, returncode=1, tests=4, output=OUTPUT)
            return runner.Outcome(module=path.stem, returncode=0, tests=1, output="Ran 1 test in 0.1s\n\nOK\n")

        out = _Flushed()
        with mock.patch.object(runner, "run_module", side_effect=fake), mock.patch("sys.stdout", out):
            self.assertEqual(1, runner.main(["--workers", "1", "--memory-max", "0", "test_gate_tools", "test_public_ci"]))
        return out.getvalue(), out.seen, order[0]

    def test_the_detail_is_printed_and_flushed_when_the_module_finishes(self) -> None:
        text, flushed, failed = self.run_two()
        header = f"----- failed module {failed}: exit status 1 (printed as it finished) -----"
        self.assertRegex(text, rf"(?m)^\[1/2\] FAIL {failed} \(4 tests, 0\.0s\)\n{re.escape(header)}\n")
        self.assertLess(text.index(header), text.index("[2/2] ok"))
        self.assertLess(text.index("  | AssertionError: 1 != 2"), text.index("[2/2] ok"))
        self.assertTrue(any("  | KeyError: 'b'" in seen and "[2/2]" not in seen for seen in flushed), "not flushed before the next module")
        self.assertEqual(1, text.count("----- failed module "), "a module that passed prints no detail")

    def test_the_end_summary_stays_and_failure_lines_are_not_counted_twice(self) -> None:
        text, _flushed, failed = self.run_two()
        summary = text.index(f"\n===== {failed}: exit status 1 =====\n")
        self.assertGreater(summary, text.index("[2/2] ok"))
        for start in ("FAIL: ", "ERROR: "):
            lines = [match.start() for match in re.finditer(rf"(?m)^{start}", text)]
            self.assertEqual(1, len(lines), start)
            self.assertGreater(lines[0], summary)
        self.assertRegex(text, r"(?m)^Modules: 2/2 finished, 1 failed; tests: 5, skipped: 0; ")


class ModuleHomeTests(unittest.TestCase):
    """``--module-home`` (the CI gate) gives each module a home of its own under TMPDIR; without it HOME is the caller's."""

    def homes(self, runs: int, **options) -> list[dict]:
        seen: list[dict] = []

        def fake(_argv, **kwargs):
            env = kwargs["env"]
            config = Path(env["HOME"], ".gitconfig")
            seen.append({"HOME": env["HOME"], "exists": os.path.isdir(env["HOME"]), "config": config.read_text() if config.is_file() else ""})
            child = mock.Mock(returncode=0, pid=0)
            child.communicate.return_value = ("Ran 1 test in 0.1s\n\nOK\n", None)
            return child

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(runner.subprocess, "Popen", side_effect=fake), mock.patch.object(runner.os, "killpg"), \
                mock.patch.dict(os.environ, {"HOME": "/home/tester"}):
            for _ in range(runs):
                runner.run_module(runner.TESTS / "test_run_tests_parallel.py", Path(tmp), 5, runner.Registry(), **options)
        return seen

    def test_each_module_gets_its_own_home_under_the_temporary_folder_and_it_is_removed(self) -> None:
        first, second = self.homes(2, module_home=True)
        self.assertNotEqual(first["HOME"], second["HOME"])
        for seen in (first, second):
            self.assertEqual(tempfile.gettempdir(), os.path.dirname(seen["HOME"]))
            self.assertTrue(seen["exists"])
            self.assertFalse(os.path.exists(seen["HOME"]))
            self.assertIn('path = "/home/tester/.gitconfig"', seen["config"])

    def test_without_the_option_the_home_is_the_callers(self) -> None:
        self.assertEqual("/home/tester", self.homes(1)[0]["HOME"])

    def test_the_option_reaches_every_module(self) -> None:
        for argv, expected in ((["--module-home"], True), ([], False)):
            with mock.patch.object(runner, "run_module", return_value=runner.Outcome(module="m", returncode=0, tests=1)) as run, \
                    mock.patch("sys.stdout", io.StringIO()):
                self.assertEqual(0, runner.main([*argv, "--memory-max", "0", "test_gate_tools"]))
            self.assertIs(expected, run.call_args.kwargs["module_home"])


class PreloadTests(unittest.TestCase):
    """PX-R8 D0: a module run alone gets the suite seams of tests/__init__.py, as in the sequential gate (``discover -s tests`` imports the module top-level, not the package)."""

    def test_the_module_child_imports_the_tests_package_before_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, PYTHONPATH=str(runner.ROOT / "src"), FC_PRELOAD_CHILD="1", XDG_RUNTIME_DIR=tmp)
            argv = [sys.executable, "-c", runner.PRELOAD, "discover", "-s", "tests", "-p", "test_run_tests_parallel.py", "-k", "test_child_sees_the_suite_seams"]
            done = subprocess.run(argv, cwd=runner.ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(0, done.returncode, done.stderr[-2000:])
        self.assertIn("Ran 1 test", done.stderr)
        self.assertNotIn("skipped", done.stderr)

    @unittest.skipUnless(os.environ.get("FC_PRELOAD_CHILD") == "1", "runs only as the preload child")
    def test_child_sees_the_suite_seams(self) -> None:
        from forgecommand.worker import job_group
        self.assertIn("tests", sys.modules)
        self.assertNotIn("tests.test_run_tests_parallel", sys.modules)      # (imported top-level, as discovery does)
        self.assertEqual("_suite_scope_delegated", job_group.manager_answer.__name__)


if __name__ == "__main__":
    unittest.main()


class MemoryCapTests(unittest.TestCase):
    ARGV = ["python3", "-m", "unittest"]

    def test_scope_wrapper_argv(self) -> None:
        with mock.patch.object(runner, "_scope_works", return_value=True):
            cap = runner.choose_memory_cap("4G")
        self.assertEqual(cap.mode, "scope")
        self.assertEqual(cap.note, "")
        self.assertEqual(
            cap.wrap(self.ARGV),
            ["systemd-run", "--user", "--scope", "--quiet", "--collect", "-p", "MemoryMax=4G", "-p", "MemorySwapMax=0", "--", *self.ARGV],
        )

    def test_failed_probe_falls_back_to_prlimit_with_a_plain_message(self) -> None:
        with mock.patch.object(runner, "_scope_works", return_value=False), mock.patch.object(runner.shutil, "which", return_value="/usr/bin/prlimit"):
            cap = runner.choose_memory_cap("4G")
        self.assertEqual(cap.mode, "prlimit")
        self.assertIn("systemd-run with a user manager is unavailable", cap.note)
        self.assertIn("prlimit --as", cap.note)
        self.assertEqual(cap.wrap(self.ARGV), ["prlimit", "--as=4294967296", *self.ARGV])

    def test_no_systemd_and_no_prlimit_says_no_cap_applies(self) -> None:
        with mock.patch.object(runner, "_scope_works", return_value=False), mock.patch.object(runner.shutil, "which", return_value=None):
            cap = runner.choose_memory_cap("4G")
        self.assertEqual(cap.mode, "none")
        self.assertIn("no memory cap is applied", cap.note)
        self.assertEqual(cap.wrap(self.ARGV), self.ARGV)

    def test_none_and_zero_turn_the_cap_off_without_probing(self) -> None:
        for value in ("none", "0", "NONE"):
            with mock.patch.object(runner, "_scope_works", side_effect=AssertionError("probed")):
                cap = runner.choose_memory_cap(value)
            self.assertEqual(cap.wrap(self.ARGV), self.ARGV)
            self.assertEqual(cap.note, "")

    def test_a_bad_size_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            runner.choose_memory_cap("lots")

    def test_a_killed_module_is_reported_as_hitting_the_cap(self) -> None:
        cap = runner.MemoryCap("scope", "4G")
        with mock.patch.object(runner.subprocess, "Popen") as popen:
            child = popen.return_value
            child.communicate.return_value = ("", None)
            child.returncode = -9
            with tempfile.TemporaryDirectory() as tmp, mock.patch.object(runner.os, "killpg"):
                outcome = runner.run_module(Path(runner.TESTS / "test_run_tests_parallel.py"), Path(tmp), 5, runner.Registry(), cap)
        self.assertFalse(outcome.ok)
        self.assertIn("memory cap", outcome.problem)
