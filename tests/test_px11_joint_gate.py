"""FC-PX-11 S4: the joint tests never pass the gate by skipping (tests/px11_joint.py and the runner's --require-joint)."""
from __future__ import annotations

import importlib.util
import io
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from tests import px11_joint

_SPEC = importlib.util.spec_from_file_location("run_tests_parallel_s4", Path(__file__).resolve().parents[1] / "scripts" / "run_tests_parallel.py")
runner = importlib.util.module_from_spec(_SPEC)
sys.modules["run_tests_parallel_s4"] = runner
_SPEC.loader.exec_module(runner)


def run_class(cls: type) -> unittest.TestResult:
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(cls).run(result)
    return result


def sample(decorator) -> type:
    @decorator
    class Joint(unittest.TestCase):
        def test_one(self) -> None:
            pass
    return Joint


class HelperTests(unittest.TestCase):
    def test_unreachable_under_require_is_a_failure_not_a_skip(self) -> None:
        with mock.patch.dict(os.environ, {px11_joint.REQUIRE: "1"}):
            result = run_class(sample(px11_joint.joint(False, "no worker tree")))
        self.assertEqual(0, len(result.skipped))
        self.assertEqual(1, len(result.errors))
        self.assertIn("FC_PX11_REQUIRE_JOINT=1", result.errors[0][1])
        self.assertIn("no worker tree", result.errors[0][1])
        self.assertFalse(result.wasSuccessful())

    def test_unreachable_without_require_skips_as_before(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(px11_joint.REQUIRE, None)
            result = run_class(sample(px11_joint.joint(False, "no worker tree")))
        self.assertEqual(1, len(result.skipped))
        self.assertEqual("no worker tree", result.skipped[0][1])
        self.assertTrue(result.wasSuccessful())

    def test_reachable_runs_either_way(self) -> None:
        for value in ("1", "0"):
            with mock.patch.dict(os.environ, {px11_joint.REQUIRE: value}):
                result = run_class(sample(px11_joint.joint(True, "unused")))
            self.assertEqual((1, 0, 0), (result.testsRun, len(result.skipped), len(result.errors)), value)

    def test_the_worker_tree_is_this_checkout_unless_named(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(px11_joint.TREE, None)
            self.assertEqual(Path(__file__).resolve().parents[1], px11_joint.worker_tree())
        with mock.patch.dict(os.environ, {px11_joint.TREE: "/somewhere/else"}):
            self.assertEqual(Path("/somewhere/else"), px11_joint.worker_tree())

    def test_the_joint_modules_carry_no_hard_coded_tree_and_no_bare_skip(self) -> None:
        for name in ("test_px11_joint_access_removed.py", "test_px11_joint_27f.py"):
            source = (Path(__file__).resolve().parent / name).read_text(encoding="utf-8")
            self.assertNotIn("forgecommand-temp", source, name)
            self.assertNotIn("skipUnless", source, name)
            self.assertIn("px11_joint.worker_tree()", source, name)


class RunnerTests(unittest.TestCase):
    def test_a_joint_module_that_skips_fails_only_under_require(self) -> None:
        skipped = runner.Outcome(module="test_px11_joint_27f", returncode=0, tests=1, skipped=1)
        self.assertIn("none may skip", runner.joint_skip_problem(skipped, {"FC_PX11_REQUIRE_JOINT": "1"}))
        self.assertEqual("", runner.joint_skip_problem(skipped, {}))
        other = runner.Outcome(module="test_worker_stdio", returncode=0, tests=1, skipped=1)
        self.assertEqual("", runner.joint_skip_problem(other, {"FC_PX11_REQUIRE_JOINT": "1"}))
        clean = runner.Outcome(module="test_px11_joint_27f", returncode=0, tests=2, skipped=0)
        self.assertEqual("", runner.joint_skip_problem(clean, {"FC_PX11_REQUIRE_JOINT": "1"}))

    def test_require_joint_sets_the_variable_and_defaults_the_worker_tree_to_the_checkout(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(runner, "discover_modules", return_value=[]), \
                mock.patch("sys.stdout", io.StringIO()) as out, mock.patch("sys.stderr", io.StringIO()):
            os.environ.pop("FC_PX11_WORKER_TREE", None)
            self.assertEqual(2, runner.main(["--require-joint", "--memory-max", "0"]))       # (no module selected: it stops after the setup)
            self.assertEqual("1", os.environ["FC_PX11_REQUIRE_JOINT"])
            self.assertEqual(str(runner.ROOT), os.environ["FC_PX11_WORKER_TREE"])
        self.assertIn("joint runs: controller", out.getvalue())

    def test_the_ci_gate_passes_require_joint(self) -> None:
        gate = (runner.ROOT / "scripts" / "ci" / "gate.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/run_tests_parallel.py --require-joint", gate)


if __name__ == "__main__":
    unittest.main()
