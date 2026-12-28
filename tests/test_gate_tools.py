"""The gate tooling check fails on a missing required tool, names it, and lists optional skips without failing."""
from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("gate_tools", ROOT / "scripts" / "gate_tools.py")
gate_tools = importlib.util.module_from_spec(_SPEC)
sys.modules["gate_tools"] = gate_tools
_SPEC.loader.exec_module(gate_tools)


def _stub(directory: Path, name: str, output: str = "") -> None:
    path = directory / name
    path.write_text(f"#!/bin/sh\necho '{output}'\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class GateToolsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bin = Path(tempfile.mkdtemp(prefix="gate-tools-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(self.bin)], check=False))
        self.version = gate_tools.pinned_ruff_version()

    def missing(self) -> dict[str, str]:
        with mock.patch.dict(os.environ, {"PATH": str(self.bin)}):
            return dict(gate_tools.absent(gate_tools.required_tools()))

    def test_the_pin_is_read_from_pyproject(self) -> None:
        self.assertRegex(self.version, r"^\d+\.\d+\.\d+$")

    def test_an_empty_path_names_ruff_and_helm(self) -> None:
        missing = self.missing()
        self.assertIn("ruff", missing)
        self.assertIn("helm", missing)
        self.assertIn(f"pip install ruff=={self.version}", missing["ruff"])
        report = gate_tools.required_report(list(missing.items()))
        self.assertTrue(report.startswith("GATE TOOLING FAILED"))
        self.assertIn("  - helm: helm is not on PATH", report)

    def test_the_sshd_location_is_read_from_the_named_variable(self) -> None:
        _stub(self.bin, "example-sshd")
        for path, expected_missing in ((str(self.bin / "example-sshd"), False), (str(self.bin / "no-such-sshd"), True)):
            with self.subTest(path=path), mock.patch.dict(os.environ, {"FORGECOMMAND_SSHD_PATH": path}):
                self.assertEqual(expected_missing, "sshd" in self.missing())

    def test_a_ruff_at_another_version_is_refused(self) -> None:
        _stub(self.bin, "ruff", "ruff 0.0.1")
        self.assertIn("the pin is ruff", self.missing()["ruff"])

    def test_the_pinned_ruff_and_helm_pass(self) -> None:
        _stub(self.bin, "ruff", f"ruff {self.version}")
        _stub(self.bin, "helm")
        missing = self.missing()
        self.assertNotIn("ruff", missing)
        self.assertNotIn("helm", missing)

    def test_a_missing_python_module_is_named(self) -> None:
        with mock.patch.object(gate_tools.importlib.util, "find_spec", return_value=None):
            self.assertIn("pip install PyYAML", dict(gate_tools.absent(gate_tools.required_tools()))["PyYAML"])

    def test_optional_skips_are_listed_with_their_opt_in(self) -> None:
        skipped = dict(gate_tools.absent(gate_tools.optional_tools({})))
        for name in ("kind", "authentik", "docker", "sandbox-net"):
            self.assertIn("=1 is not set", skipped[name])
        self.assertIn("Optional environment skips", gate_tools.optional_report(list(skipped.items())))
        self.assertIn("none", gate_tools.optional_report([]))


class RunnerGateModeTests(unittest.TestCase):
    def test_require_tools_exits_2_before_running_anything(self) -> None:
        env = dict(os.environ, PATH=tempfile.mkdtemp(prefix="gate-tools-empty-"))
        result = subprocess.run([sys.executable, str(ROOT / "scripts" / "run_tests_parallel.py"), "--require-tools", "--memory-max", "0", "test_gate_tools"],
                                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, check=False)
        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn("GATE TOOLING FAILED", result.stderr)
        self.assertIn("  - ruff:", result.stderr)
        self.assertNotIn("Modules:", result.stdout)


if __name__ == "__main__":
    unittest.main()
