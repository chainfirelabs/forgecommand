"""FC-47b1 / FC-48e1: an unreadable agent tool version or a silent model server is refused in seconds, before any case runs; any readable version is qualified, not refused."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from forgecommand import doctor_prerequisites as dp, qualification_run as run
from tests.test_qualification_run import ALL_ROLES as ALL, RunWorld, setUpModule as _base_setup


def setUpModule() -> None:
    _base_setup()


def _check(report: dict) -> dict:
    return next(item for item in report["checks"] if item["check_id"] == "prerequisites.agent_program")


class AgentToolVersionSetupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.program = Path(self.temp.name) / "agent-tool"
        self.program.write_text("#!/bin/sh\nexit 0\n")
        self.program.chmod(0o755)

    def report(self, reader) -> dict:
        return _check(dp.run_prerequisites(str(self.program), env={"PATH": ""}, agent_version=reader))

    def test_any_readable_version_is_healthy_and_will_be_qualified(self) -> None:
        for version in ("omp/17.0.0", "example-agent/9.9"):
            item = self.report(lambda path, version=version: version)
            self.assertEqual("HEALTHY", item["status"])
            self.assertIn(version, item["reason"])
            self.assertIn("will qualify this tool before it runs work", item["reason"])

    def test_an_unreadable_version_is_blocked(self) -> None:
        def broken(path: Path) -> str:
            raise OSError("no")
        item = self.report(broken)
        self.assertEqual("BLOCKED", item["status"])
        self.assertIn("could not be read", item["reason"])
        self.assertIn("cannot be qualified", item["reason"])
        self.assertNotIn("needs", item["reason"])


class QuickRefusalTests(RunWorld):
    def refused(self, **seams) -> run.QualificationRefusal:
        self.import_fleet()
        with self.assertRaises(run.QualificationRefusal) as caught:
            run.preflight(self.request(), self.seams(**seams))
        return caught.exception

    def test_a_readable_version_and_an_answering_server_pass(self) -> None:
        self.import_fleet()
        self.assertEqual(ALL, run.preflight(self.request(), self.seams()).roles)

    def test_a_different_agent_version_is_no_longer_refused(self) -> None:
        self.import_fleet()
        self.assertEqual(ALL, run.preflight(self.request(), self.seams(agent_version=lambda path: "omp/17.0.0")).roles)

    def test_an_unreadable_agent_version_is_refused(self) -> None:
        def broken(path: Path) -> str:
            raise OSError("cannot run")
        self.assertEqual("AGENT_VERSION_UNREADABLE", self.refused(agent_version=broken).code)

    def test_a_silent_model_server_is_refused_naming_the_url(self) -> None:
        def silent(url: str, timeout: float) -> int:
            self.assertLessEqual(timeout, 5.0)
            raise TimeoutError("timed out")
        error = self.refused(server_answers=silent)
        self.assertEqual("MODEL_SERVER_NOT_ANSWERING", error.code)
        self.assertIn("/v1/models", str(error))
        self.assertIn("start the model server", str(error))

    def test_any_http_status_counts_as_answering(self) -> None:
        self.import_fleet()
        self.assertIsNotNone(run.preflight(self.request(), self.seams(server_answers=lambda url, timeout: 503)))


if __name__ == "__main__":
    unittest.main()
