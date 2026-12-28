"""FC-48e1 (D6): a configured agent tool that no active record names is a candidate ("available, not qualified"); doctor and `agent-tool status` say so."""
from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from dataclasses import replace
from unittest.mock import patch

from forgecommand import cli, doctor_prerequisites as dp
from forgecommand.runtime.agent_tool_store import AgentToolStoreError

from tests.test_fc48c_dispatch_agent_tool import PROGRAM_V1, PROGRAM_V2, VERSION_1, AcpDispatchWorld, setUpModule as _setup_module  # noqa: F401

A = {"adapter_id": "omp-acp", "version": "example-agent/1.0", "sha256": "a" * 64}
B = {"adapter_id": "omp-acp", "version": "example-agent/2.0", "sha256": "b" * 64}


def intact(sha: str) -> object:
    return object()


def broken(sha: str) -> object:
    raise AgentToolStoreError("AGENT_TOOL_COPY_MISSING", "no copy")


class AgentToolStateTests(unittest.TestCase):
    def test_a_source_that_matches_a_qualified_tool_is_healthy(self) -> None:
        item = dp.agent_tool_state(A["sha256"], [A], intact)
        self.assertEqual(("agent_tool.candidate", "HEALTHY"), (item.check_id, item.status))

    def test_a_candidate_is_degraded_while_a_qualified_copy_is_intact(self) -> None:
        item = dp.agent_tool_state(B["sha256"], [A], intact)
        self.assertEqual("DEGRADED", item.status)
        self.assertIn("available, not qualified", item.reason)
        self.assertIn("never runs work", item.reason)

    def test_a_candidate_is_blocked_when_no_qualified_copy_is_intact(self) -> None:
        item = dp.agent_tool_state(B["sha256"], [A], broken)
        self.assertEqual("BLOCKED", item.status)
        self.assertIn("never runs work", item.reason)

    def test_no_qualified_tool_at_all_is_blocked_and_says_to_qualify(self) -> None:
        item = dp.agent_tool_state(B["sha256"], [], intact)
        self.assertEqual("BLOCKED", item.status)
        self.assertIn("Qualify the agent tool", item.remediation)
        self.assertIn("forgecommand qualification run", item.remediation)

    def test_a_candidate_beside_a_qualified_tool_names_the_agent_tool_qualify_job(self) -> None:
        """FC-48s1: the next step for a candidate is the agent-tool requalify job, never a bare `qualification run`."""
        for qualified, lookup, held in (([A], intact, None), ([A], broken, None), ([], intact, {"f" * 64: ["worker-1"]})):
            item = dp.agent_tool_state(B["sha256"], qualified, lookup, worker_held=held)
            self.assertNotEqual("HEALTHY", item.status)
            self.assertIn("`forgecommand agent-tool qualify`", item.remediation)
            self.assertNotIn("qualification run", item.remediation)

    def test_a_candidate_with_a_passing_qualification_names_the_activation_step(self) -> None:
        """FUN-14: once the candidate's digest holds a passing qualification, the next step is the Fleet's activation, not another `agent-tool qualify`."""
        for qualified, lookup, held, status in (([A], intact, None, "DEGRADED"), ([A], broken, None, "BLOCKED"), ([], intact, None, "BLOCKED"), ([], intact, {"f" * 64: ["worker-1"]}, "DEGRADED")):
            item = dp.agent_tool_state(B["sha256"], qualified, lookup, worker_held=held, passed_candidate=True)
            self.assertEqual(status, item.status)
            self.assertIn("qualified, not active yet", item.reason)
            self.assertNotIn("not qualified", item.reason)
            self.assertIn("`forgecommand fleet confirm-activation`", item.remediation)
            self.assertNotIn("agent-tool qualify", item.remediation)

    def test_an_unreadable_source_is_never_healthy(self) -> None:
        for qualified in ([], [A]):
            self.assertNotEqual("HEALTHY", dp.agent_tool_state(None, qualified, intact, source_error="OSError").status)


class AgentToolStatusCliTests(AcpDispatchWorld):
    def status(self) -> tuple[int, dict]:
        original = cli._open_read_only

        def configured(args, label):
            settings, manager = original(args, label)
            return replace(settings, omp_executable=str(self.source)), manager

        out = io.StringIO()
        with patch.object(cli, "_open_read_only", configured), contextlib.redirect_stdout(out):
            code = cli.main(["--root", str(self.root), "agent-tool", "status", "--json"])
        return code, json.loads(out.getvalue())

    def test_the_configured_source_that_matches_is_healthy_and_the_copy_intact(self) -> None:
        self.qualify()
        code, report = self.status()
        self.assertEqual((0, "HEALTHY"), (code, report["status"]))
        self.assertEqual([(VERSION_1, True)], [(item["version"], item["copy_intact"]) for item in report["active_tools"]])

    def test_a_changed_source_is_a_candidate_and_work_stays_on_the_qualified_copy(self) -> None:
        self.qualify()
        self.source.write_bytes(PROGRAM_V2)
        code, report = self.status()
        self.assertEqual(("DEGRADED", "DEGRADED"), (report["status"], report["candidate"]["status"]))
        self.assertIn("available, not qualified", report["candidate"]["reason"])
        self.assertNotEqual(0, code)
        self.assertIn("forgecommand agent-tool qualify", report["candidate"]["remediation"])

    def test_a_tampered_copy_is_not_intact_and_a_candidate_is_then_blocked(self) -> None:
        stored = self.qualify()
        os.chmod(stored.program, 0o755)
        stored.program.write_bytes(PROGRAM_V1 + b"# tampered\n")
        self.source.write_bytes(PROGRAM_V2)
        code, report = self.status()
        self.assertFalse(report["active_tools"][0]["copy_intact"])
        self.assertTrue(report["active_tools"][0]["copy_problem"])
        self.assertEqual("BLOCKED", report["status"])

    def test_no_active_fleet_is_blocked_with_the_qualify_step(self) -> None:
        code, report = self.status()
        self.assertEqual("BLOCKED", report["status"])
        self.assertEqual([], report["active_tools"])
        self.assertIn("Qualify the agent tool", report["candidate"]["remediation"])


if __name__ == "__main__":
    unittest.main()
