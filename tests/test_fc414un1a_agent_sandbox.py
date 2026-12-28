"""FC-41.4-UN1a: a pod that cannot start the agent sandbox is not called ready.

Fakes only: the sandbox probe, the check-path answer and the version reader are mocked.  No cluster, network, port or live controller is used.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import doctor_prerequisites as dp
from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import test_fc414a1_kubernetes_mode as k8s

POD = {"FORGECOMMAND_KUBERNETES": "1"}
PROBE = "forgecommand.verification.probe_check_sandbox"
NO_NAMESPACES = "bubblewrap cannot create its sandbox here: no user namespaces"


def program_dir() -> tuple[tempfile.TemporaryDirectory, Path]:
    holder = tempfile.TemporaryDirectory()
    path = Path(holder.name) / "agent-tool"
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(0o755)
    return holder, path


class AgentProgramTests(unittest.TestCase):
    def setUp(self) -> None:
        holder, self.program = program_dir()
        self.addCleanup(holder.cleanup)

    def test_probe_fails_in_the_pod_is_blocked_before_the_version_read(self) -> None:
        reader = mock.Mock(return_value="1.0.0")
        with mock.patch(PROBE, return_value=(False, NO_NAMESPACES)):
            item = dp._agent_program(str(self.program), None, reader, POD)
        self.assertEqual(item.status, "BLOCKED")
        self.assertEqual(item.evidence, {"checked": True, "found": True, "agent_sandbox": False, "detail": NO_NAMESPACES})
        self.assertEqual(item.reason, dp.AGENT_SANDBOX_REASON)
        self.assertIn("cannot start the agent program", item.reason)
        reader.assert_not_called()

    def test_probe_passes_in_the_pod_is_unchanged_healthy(self) -> None:
        reader = mock.Mock(return_value="1.2.3")
        with mock.patch(PROBE, return_value=(True, "ok")):
            item = dp._agent_program(str(self.program), None, reader, POD)
        self.assertEqual(item.status, "HEALTHY")
        self.assertEqual(item.evidence, {"checked": True, "found": True, "version_readable": True, "version": "1.2.3"})
        reader.assert_called_once()

    def test_a_missing_program_in_the_pod_does_not_consult_the_probe(self) -> None:
        with mock.patch(PROBE, side_effect=AssertionError("probe consulted")):
            item = dp._agent_program("/nonexistent/agent-tool", None, None, POD)
        self.assertEqual(item.evidence, {"checked": True, "found": False})

    def test_outside_kubernetes_the_probe_is_not_consulted(self) -> None:
        for env in ({}, {"FORGECOMMAND_CONTAINER": "1"}):
            with self.subTest(env=env), mock.patch(PROBE, side_effect=AssertionError("probe consulted")):
                item = dp._agent_program(str(self.program), None, mock.Mock(return_value="1.2.3"), env)
                self.assertEqual(item.status, "HEALTHY")


class SandboxReasonTests(unittest.TestCase):
    def test_the_job_path_stays_healthy_and_names_the_agent_limit(self) -> None:
        found = {"path": "job-fallback", "available": True, "sandbox": NO_NAMESPACES, "job_fallback": {"configured": True, "ready": True, "detail": "ready"}}
        with mock.patch("forgecommand.verification.describe_check_path", return_value=found):
            item = dp._sandbox(POD)
        self.assertEqual(item.status, "HEALTHY")
        self.assertIn("separate short-lived Jobs", item.reason)
        self.assertIn("agent program cannot start in this pod", item.reason)


class WizardAgentStepTests(k8s.Pod):
    def agent_step(self) -> sw.Step:
        return next(step for step in steps_module.prerequisite_steps() if step.name == "agent-program")

    def run_agent(self, item: dict[str, object]) -> tuple[int, str]:
        payload = {"checks": [{"check_id": "prerequisites.agent_program", "remediation": "Do the thing.", **item}]}
        outcome = mock.Mock(code=1, withheld=False, data=payload, stdout="", stderr="")
        with mock.patch.object(sw.StepContext, "read_json", return_value=outcome), mock.patch.object(steps_module, "_pod_agent_program", return_value="/example/agent-tool"):
            return self.run_steps((self.agent_step(),), answers=self.answers(**{"agent-program": {"agent_program": "/example/agent-tool"}}), env=self.pod_env())

    def test_the_sandbox_refusal_stops_with_the_reason_and_no_hand_off(self) -> None:
        code, text = self.run_agent({"status": "BLOCKED", "reason": dp.AGENT_SANDBOX_REASON,
                                     "evidence": {"checked": True, "found": True, "agent_sandbox": False, "detail": NO_NAMESPACES}})
        self.assertEqual(code, 1, text)
        self.assertIn("cannot start the agent program", text)
        self.assertNotIn("Needs you:", text)
        self.assertNotIn("pending_host_action", self.recorded())

    def test_a_missing_program_still_hands_off(self) -> None:
        code, text = self.run_agent({"status": "BLOCKED", "reason": "The agent program was not found or cannot be run.", "evidence": {"checked": True, "found": False}})
        self.assertEqual(code, 1, text)
        self.assert_pod_hand_off(text, "agent-program")


if __name__ == "__main__":
    unittest.main()
