"""FC-27.2 tester pass (adversarial verification of the assessment-step work): probes that the implementation is expected to survive.

These tests reuse the fakes of ``tests.assessment_world`` (a fake TestSecurity on 127.0.0.1); nothing here contacts a real service.
A failing test in this module is a finding, not a flaky result.
"""
from __future__ import annotations

import json
import unittest

from forgecommand import assessment_runs
from forgecommand.errors import ConductorError
from forgecommand.states import TaskState
from tests import fast_fixtures
from tests import test_assessment_gate as gate_tests
from tests.assessment_world import CONNECTION, PROFILE
from tests.fixtures.fake_testsecurity import KEY, TARGET_ONE

STEP = {"connection": CONNECTION, "profile": PROFILE, "target": TARGET_ONE}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ManualIntegrationGateTests(gate_tests.GateWorld):
    """``forgecommand integrate TASK`` calls ``integrate_task`` directly; the gate is only consulted by ``integrate_ready``."""

    def break_the_service(self) -> None:
        self.server.keys[KEY] = ["targets:read"]

    def test_manual_integrate_is_refused_while_a_gate_on_step_is_still_pending(self) -> None:
        self.gate()
        self.verified(self.submit([STEP]))
        self.assertIsNotNone(assessment_runs.hold_reason(self.controller, self.task_id, "example/forgecommand"), "precondition: the step is unfinished")
        self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.state())
        with self.assertRaises(ConductorError):
            self.controller.integrate_task(self.task_id)
        self.assertEqual(0, self.integration_jobs())

    def test_manual_integrate_is_refused_while_a_step_has_ended_in_an_error(self) -> None:
        self.gate()
        self.break_the_service()
        self.verified(self.submit([STEP]))
        self.run_to_end()
        self.assertEqual("AUTH_REFUSED", self.events()[-1]["outcome_code"], "precondition: the step ended in an error")
        self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.state())
        with self.assertRaises(ConductorError):
            self.controller.integrate_task(self.task_id)
        self.assertEqual(0, self.integration_jobs())

    def test_a_retry_reason_that_holds_a_key_value_is_not_recorded(self) -> None:
        self.gate()
        self.break_the_service()
        self.verified(self.submit([STEP]))
        self.run_to_end()
        # (edited under planner decision 4 of repair cycle 1: the reason is REFUSED, as a waiver's is, so the call raises and nothing is stored)
        with self.assertRaises(assessment_runs.AssessmentRefused):
            assessment_runs.retry_step(self.controller, self.task_id, 0, actor="example-operator", reason=f"try again with {KEY}")
        self.assertEqual("ERROR", self.events()[-1]["event"])
        audit_text = json.dumps([dict(row) for row in self.db.query("SELECT * FROM audit_events WHERE event_type='ASSESSMENT_STEP_RETRIED'")])
        self.assertNotIn(KEY, audit_text, "a retry reason is free text: a key pasted into it must not be stored")


class RemoteWorkerTests(unittest.TestCase):
    """A worker on another machine is given no assessment material (the summaries and the rework counts that came from a service)."""

    def test_a_remote_worker_is_given_no_assessment_key_at_all(self) -> None:
        packet = {"read_scope": [".forgecommand/assessments/**"], "assessments": {"notice": "x", "files": []},
                  "assessment_rework": {"notice": "x", "block_at_severity": "high", "results": [{"counts": {"HIGH": 1}, "tools": []}]}}
        kept = assessment_runs.without_assessments(packet)
        self.assertNotIn("assessments", kept)
        self.assertNotIn("assessment_rework", kept)


class SummaryScreeningTests(unittest.TestCase):
    """What the controller keeps of a report: identities a service supplied must not carry a secret into the record."""

    def test_a_key_value_echoed_as_a_tool_identity_is_not_kept(self) -> None:
        report = {"schema_version": "1.1.0", "target": {"id": TARGET_ONE}, "totals": {"findings_total": 0, "findings_by_severity": {}}, "tools_listed": 1,
                  "tools": [{"tool_name": KEY, "tool_type": "scanner", "tool_version": "1", "image_digest": "sha256:" + "a" * 64, "ruleset_identity": "rules-1", "findings": 0, "success": True}]}
        self.assertNotIn(KEY, json.dumps(assessment_runs.summarize(report)))


if __name__ == "__main__":
    unittest.main()
