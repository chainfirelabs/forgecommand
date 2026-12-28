"""FC-48f5: a qualified agent tool only a worker machine holds is shown as held by that machine, never judged against the controller's store."""
from __future__ import annotations

import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import doctor, fleet_requalify as fr, qualification_gate as gate
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.doctor_prerequisites import agent_tool_state

from tests.test_fc48f3_candidate import ENDPOINT, MACHINE, CandidateWorld, triple_of
from tests.test_fc48f3_candidate import setUpModule  # noqa: F401  (the module's scratch databases)

WORKER_SHA = "ab" * 32
OTHER_SHA = "cd" * 32


def tool(sha: str) -> dict[str, str]:
    return {"adapter_id": "adapter-a", "version": "example-agent/7.0", "sha256": sha}


class WorkerHeldStateTests(unittest.TestCase):
    def broken(self, _sha: str):
        raise RuntimeError("stored copy missing")

    def test_a_worker_held_tool_is_usable_without_a_lookup(self) -> None:
        item = agent_tool_state(OTHER_SHA, [], self.broken, worker_held={WORKER_SHA: ["example-machine"]})
        self.assertEqual("DEGRADED", item.status)
        self.assertNotIn("stored copy", item.reason)
        self.assertIn("example-machine", item.reason)
        self.assertEqual({WORKER_SHA: ["example-machine"]}, item.evidence["held_on_workers"])

    def test_a_source_equal_to_the_worker_held_tool_is_healthy(self) -> None:
        item = agent_tool_state(WORKER_SHA, [], self.broken, worker_held={WORKER_SHA: ["example-machine"]})
        self.assertEqual("HEALTHY", item.status)

    def test_a_broken_controller_copy_alongside_a_worker_tool_is_still_judged(self) -> None:
        item = agent_tool_state(OTHER_SHA, [tool("ef" * 32)], self.broken, worker_held={WORKER_SHA: ["example-machine"]})
        self.assertEqual([], item.evidence["intact"])

    def test_without_worker_held_the_old_behaviour_holds(self) -> None:
        self.assertEqual("BLOCKED", agent_tool_state(OTHER_SHA, [], self.broken).status)
        self.assertEqual("BLOCKED", agent_tool_state(OTHER_SHA, [tool(WORKER_SHA)], self.broken).status)
        self.assertEqual("DEGRADED", agent_tool_state(OTHER_SHA, [tool(WORKER_SHA)], lambda _s: object()).status)


class WorkerOnlyFleetTests(CandidateWorld):
    units = {ENDPOINT: {"machine": MACHINE, "service": "model-a"}}

    def activate_worker_only(self) -> None:
        requalifier = self.requalifier()
        started = requalifier.start("local:uid:1000", agent_tool_candidates={MACHINE: triple_of("example-agent/7.0", WORKER_SHA)})
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started.get("message"))
        self.assertEqual(fr.ACTIVATED, requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])["state"])

    def report(self):
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return doctor.agent_tool_report(connection, replace(self.controller.settings, omp_executable=str(self.source)))

    def test_a_worker_only_tool_names_the_machine_and_is_not_blocked(self) -> None:
        self.activate_worker_only()
        report = self.report()
        (entry,) = report.active
        self.assertEqual([MACHINE], entry["held_by"])
        self.assertIsNone(entry["copy_intact"])
        self.assertIsNone(entry["copy_problem"])
        self.assertIn(MACHINE, entry["note"])
        self.assertEqual("DEGRADED", report.diagnostic.status)

    def test_a_source_equal_to_the_worker_tool_is_healthy(self) -> None:
        self.activate_worker_only()
        with patch("forgecommand.runtime.acp.agent_tool_identity", return_value=("example-agent/7.0", WORKER_SHA)):
            self.assertEqual("HEALTHY", self.report().diagnostic.status)

    def test_a_controller_tool_is_still_judged_beside_a_worker_tool(self) -> None:
        records = {"q1": SimpleNamespace(envelope=SimpleNamespace(payload={"endpoint_id": "ctl", "agent_tool": tool(OTHER_SHA)})),
                   "q2": SimpleNamespace(envelope=SimpleNamespace(payload={"endpoint_id": "wrk", "agent_tool": tool(WORKER_SHA)}))}
        fleet = SimpleNamespace(snapshot={"q1": "d1", "q2": "d2"}, manifest=None)
        with patch.object(gate, "load_active_fleet", return_value=(fleet, None)), \
                patch.object(gate, "record_from_connection", lambda _c, qid, _d: records[qid]), \
                patch.object(gate, "record_dispatch_grade", return_value=None), \
                patch.object(gate, "endpoint_machine", lambda _s, endpoint: gate.CONTROLLER_MACHINE if endpoint == "ctl" else MACHINE):
            report = self.report()
        by_sha = {entry["sha256"]: entry for entry in report.active}
        self.assertEqual(["controller"], by_sha[OTHER_SHA]["held_by"])
        self.assertFalse(by_sha[OTHER_SHA]["copy_intact"], "the broken controller copy is still reported")
        self.assertTrue(by_sha[OTHER_SHA]["copy_problem"])
        self.assertEqual([MACHINE], by_sha[WORKER_SHA]["held_by"])
        self.assertIsNone(by_sha[WORKER_SHA]["copy_intact"])


if __name__ == "__main__":
    unittest.main()
