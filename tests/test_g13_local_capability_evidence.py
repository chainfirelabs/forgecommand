"""G13-3-EVIDENCE: tests only.  A Job-fallback (Kubernetes) controller whose pod cannot start the agent still registers its OWN ``omp-acp:*`` capability as dispatchable, and that
capability beats an enrolled worker's for the same endpoint (found by the G13 B2b smoke, run 7).

G13-3-FIX (ECO-D-165): the repair is in, so the two evidence tests assert the correct behaviour without ``expectedFailure``; each still prints a line starting ``EVIDENCE``.
The sandbox probe is stubbed; no network, no controller port, no real agent program.
"""

from __future__ import annotations

import os
import unittest
from dataclasses import replace
from unittest.mock import patch

from tests.test_machine_dispatch import MachineFixture

NO_SANDBOX = (False, "bubblewrap cannot create its sandbox here: Operation not permitted")


def evidence(**values: object) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in values.items()))


class LocalCapabilityEvidence(MachineFixture):
    def setUp(self) -> None:
        super().setUp()
        primary = tuple(endpoint for endpoint in self.controller.settings.inference_endpoints if endpoint.endpoint_id == "local-primary")   # the smoke install has one endpoint
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp", inference_endpoints=primary)   # the Job-fallback install runs the ACP transport
        kubernetes = patch.dict(os.environ, {"FORGECOMMAND_KUBERNETES": "1"})
        kubernetes.start(); self.addCleanup(kubernetes.stop)
        sandbox = patch("forgecommand.verification.probe_check_sandbox", return_value=NO_SANDBOX)
        sandbox.start(); self.addCleanup(sandbox.stop)

    def capability_rows(self) -> dict[str, dict]:
        return {row["capability_id"]: dict(row) for row in self.controller.db.query("SELECT * FROM worker_capabilities")}

    def local_cost_rank(self) -> int:
        """What an enrolled worker's capability carries: its endpoint's cost_rank (worker_machines.py:210), the same value the local capability carries."""
        return int(self.capability_rows()["omp-acp:local-primary"]["cost_rank"])

    def test_local_capability_is_not_dispatchable_when_the_pod_cannot_start_the_agent(self) -> None:
        self.controller.refresh_capabilities()
        local = {key: row for key, row in self.capability_rows().items() if row["machine_id"] == "local"}
        evidence(probe_check_sandbox=False, local_capabilities=sorted(local),
                 local_dispatchable={key: row["dispatchable"] for key, row in local.items()})
        self.assertEqual(["omp-acp:local-primary"], sorted(local))
        self.assertTrue(local, "the controller registers a local capability for its endpoint")
        for key, row in local.items():
            self.assertEqual(0, row["dispatchable"], f"{key} is dispatchable although this pod cannot start the agent")

    def test_fresh_available_worker_capability_wins_over_the_local_one(self) -> None:
        self.controller.refresh_capabilities()
        local_id = "omp-acp:local-primary"
        self.onboard(capability=False)
        self.controller.register_machine_capability(machine_id="remote-one", capability_id=f"{local_id}@remote-one", endpoint_id="local-primary", runtime_adapter="omp-acp",
                                                    cost_rank=self.local_cost_rank())
        rows = self.capability_rows()
        worker_id = f"{local_id}@remote-one"
        evidence(local=local_id, local_state=rows[local_id]["availability"], local_cost_rank=rows[local_id]["cost_rank"],
                 worker=worker_id, worker_state=rows[worker_id]["availability"], worker_cost_rank=rows[worker_id]["cost_rank"])
        task_id = self.plan_task("local-vs-worker")
        evidence(assigned=self.assigned(task_id))
        self.assertEqual(worker_id, self.assigned(task_id))

    def test_worker_gets_the_task_while_the_local_check_fails_and_local_returns_after_the_probe_passes(self) -> None:
        self.controller.refresh_capabilities()
        self.onboard(capability=False)
        worker_id = "omp-acp:local-primary@remote-one"
        self.controller.register_machine_capability(machine_id="remote-one", capability_id=worker_id, endpoint_id="local-primary", runtime_adapter="omp-acp", cost_rank=self.local_cost_rank())
        self.assertEqual(worker_id, self.assigned(self.plan_task("while-failing")))
        evidence_json = self.capability_rows()["omp-acp:local-primary"]["evidence_json"]
        self.assertIn("cannot start the agent program", evidence_json)
        with patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")):
            self.controller.refresh_capabilities()
            row = self.capability_rows()["omp-acp:local-primary"]
            evidence(local_after_probe_passes=(row["availability"], row["dispatchable"]))
            self.assertEqual(("AVAILABLE", 1), (row["availability"], row["dispatchable"]))
            self.assertNotIn("not_dispatchable_reason", row["evidence_json"])
            self.assertEqual("omp-acp:local-primary", self.assigned(self.plan_task("after-probe")))   # planning refreshes again, so the probe stays passing here

    def test_local_capability_is_not_dispatchable_when_the_agent_program_is_missing_off_kubernetes(self) -> None:
        with patch.dict(os.environ, {"FORGECOMMAND_KUBERNETES": ""}), patch("forgecommand.doctor_prerequisites.find_agent_program", return_value=None):
            self.controller.refresh_capabilities()
        row = self.capability_rows()["omp-acp:local-primary"]
        self.assertEqual(0, row["dispatchable"])
        self.assertIn("agent program was not found", row["evidence_json"])

    def test_selector_tie_break_is_the_capability_id(self) -> None:
        """Pins the tie-break (equal cost, the local id wins) so a change to it is visible.  Passes before and after the fix, because the local capability is healthy here."""
        with patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "ok")):
            self.controller.refresh_capabilities()
            self.onboard(capability=False)
            self.controller.register_machine_capability(machine_id="remote-one", capability_id="omp-acp:local-primary@remote-one", endpoint_id="local-primary", runtime_adapter="omp-acp",
                                                        cost_rank=self.local_cost_rank())
            rows = self.capability_rows()
            self.assertEqual(rows["omp-acp:local-primary"]["cost_rank"], rows["omp-acp:local-primary@remote-one"]["cost_rank"])
            task_id = self.plan_task("tie-break")
            self.assertEqual("omp-acp:local-primary", self.assigned(task_id))


if __name__ == "__main__":
    unittest.main()
