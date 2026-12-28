"""Stage 18a (D-044): enrollment, quarantine and approval through the real listener, the real worker code and the controller-checked test job."""
from __future__ import annotations

import json
import shutil
import unittest

from tests.worker_e2e import MACHINE, E2EWorld, setUpModule  # noqa: F401 - setUpModule makes the scratch databases cheap


@unittest.skipUnless(shutil.which("openssl") and shutil.which("git") and shutil.which("bwrap") is not None or __import__("os").path.exists("/usr/bin/bwrap"), "OpenSSL, git and bubblewrap are needed")
class MachineApprovalTests(E2EWorld):
    def test_enrollment_quarantine_the_test_job_and_approval_end_to_end(self) -> None:
        self.enroll_worker()
        row = self.machine_row()
        self.assertEqual(("QUARANTINED", "NONE"), (row["state"], row["qualification"]))
        self.assertTrue(json.loads(row["self_test_json"])["sandbox"]["ok"], "the sandbox and network probes really ran on the worker")
        self.assertEqual(MODEL_IDENTITY_FOR_TEST, json.loads(row["endpoints_json"])[0]["model_identity"])
        self.start_worker()
        # quarantined and not approved: the worker asks and gets nothing
        self.pump(lambda: self.machine_row()["last_report_at"] is not None, seconds=30, message="the machine's first report")
        self.assertEqual([], self.controller.db.query("SELECT * FROM worker_jobs"))
        outcome = self.controller.approve_machine(MACHINE, actor="operator", admin=False, trust_zone="restricted", repositories=["example/forgecommand"], concurrency=1)
        self.assertEqual(("QUARANTINED", "PENDING"), (outcome["state"], outcome["qualification"]))
        self.assertIsNotNone(outcome["test_job"])
        self.assertEqual("QUARANTINED", self.machine_row()["state"], "approval completes only after the test job has run")
        self.pump(lambda: self.machine_row()["state"] == "APPROVED", message="the test job to pass")
        row = self.machine_row()
        self.assertEqual(("APPROVED", "PASSED"), (row["state"], row["qualification"]))
        evidence = json.loads(row["qualification_json"])
        self.assertTrue(evidence["passed"])
        self.assertEqual(["result described", "result packet", "agent tool", "change checked", "the line is there"], [item["name"] for item in evidence["checks"]])
        events = [item["event_type"] for item in self.controller.db.query("SELECT event_type FROM machine_identity_events ORDER BY event_id")]
        self.assertEqual(["ENROLLED", "APPROVAL_RECORDED", "TEST_PASSED", "APPROVED"], events)
        capability = self.controller.db.query("SELECT * FROM worker_capabilities WHERE machine_id=?", (MACHINE,))
        self.assertEqual(1, len(capability))
        self.assertEqual(f"omp-acp:local-primary@{MACHINE}", capability[0]["capability_id"])
        self.assertEqual("local-model", json.loads(capability[0]["evidence_json"])["machine_endpoint"])
        manifest = self.controller.machines.show_machine(MACHINE)
        self.assertEqual("restricted", manifest["manifest"]["payload"]["trust_zone"])
        self.assertEqual(["worker"], manifest["manifest"]["payload"]["capability_tags"], "an enrolled worker is not a Kubernetes cluster and is not tagged as one")
        # the worker held its own ledger and its own folder: nothing it used lives in the controller's state
        self.assertTrue(self.worker_root.joinpath("ledger.sqlite3").exists())
        self.assertNotEqual(str(self.controller.settings.database), str(self.worker_root / "ledger.sqlite3"))

    def test_a_test_job_that_does_not_pass_leaves_the_machine_quarantined_with_the_reason(self) -> None:
        self.agent.write_text(self.agent.read_text().replace('MODE = "normal"', 'MODE = "wrong_line"'))
        self.enroll_worker()
        self.approve(trust_zone="restricted")
        self.start_worker()
        self.pump(lambda: self.machine_row()["qualification"] == "FAILED", message="the test job to fail")
        row = self.machine_row()
        self.assertEqual("QUARANTINED", row["state"])
        evidence = json.loads(row["qualification_json"])
        self.assertFalse(evidence["passed"])
        self.assertIn("the line is there", [item["name"] for item in evidence["checks"] if not item["ok"]])
        self.assertEqual([], self.controller.db.query("SELECT * FROM worker_capabilities WHERE machine_id=?", (MACHINE,)), "a machine that failed its test is registered for nothing")
        self.assertEqual("its test job failed; approve again to retry", self.controller.enrollment.machines()[0]["status"])
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='MACHINE_TEST_FAILED'"))


MODEL_IDENTITY_FOR_TEST = "example-provider/example-model"


if __name__ == "__main__":
    unittest.main()
