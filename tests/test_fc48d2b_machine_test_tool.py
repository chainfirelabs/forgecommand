"""FC-48d2b: the machine test job binds the agent tool the machine itself reported, the controller fails a result that reports another tool, and the worker has no version-pinned
machine-test branch any more.  The reported tool is untrusted evidence: a match grants nothing and never overrides another failed check."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.machine_test import MachineTest, MachineTestError
from forgecommand.pull_adapter import job_directory
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.worker import executor
from forgecommand.worker.executor import JobExecution, JobFailed
from tests.worker_e2e import MACHINE, E2EWorld, setUpModule  # noqa: F401  (the module's scratch databases)

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")
SHA = hashlib.sha256(b"reported agent bytes").hexdigest()
OTHER_SHA = hashlib.sha256(b"another agent").hexdigest()
TRIPLE = {"adapter_id": RUNTIME_ADAPTER_ID, "version": "example-agent/1.0", "sha256": SHA}


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class MachineTestToolTests(E2EWorld):
    def set_facts(self, tool: object) -> None:
        facts = json.loads(self.machine_row()["facts_json"])
        facts.pop("agent_tool", None)
        if tool != "absent":
            facts["agent_tool"] = tool
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET facts_json=? WHERE machine_id=?", (json.dumps(facts), MACHINE))

    def test_begin_binds_the_reported_triple_into_the_packet(self) -> None:
        self.enroll_worker()
        self.set_facts(TRIPLE)
        job_id = MachineTest(self.controller).begin(MACHINE)
        packet = json.loads((job_directory(self.controller.settings.runtime_dir, job_id) / "inputs" / "packet").read_text(encoding="utf-8"))
        self.assertEqual(TRIPLE, packet["result_template"]["worker_configuration"]["agent_tool"])

    def test_begin_without_a_valid_report_is_refused_and_leaves_nothing(self) -> None:
        self.enroll_worker()
        for tool in ("absent", {}, {"adapter_id": "x", "version": "v"}, {**TRIPLE, "sha256": "short"}, {**TRIPLE, "extra": "1"}, "text"):
            self.set_facts(tool)
            with self.assertRaises(MachineTestError) as caught:
                MachineTest(self.controller).begin(MACHINE)
            for words in ("has not reported which agent tool", "Update the worker service"):
                self.assertIn(words, str(caught.exception))
        self.assertEqual([], self.controller.db.query("SELECT * FROM worker_jobs"))
        runtime = Path(self.controller.settings.runtime_dir)
        self.assertEqual([], list((runtime / "machine-tests").glob("*/*")) if (runtime / "machine-tests").exists() else [])

    def as_cluster(self, qualified_tool: object):
        """Make the machine a cluster for ``begin`` whose chosen endpoint's qualification names ``qualified_tool``."""
        usable = {"name": "local-model", "model_identity": "example-provider/example-model", "healthy": True, "controller_endpoint_id": self.controller.settings.inference_endpoints[0].endpoint_id,
                  "qualified": True, "reason": "qualified", "agent_tool": qualified_tool}
        for target, value in (("forgecommand.machine_test.MachineTest.qualified_endpoints", lambda _self, _machine: [usable]), ):
            patcher = patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(self.controller.machine_adapter, "is_cluster", lambda _machine: True, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_cluster_binds_the_tool_its_endpoints_qualification_names_whatever_its_facts_say(self) -> None:
        self.enroll_worker()
        self.set_facts({**TRIPLE, "sha256": OTHER_SHA})
        self.as_cluster(dict(TRIPLE))
        job_id = MachineTest(self.controller).begin(MACHINE)
        packet = json.loads((job_directory(self.controller.settings.runtime_dir, job_id) / "inputs" / "packet").read_text(encoding="utf-8"))
        self.assertEqual(TRIPLE, packet["result_template"]["worker_configuration"]["agent_tool"])

    def test_a_cluster_whose_qualification_names_no_tool_is_refused_and_leaves_nothing(self) -> None:
        self.enroll_worker()
        self.set_facts(TRIPLE)                      # (a cluster never takes its tool from facts)
        self.as_cluster(None)
        with self.assertRaises(MachineTestError) as caught:
            MachineTest(self.controller).begin(MACHINE)
        self.assertIn("Qualify the agent tool on this controller first", str(caught.exception))
        self.assertEqual([], self.controller.db.query("SELECT * FROM worker_jobs"))
        runtime = Path(self.controller.settings.runtime_dir)
        self.assertEqual([], list((runtime / "machine-tests").glob("*/*")) if (runtime / "machine-tests").exists() else [])

    def test_a_wrong_missing_or_malformed_reported_tool_fails_and_the_real_match_passes(self) -> None:
        self.enroll_worker()
        self.approve(trust_zone="restricted")
        self.start_worker()
        self.pump(lambda: self.machine_row()["state"] == "APPROVED", message="the test job to pass")
        self.assertIn("agent tool", [item["name"] for item in json.loads(self.machine_row()["qualification_json"])["checks"] if item["ok"]], "the real worker's report matched")
        job = self.controller.db.query("SELECT * FROM worker_jobs WHERE kind='MACHINE_TEST'")[0]
        directory = job_directory(self.controller.settings.runtime_dir, job["job_id"])
        named = json.loads((directory / "inputs" / "packet").read_text(encoding="utf-8"))["result_template"]["worker_configuration"]["agent_tool"]
        path = directory / "artifacts" / "packet"
        result = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(named, result["agent_tool_reported"], "the real worker reported the tool the job named")
        for reported in ({**named, "sha256": OTHER_SHA}, {"adapter_id": named["adapter_id"]}, "text", "absent"):
            result.pop("agent_tool_reported", None)
            if reported != "absent":
                result["agent_tool_reported"] = reported
            path.write_text(json.dumps(result), encoding="utf-8")
            verdict = MachineTest(self.controller).judge(job)
            self.assertFalse(verdict["passed"], reported)
            self.assertEqual(["result described", "result packet", "agent tool"], [item["name"] for item in verdict["checks"]])
            self.assertFalse(verdict["checks"][-1]["ok"])
            self.assertIn(named["sha256"][:12], verdict["checks"][-1]["detail"])
            if isinstance(reported, dict) and "sha256" in reported:
                self.assertIn(OTHER_SHA[:12], verdict["checks"][-1]["detail"])


class WorkerSideTests(unittest.TestCase):
    def test_a_machine_test_without_a_named_tool_is_refused_and_no_legacy_run_starts(self) -> None:
        job = JobExecution.__new__(JobExecution)
        job.kind = "MACHINE_TEST"
        job.config = SimpleNamespace(root=Path("/nonexistent-worker-root"), agent_executable="/nonexistent/agent")
        job.packet = {"result_template": {"worker_configuration": {}}, "directory_grants": []}
        with patch.object(executor, "supervisor_configuration", side_effect=AssertionError("a supervisor was configured")), self.assertRaises(JobFailed) as caught:
            job._start_agent(SimpleNamespace(model_identity="example/model"))
        self.assertIn("sent no qualified agent tool", str(caught.exception))
        self.assertFalse(hasattr(executor, "QUALIFIED_AGENT_VERSION"))
        self.assertFalse(hasattr(executor, "installed_omp_version"))


if __name__ == "__main__":
    unittest.main()
