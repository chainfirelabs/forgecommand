"""Stage 18b: the Kubernetes adapter is a router in front of the pull adapter; a machine that is not a cluster is the pull adapter's, unchanged.  A worker is enrolled, approved and runs a step
end to end through the router exactly as it does through the pull adapter alone."""
from __future__ import annotations

import os
import shutil
import unittest

from forgecommand.kube_adapter import KubeAdapter, build_machine_adapter
from forgecommand.pull_adapter import PullAdapter
from tests.worker_e2e import MACHINE, E2EWorld, setUpModule  # noqa: F401

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class RouterWithAWorkerTests(E2EWorld):
    def setUp(self) -> None:
        super().setUp()
        self.controller.machine_adapter = build_machine_adapter(self.controller)
        self.adapter = self.controller.machine_adapter

    def test_a_worker_runs_a_step_through_the_router_exactly_as_through_the_pull_adapter(self) -> None:
        self.assertIsInstance(self.adapter, KubeAdapter)
        self.assertIsInstance(self.adapter.pull.pull, PullAdapter)       # (Kubernetes -> SSH -> pull)
        self.make_ready_machine()
        self.assertFalse(self.adapter.is_cluster(MACHINE))
        task_id = self.plan_step("router-step")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the result to come home verified")
        job = self.job(task_id)
        self.assertEqual(("FINISHED", MACHINE, None), (job["state"], job["machine_id"], job["isolation"]), "no pod, no Job, no isolation measurement: a worker's step as before")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM pod_job_tokens"))


if __name__ == "__main__":
    unittest.main()
