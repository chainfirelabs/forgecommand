"""F-014: an environment-task lease stall must never abort the expiry pass."""
from __future__ import annotations

import subprocess
import unittest
from dataclasses import replace
from unittest.mock import patch

from forgecommand import end_check
from forgecommand.runtime.herdr import HerdrSnapshot
from tests.environment_advance_fixture import MODEL_IDENTITY, EnvironmentAdvanceFixture
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class EnvironmentLeaseStallTests(EnvironmentAdvanceFixture):
    def _expire_all_leases(self) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00'")

    def _environment_attempt_with_prepared_stop_proof(self) -> tuple[str, str]:
        execution_id, _packet, _result = self._bound_result_attempt()
        row = self.controller.db.query("SELECT task_id,attempt_id FROM attempts")[0]
        # The fake ACP runner is recorded as an exited, absent process so the
        # authenticated stop proof used for every ACP release is satisfied.
        child = subprocess.Popen(["true"])
        child.wait()
        with self.controller.db.transaction() as connection:
            connection.execute(
                "UPDATE runtime_runs SET state='EXITED',completed_at='2026-01-01T00:00:00+00:00',pid=?", (child.pid,),
            )
        return str(row["task_id"]), str(row["attempt_id"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_environment_lease_expiring_beside_a_normal_one_completes_the_pass(self, _health) -> None:
        env_task, env_attempt = self._environment_attempt_with_prepared_stop_proof()
        # A second, ordinary herdr-tui task whose lease expires in the same pass.
        self.controller.settings = replace(
            self.controller.settings, omp_execution_transport="herdr-tui", inference_primary_model_identity=MODEL_IDENTITY,
        )
        self.controller.add_task(task_id="NORMAL", repository_id="example/forgecommand", objective="edit", risk_class="LOW")
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w9:p1", "workspace_id": "w9"}}}
        self.controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        # (this test is about the lease pass, not the model: there is no real server, so the observation at dispatch is a match)
        with patch("forgecommand.end_check.observe_endpoint", return_value=end_check.Reading(end_check.MATCH)):
            normal = self.controller.dispatch_task("NORMAL")
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(version="0.9.0", protocol=22, workspaces=(), panes=(), agents=())
        self._expire_all_leases()
        expired = self.controller.expire_stale_leases()
        self.assertIn(normal["lease_id"], expired)
        states = {row["task_id"]: row["state"] for row in self.controller.db.query("SELECT task_id,state FROM tasks")}
        self.assertEqual("STALLED", states["NORMAL"])
        self.assertEqual("STALLED", states[env_task])
        # Generic retry exists for the ordinary task only; environment retries
        # remain coordinator-owned.
        decisions = self.controller.db.query("SELECT task_id,failure_class FROM retry_decisions")
        self.assertEqual([("NORMAL", "TIMEOUT")], [(row["task_id"], row["failure_class"]) for row in decisions])
        routed = self.controller.db.query(
            "SELECT task_id,attempt_id FROM audit_events WHERE event_type='ENVIRONMENT_TASK_STALL_ROUTED'"
        )
        self.assertEqual([(env_task, env_attempt)], [(row["task_id"], row["attempt_id"]) for row in routed])
        self.assertEqual("EXPIRED", self.controller.db.query("SELECT state FROM leases WHERE attempt_id=?", (env_attempt,))[0][0])
        # The pass is idempotent.
        self.assertEqual([], self.controller.expire_stale_leases())
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM retry_decisions")))


if __name__ == "__main__":
    unittest.main()
