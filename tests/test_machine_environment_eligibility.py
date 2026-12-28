"""EnvironmentSpec eligibility applies the same machine reasons, per endpoint, on its pinned snapshot."""
from __future__ import annotations

import sqlite3
import unittest
from datetime import timedelta

from forgecommand.machines import MachineManifest, MachineRegistry
from tests import test_environment_eligibility as base
from tests.fake_machine_adapter import manifest_object
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class EnvironmentMachineEligibilityTests(base.EnvironmentEligibilityIntegrationTests):
    def _register(self, registry: MachineRegistry, now, *, observe: bool = True, outcomes: dict | None = None, **overrides):
        capability = self.database.query("SELECT runtime_adapter FROM worker_capabilities")[0]
        node = self.database.query("SELECT repository_id FROM environment_execution_nodes WHERE repository_id IS NOT NULL")[0]
        values = {"repository_ids": [node["repository_id"]], "runtime_adapter_ids": [capability["runtime_adapter"]]}
        values.update(overrides)
        registry.import_manifest(MachineManifest.from_object(manifest_object("env-remote", **values)), actor="operator", reason="onboard")
        if observe:
            for category in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL"):
                registry.record_observation(
                    "env-remote", category, (outcomes or {}).get(category, "READY"),
                    observed_at=now - timedelta(minutes=1), stale_after=now + timedelta(minutes=5), actor="controller",
                )

    def test_machine_reasons_block_environment_selection_and_clear_when_ready(self) -> None:
        service, execution, node_id, now, ledger, life = self._activated_fixture()
        self.assertEqual("AVAILABLE", service.evaluate(execution, node_id, now=now)["availability"])
        registry = MachineRegistry(self.database)
        with self.database.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET machine_id='env-remote'")
        def evaluate():
            return service.evaluate(execution, node_id, now=now)
        blocked = evaluate()
        self.assertEqual("BLOCKED", blocked["availability"])
        self.assertIn("MACHINE_UNKNOWN", blocked["reason_codes"])
        self.assertIsNone(blocked["selection"])

        self._register(registry, now, observe=False)
        self.assertIn("MACHINE_READINESS_STALE", evaluate()["reason_codes"])
        self._register(registry, now)  # idempotent re-import, now with fresh readiness
        self.assertEqual("AVAILABLE", evaluate()["availability"], evaluate())
        self.assertTrue(evaluate()["non_launching"])

        cases = {
            "MACHINE_DISABLED": {"enabled": False},
            "MACHINE_RUNTIME_ADAPTER_MISSING": {"runtime_adapter_ids": ["some-other-adapter"]},
            "MACHINE_REPOSITORY_UNAVAILABLE": {"repository_ids": ["someone/else"]},
        }
        for code, override in cases.items():
            with self.subTest(code):
                self._register(registry, now, display_name=f"Variant {code[:12]}", **override)
                self.assertIn(code, evaluate()["reason_codes"])
        with self.subTest("unreachable"):
            self._register(registry, now, display_name="Unreachable variant", outcomes={"REACHABILITY": "NOT_READY"})
            self.assertIn("MACHINE_UNREACHABLE", evaluate()["reason_codes"])
        with self.subTest("capacity"):
            task_id = self.database.query("SELECT task_id FROM environment_execution_nodes WHERE task_id IS NOT NULL")[0]["task_id"]
            self._register(registry, now, display_name="Full variant", configured_concurrency=1)
            with self.database.transaction() as connection:
                connection.execute(
                    "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                    "VALUES('attempt-held',?,1,'dispatch-held',?,'/x/r.json','{}','0.1.0','p','1.0','RUNNING')", (task_id, "a" * 40),
                )
                connection.execute(
                    "INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,machine_id) "
                    "SELECT 'claim-held',capability_id,?,'attempt-held',1,'ACTIVE','now','env-remote' FROM worker_capabilities", (task_id,),
                )
            self.assertIn("MACHINE_CAPACITY_EXHAUSTED", evaluate()["reason_codes"])


for _name in [name for name in dir(base.Slice6ExecutionSchemaTests) if name.startswith("test_")] + ["test_exact_selection_is_non_launching_and_health_changes_block"]:
    setattr(EnvironmentMachineEligibilityTests, _name, None)  # fixtures only; their tests have their own modules

if __name__ == "__main__":
    unittest.main()
