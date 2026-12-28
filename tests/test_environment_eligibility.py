"""Pure regressions for the non-probing EnvironmentSpec health gate."""
from datetime import UTC, datetime
from dataclasses import replace
from types import SimpleNamespace
import json
import copy
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import __version__
from forgecommand.config import Settings
from forgecommand.contract_ledger import ContractLedger
from forgecommand.database import Database
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, payload_sha256
from forgecommand.environment_eligibility import _health_is_current
from forgecommand.environment_eligibility import EnvironmentEligibility
from forgecommand.environment_eligibility import _digest
from tests.agent_tool_seam import accepts_any_record
from forgecommand.fleet_lifecycle import FleetLifecycle, _digest
from tests.environment_advance_fixture import MODEL_IDENTITY, SERVED_MODEL_ID
from tests.test_environment_contracts import fleet_body, qualification_body
from tests.test_slice6_execution import Slice6ExecutionSchemaTests
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class EnvironmentEligibilityHealthTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 9, 24, tzinfo=UTC)
        self.endpoint = SimpleNamespace(endpoint_id="endpoint", harness="harness", model_identity="provider/model")

    def record(self, *, observed="2026-09-24T00:00:00+00:00", stale="2026-09-25T00:00:00+00:00", healthy=True):
        return {"availability": "AVAILABLE", "dispatchable": 1, "observed_at": observed, "stale_after": stale,
                "evidence_json": json.dumps({"health_source": "controller-runtime-refresh-v1", "inference_endpoint_healthy": healthy,
                                               "inference_endpoint_id": "endpoint", "inference_harness": "harness", "inference_model_identity": "provider/model"})}

    def test_missing_stale_and_false_health_are_not_current(self):
        self.assertFalse(_health_is_current(None, self.endpoint, self.now))
        self.assertFalse(_health_is_current(self.record(stale="2026-09-23T00:00:00+00:00"), self.endpoint, self.now))
        self.assertFalse(_health_is_current(self.record(healthy=False), self.endpoint, self.now))

    def test_fresh_exact_controller_evidence_is_current(self):
        self.assertTrue(_health_is_current(self.record(), self.endpoint, self.now))


class EnvironmentEligibilityIntegrationTests(Slice6ExecutionSchemaTests):
    """One exact activated fixture proves that selection has zero launch state."""

    agent_tool: dict | None = {"adapter_id": "omp-acp", "version": "example-agent/1.0", "sha256": "c" * 64}

    def _settings(self):
        root = self.root / "controller"; (root / "config").mkdir(parents=True)
        endpoint = {"endpoint_id": "endpoint-one", "url": "http://127.0.0.1:8001", "harness": "harness-one",
                    "model_identity": MODEL_IDENTITY, "served_model_id": SERVED_MODEL_ID, "model_roles": ["implementation"],
                    "context_capacity": 262144, "supports_developer_role": True, "supports_multiple_system_messages": True,
                    "max_output_tokens": 4096, "slots": 1, "capability_tier": "terra", "cost_rank": 1,
                    "max_risk": "HIGH", "optional": True, "provider": "example-provider", "build": "build-1",
                    "catalog_digest": "b" * 64, "config_digest": "b" * 64, "harness_digest": "b" * 64,
                    "resource_profile": "local"}
        (root / "config" / "controller.json").write_text(json.dumps({"schema_version": "1.0", "rollout_mode": "SHADOW", "repository_registry": "registry", "policy_profiles": "policy", "retry_policy": "retry", "inference_primary_endpoint_id": "endpoint-one", "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config", "omp_execution": {"schema_version":"1.0","transport":"acp","protocol_version":1,"sandbox":"bubblewrap","command_policy":"beta-2.0-v1"}, "inference_endpoints": {"schema_version": "1.2", "endpoints": [endpoint]}}))
        return Settings.from_root(root)

    def _activated_fixture(self):
        prepared, registry, policy_path = self._prepared()
        ledger, saga = self._prepare_saga(prepared, registry, policy_path)
        execution = ledger.execute_environment_saga(saga["saga_id"], policy_body=self.policy, actor="operator", reason="execute")["execution_id"]
        fleet = fleet_body(); endpoint = fleet["payload"]["endpoints"][0]
        endpoint.update({"roles": ["implementation"], "tools": ["acp"]})
        fleet["payload"]["activation_policy"]["required_suites"][0]["role"] = "implementation"; fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        manifest = ledger.append_fleet(FleetManifest.from_object(fleet), actor="tester", reason="fleet")
        qualification = qualification_body(manifest.digest); qualification["payload"]["roles"] = ["implementation"]
        if self.agent_tool is not None:
            qualification["payload"]["agent_tool"] = dict(self.agent_tool)      # FC-48s5: the default settings run the ACP transport, whose records must name the agent program
        qualification["payload_sha256"] = payload_sha256(qualification["payload"])
        ledger.append_qualification(QualificationRecord.from_object(qualification), actor="operator-one", reason="qualification")
        now = datetime(2026, 9, 24, 13, tzinfo=UTC)
        life = FleetLifecycle(self.database, ledger, audit=self.database.audit, controller_version=__version__, policy_version="test", clock=lambda: now, dispatch_grade=accepts_any_record)
        plan = life.plan_activation(fleet_id="fleet-one", confirmation_ids=["confirm-one"])
        life.record_confirmation(confirmation_id="confirm-one", confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one", plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=_digest(plan["network_posture"]), expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="confirm")
        life.activate(event_id="activation-one", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")
        with self.database.transaction() as c:
            c.execute("""INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,context_capacity,tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,reliability_successes,reliability_failures,observed_at,stale_after,evidence_json,capability_tier) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", ("omp-acp:endpoint-one","1.0","omp-acp",MODEL_IDENTITY,'["implementation"]',"AVAILABLE",1,1,262144,'["acp"]','["owner/repo"]',"HIGH",0,1,0,0,"2026-09-24T12:00:00+00:00","2026-09-25T12:00:00+00:00",json.dumps({"health_source":"controller-runtime-refresh-v1","inference_endpoint_healthy":True,"inference_endpoint_id":"endpoint-one","inference_harness":"harness-one","inference_model_identity":MODEL_IDENTITY}),"terra"))
        service = EnvironmentEligibility(self.database, ledger, life, self._settings(), policy_body=self.policy)
        node_id = self.database.query("SELECT node_id FROM environment_execution_nodes WHERE execution_id=?", (execution,))[0]["node_id"]
        return service, execution, node_id, now, ledger, life

    def test_exact_selection_is_non_launching_and_health_changes_block(self):
        service, execution, node_id, now, ledger, life = self._activated_fixture()
        selected = service.evaluate(execution, node_id, now=now)
        self.assertEqual(selected["availability"], "AVAILABLE", selected)
        altered = copy.deepcopy({key: value for key, value in selected.items() if key != "decision_digest"})
        altered["selection"]["health_evidence"]["source"] = "changed"
        self.assertNotEqual(selected["decision_digest"], _digest(altered))
        self.assertEqual(set(selected["evidence"]["fleet"]), {"fleet_id", "manifest_digest", "activation_event_id", "activation_event_digest", "activation_epoch"})
        self.assertTrue(selected["non_launching"])
        self.assertEqual([len(self.database.query(f"SELECT * FROM {table}")) for table in ("attempts", "capability_claims", "leases", "worktrees", "runtime_runs")], [0, 0, 0, 0, 0])
        task_id = self.database.query("SELECT task_id FROM environment_execution_nodes WHERE execution_id=?", (execution,))[0]["task_id"]
        override_plan = life.plan_override(task_id=task_id, fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", now=now)
        life.set_override(event_id="override-set", task_id=task_id, fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", plan=override_plan, actor="tester", reason="exact", now=now)
        active_override = service.evaluate(execution, node_id, now=now)
        self.assertEqual(active_override["selection"]["task_override_event_id"], "override-set")
        life.clear_override(event_id="override-clear", task_id=task_id, fleet_id="fleet-one", requested_capability_id="capability-one", actor="tester", reason="clear", now=now)
        self.assertNotIn("task_override_event_id", service.evaluate(execution, node_id, now=now)["selection"])
        # The read transaction starts before checkout inspection; a concurrent
        # writer can commit in WAL mode but cannot mix a newer health row into
        # this decision's already-pinned activation/execution snapshot.
        from forgecommand import environment_eligibility as eligibility_module
        original_git = eligibility_module._checkout_git
        def concurrent_write(path):
            facts = original_git(path)
            with sqlite3.connect(self.database.path) as writer:
                writer.execute("UPDATE worker_capabilities SET stale_after='2026-09-24T12:30:00+00:00'")
            return facts
        with patch.object(eligibility_module, "_checkout_git", concurrent_write):
            self.assertEqual(service.evaluate(execution, node_id, now=now)["availability"], "AVAILABLE")
        with self.database.transaction() as c:
            c.execute("UPDATE worker_capabilities SET stale_after='2026-09-25T12:00:00+00:00'")
        original_settings = service.settings; endpoint = original_settings.inference_endpoints[0]
        for field, wrong in (("provider", "wrong"), ("build", "wrong"), ("catalog_digest", "a" * 64), ("config_digest", "a" * 64), ("harness_digest", "a" * 64), ("resource_profile", "wrong"), ("model_identity", "wrong/model"), ("served_model_id", "wrong")):
            service.settings = replace(original_settings, inference_endpoints=(replace(endpoint, **{field: wrong}),))
            self.assertEqual(service.evaluate(execution, node_id, now=now)["availability"], "BLOCKED", field)
        service.settings = original_settings
        with self.database.transaction() as c: c.execute("UPDATE worker_capabilities SET stale_after='2026-09-24T12:30:00+00:00'")
        blocked = service.evaluate(execution, node_id, now=now)
        self.assertEqual(blocked["availability"], "BLOCKED")
        self.assertIn("RUNTIME_HEALTH_EVIDENCE_MISSING_OR_STALE", blocked["reason_codes"])
        # A later active override whose immutable event is malformed is never
        # silently ignored or treated as caller routing authority.
        with self.database.transaction() as c:
            c.execute("UPDATE worker_capabilities SET stale_after='2026-09-25T12:00:00+00:00'")
        plan = life.plan_override(task_id=task_id, fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", now=now)
        life.set_override(event_id="override-corrupt", task_id=task_id, fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", plan=plan, actor="tester", reason="corrupt-test", now=now)
        with sqlite3.connect(self.database.path) as c:
            c.execute("DROP TRIGGER task_override_events_immutable_update")
            c.execute("UPDATE task_override_events SET payload_json='{}' WHERE event_id='override-corrupt'")
        self.assertIn("TASK_OVERRIDE_CORRUPT", service.evaluate(execution, node_id, now=now)["reason_codes"])


if __name__ == "__main__":
    unittest.main()
