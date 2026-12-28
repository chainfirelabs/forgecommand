"""Machine-aware dispatch, claims, reconciliation, and local-only evidence (fake adapter only)."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand.capabilities import CapabilityRequirement, select_capability
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID
from forgecommand.contracts import TaskBrief
from forgecommand.controller import Controller
from forgecommand.database import utc_now
from forgecommand.errors import ConductorError
from forgecommand.machines import InspectResult, InspectState, MachineManifest
from forgecommand.orchestration import PlanSpec
from forgecommand.runtime.herdr import HerdrSnapshot
from forgecommand.states import TaskState, can_transition, legal_operator_actions
from tests import fast_fixtures
from tests.agent_tool_seam import stand_in_remote_agent_tool
from tests.cloud_fixtures import allow_cloud
from tests.fake_machine_adapter import FakeRemoteMachineAdapter, manifest_object
from tests.policy_fixture import relax_shipped_policy_gates
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

REPOSITORY = "example/forgecommand"
EMPTY = HerdrSnapshot(version="0.9.0", protocol=22, workspaces=(), panes=(), agents=())


class MachineFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        relax_shipped_policy_gates(self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"][REPOSITORY]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        healthy = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        healthy.start(); self.addCleanup(healthy.stop)
        self.controller = self._open()
        allow_cloud(self.controller.db)   # cloud connections are off by default (Stage 17a.3); these tests exercise the cloud reviewer route
        self.adapter = FakeRemoteMachineAdapter()
        self.controller.machine_adapter = self.adapter

    def _open(self) -> Controller:
        controller = Controller.from_root(self.root)
        # G1 (FR-36): these tests dispatch checkless tasks to exercise routing, so the fixture opts in to unchecked results.
        controller.settings = replace(controller.settings, omp_execution_transport="herdr-tui", allow_unchecked_results=True)
        controller.herdr.health = lambda: {"healthy": True}
        controller.herdr.snapshot = lambda: EMPTY
        controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        stand_in_remote_agent_tool(controller)      # (FC-48d1a: a remote ACP step names its qualified agent tool; these tests are about routing)
        return controller

    def onboard(self, machine_id: str = "remote-one", *, observe: bool = True, capability: bool = True, **overrides: object) -> None:
        manifest = MachineManifest.from_object(manifest_object(machine_id, **overrides))
        self.controller.machines.import_manifest(manifest, actor="operator", reason="test onboarding")
        if observe:
            self.controller.refresh_machine_readiness(machine_id)
        if capability:
            self.controller.register_machine_capability(
                machine_id=machine_id, capability_id=f"remote-runner@{machine_id}", endpoint_id="local-primary", runtime_adapter="omp-acp",
            )

    write_scope: tuple[str, ...] = ("feature.txt",)

    def plan_task(self, name: str = "remote-routing") -> str:
        brief = TaskBrief.legacy(
            task_id=name, repository_id=REPOSITORY, objective="change one bounded file", write_scope=list(self.write_scope),
            checks=[], created_at=datetime.now(UTC).isoformat(), submitter_identity="planner/identity",
        )
        spec = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "planner/identity", "brief_digest": brief.digest,
            "repository_id": brief.repository_id,
            "nodes": [{
                "node_id": "change", "task_type": "implementation", "title": "change one bounded file", "objective": brief.goal,
                "dependencies": [], "read_scope": list(self.write_scope), "write_scope": list(self.write_scope),
                "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation", "minimum_context": 32768,
                "slots": 1, "checks": [], "required_inputs": ["brief"],
                "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "bounded candidate"}],
            }],
        })
        submitted = self.controller.submit_objective(
            brief, risk_class="LOW", plan_spec=spec,
            structured_invocation={"request_digest": "a" * 64, "output_digest": "b" * 64, "mode": "CODEX",
                                   "planner_identity": "planner/identity", "model_identity": "model", "fallback_from": None},
        )
        task_id = self.controller.db.query("SELECT task_id FROM plan_nodes WHERE plan_id=?", (submitted["plan_id"],))[0]["task_id"]
        self.controller.refresh_ready()
        return str(task_id)

    def assigned(self, task_id: str) -> str:
        return str(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0])

    def one(self, sql: str, params: tuple = ()):
        return self.controller.db.query(sql, params)[0]

    def expire(self) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00'")

    def dispatch_remote(self, name: str = "remote-routing") -> tuple[str, dict]:
        self.onboard()
        task_id = self.plan_task(name)
        self.assertEqual("remote-runner@remote-one", self.assigned(task_id))
        return task_id, self.controller.dispatch_task(task_id)


class RoutingTests(MachineFixture):
    def test_ready_remote_machine_is_routed_through_the_adapter_only(self) -> None:
        self.onboard()
        task_id = self.plan_task()
        self.controller.herdr.health = lambda: (_ for _ in ()).throw(AssertionError("remote work must not touch local panes"))
        self.controller.herdr.create_workspace = lambda **_: (_ for _ in ()).throw(AssertionError("remote work must not create a local workspace"))
        receipt = self.controller.dispatch_task(task_id)
        self.assertEqual("remote-one", receipt["machine_id"])
        self.assertEqual(TaskState.RUNNING, self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"])
        self.assertEqual([("remote-one", self.one("SELECT dispatch_id FROM attempts")["dispatch_id"])], self.adapter.launches)
        for table in ("workers", "leases", "capability_claims", "runtime_runs"):
            self.assertEqual("remote-one", self.one(f"SELECT machine_id FROM {table}")["machine_id"], table)
        self.assertEqual("session-1", self.one("SELECT session_id FROM runtime_runs")["session_id"])
        self.assertIsNone(self.one("SELECT herdr_pane_id FROM workers")["herdr_pane_id"])

    def test_unready_remote_machine_falls_back_to_the_local_runtime(self) -> None:
        self.onboard(observe=False)  # imported, never observed: unknown readiness is ineligible
        task_id = self.plan_task()
        self.assertFalse(self.assigned(task_id).endswith("@remote-one"))
        receipt = self.controller.dispatch_task(task_id)
        self.assertEqual("w1:p1", receipt["herdr_pane_id"])
        self.assertEqual([], self.adapter.launches)
        for table in ("workers", "leases", "capability_claims"):
            self.assertEqual("local", self.one(f"SELECT machine_id FROM {table}")["machine_id"], table)

    def test_dispatch_without_an_installed_adapter_starts_nothing_and_explains(self) -> None:
        self.onboard()
        self.controller.machine_adapter = None
        task_id = self.plan_task()
        with self.assertRaisesRegex(ConductorError, "no installed remote runtime adapter"):
            self.controller.dispatch_task(task_id)
        for table in ("workers", "leases", "capability_claims", "runtime_runs"):
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)
        self.assertEqual(TaskState.READY, self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"])

    def test_register_machine_capability_guards(self) -> None:
        self.onboard(capability=False)
        def register(**kw):
            return self.controller.register_machine_capability(**{"machine_id": "remote-one", "capability_id": "x@remote-one", "endpoint_id": "local-primary", "runtime_adapter": "omp-acp", **kw})
        for label, kw in {"local": {"machine_id": "local"}, "suffix": {"capability_id": "x@other"},
                          "unknown machine": {"machine_id": "ghost", "capability_id": "x@ghost"},
                          "undeclared adapter": {"runtime_adapter": PANE_ADAPTER_ID}}.items():
            with self.subTest(label), self.assertRaises(ConductorError):
                register(**kw)
        self.assertEqual("remote-one", register()["machine_id"])
        rows = {row["capability_id"]: row for row in self.controller.list_capabilities()}
        self.assertEqual("remote-one", rows["x@remote-one"]["machine_id"])
        self.assertTrue(all(row["machine_id"] == "local" for key, row in rows.items() if not key.endswith("@remote-one")))
        self.controller.refresh_capabilities()  # local refresh never marks a remote capability unavailable
        self.assertEqual("AVAILABLE", self.one("SELECT availability FROM worker_capabilities WHERE capability_id='x@remote-one'")["availability"])

    def test_endpoint_is_found_by_explicit_binding_not_by_parsing_the_identifier(self) -> None:
        self.onboard(capability=False)
        self.controller.register_machine_capability(machine_id="remote-one", capability_id="odd:name:with:colons@remote-one", endpoint_id="local-primary", runtime_adapter="omp-acp")
        task_id = self.plan_task()
        self.assertEqual("odd:name:with:colons@remote-one", self.assigned(task_id))
        self.assertEqual("remote-one", self.controller.dispatch_task(task_id)["machine_id"])
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET evidence_json='{}' WHERE capability_id='odd:name:with:colons@remote-one'")
        capability = next(item for item in self.controller._capabilities() if item.capability_id == "odd:name:with:colons@remote-one")
        with self.assertRaisesRegex(ConductorError, "does not record which inference endpoint"):
            self.controller._capability_endpoint_id(capability)

    def test_overlay_requirement_uses_local_check_for_local_and_machine_zone_for_remote(self) -> None:
        repository = self.controller.registry.get(REPOSITORY)
        self.controller.registry.get = lambda _id: replace(repository, network_requirement="netbird")
        with patch("forgecommand.controller.netbird_available", return_value=False):
            local_task = self.plan_task("overlay-local")
            with self.assertRaisesRegex(ConductorError, "BLOCKED_REMOTE_CONNECTIVITY"):
                self.controller.dispatch_task(local_task)
        self.assertEqual(TaskState.BLOCKED_REMOTE_CONNECTIVITY, self.one("SELECT state FROM tasks WHERE task_id=?", (local_task,))["state"])
        self.onboard("remote-lan", network_zone="private-lan")
        lan_task = self.plan_task("overlay-lan")
        self.assertEqual("remote-runner@remote-lan", self.assigned(lan_task))
        with self.assertRaisesRegex(ConductorError, "overlay connectivity is not provided by machine 'remote-lan'"):
            self.controller.dispatch_task(lan_task)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE capability_id='remote-runner@remote-lan'")
        self.onboard("remote-vpn", network_zone="vpn-overlay")
        vpn_task = self.plan_task("overlay-vpn")
        self.assertEqual("remote-vpn", self.controller.dispatch_task(vpn_task)["machine_id"])


class RejectionReasonTests(MachineFixture):
    """Every contract reason refuses in selection and again inside the claim transaction."""

    def _constraints(self, task_id: str, **machine: object) -> None:
        row = self.one("SELECT capability_requirement_json FROM plan_nodes WHERE task_id=?", (task_id,))
        body = json.loads(row["capability_requirement_json"]); body["machine"] = machine
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE plan_nodes SET capability_requirement_json=? WHERE task_id=?", (json.dumps(body), task_id))

    def _exclusions(self, task_id: str) -> tuple[str, ...]:
        body = json.loads(self.one("SELECT capability_requirement_json FROM plan_nodes WHERE task_id=?", (task_id,))["capability_requirement_json"])
        capabilities = self.controller._capabilities()
        selection = select_capability(capabilities, CapabilityRequirement.from_body(body), now=utc_now(), machines=self.controller._machine_snapshots(capabilities))
        return selection.exclusions.get("remote-runner@remote-one", ())

    def _claim_refusal(self, task_id: str) -> str:
        packet = self.controller.create_attempt(task_id) if self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"] == "READY" else None
        attempt_id = packet["attempt_id"] if packet else self.one("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))["attempt_id"]
        with self.assertRaises(ConductorError) as raised:
            self.controller._acquire_capability_claim(capability_id="remote-runner@remote-one", task_id=task_id, attempt_id=attempt_id, slots=1)
        self.assertEqual([], self.controller.db.query("SELECT * FROM capability_claims"))
        return str(raised.exception)

    def _check(self, reason: str, prepare) -> None:
        self.onboard()
        task_id = self.plan_task()
        self.assertEqual("remote-runner@remote-one", self.assigned(task_id))
        prepare(task_id)
        self.assertIn(reason, self._exclusions(task_id))
        self.assertIn(reason, self._claim_refusal(task_id))

    def _reimport(self, **overrides: object) -> None:
        self.onboard(capability=False, observe=True, **overrides)

    def test_machine_unknown(self) -> None:
        self._check("machine_unknown", lambda task: self._set_machine("ghost-machine"))

    def _set_machine(self, machine_id: str) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET machine_id=? WHERE capability_id='remote-runner@remote-one'", (machine_id,))

    def test_machine_disabled(self) -> None:
        self._check("machine_disabled", lambda task: self._reimport(enabled=False))

    def test_machine_unreachable(self) -> None:
        def becomes_unreachable(task: str) -> None:
            self.adapter.readiness_outcomes["remote-one"] = "NOT_READY"
            self.controller.refresh_machine_readiness("remote-one")
        self._check("machine_unreachable", becomes_unreachable)

    def test_machine_readiness_stale(self) -> None:
        def go_stale(task: str) -> None:
            past = datetime.now(UTC) - timedelta(hours=2)
            for category in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL"):
                self.controller.machines.record_observation("remote-one", category, "READY", observed_at=past, stale_after=past + timedelta(minutes=5), actor="controller")
        # A stale newest observation supersedes the earlier fresh one.
        self._check("machine_readiness_stale", go_stale)

    def test_new_manifest_version_discards_old_readiness(self) -> None:
        self._check("machine_readiness_stale", lambda task: self._reimport_without_observation())

    def _reimport_without_observation(self) -> None:
        self.onboard(capability=False, observe=False, display_name="Remote One edited")

    def test_runtime_adapter_missing(self) -> None:
        self._check("runtime_adapter_missing", lambda task: self._reimport(runtime_adapter_ids=["other-adapter"]))

    def test_repository_unavailable(self) -> None:
        self._check("repository_unavailable", lambda task: self._reimport(repository_ids=["someone/else"]))

    def test_toolchain_missing(self) -> None:
        self._check("toolchain_missing:rustc", lambda task: self._constraints(task, toolchains=["rustc"]))

    def test_network_zone_denied(self) -> None:
        self._check("network_zone_denied", lambda task: self._constraints(task, network_zones=["loopback"]))

    def test_egress_denied(self) -> None:
        self._check("egress_denied", lambda task: self._constraints(task, egress_policies=["none"]))

    def test_credential_not_ready(self) -> None:
        self._check("credential_not_ready", lambda task: self._constraints(task, credential_profile="deploy-profile"))

    def test_trust_below_required(self) -> None:
        self._check("trust_below_required", lambda task: self._constraints(task, minimum_trust="trusted"))

    def test_machine_capacity_exhausted_is_enforced_inside_the_claim(self) -> None:
        self.onboard(configured_concurrency=1, capability=False)
        for name in ("a", "b"):
            self.controller.register_machine_capability(
                machine_id="remote-one", capability_id=f"{name}-runner@remote-one", endpoint_id="local-primary", runtime_adapter="omp-acp", slot_count=1, cost_rank=1 if name == "a" else 2,
            )
        first, second = self.plan_task("cap-one"), self.plan_task("cap-two")
        self.assertEqual("a-runner@remote-one", self.assigned(first))
        self.controller.dispatch_task(first)
        packet = self.controller.create_attempt(second)
        with self.assertRaisesRegex(ConductorError, "machine_capacity_exhausted"):
            self.controller._acquire_capability_claim(capability_id="b-runner@remote-one", task_id=second, attempt_id=packet["attempt_id"], slots=1)
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM capability_claims WHERE state='ACTIVE'")))

    def test_local_capabilities_never_accrue_machine_reasons(self) -> None:
        task_id = self.plan_task()
        packet = self.controller.create_attempt(task_id)
        local = self.assigned(task_id)
        self.assertFalse(local.endswith("@remote-one"))
        self.assertTrue(self.controller._acquire_capability_claim(capability_id=local, task_id=task_id, attempt_id=packet["attempt_id"], slots=1))


class RemoteLifecycleTests(MachineFixture):
    def suspended(self, name: str = "remote-routing") -> tuple[str, dict]:
        task_id, receipt = self.dispatch_remote(name)
        self.expire(); self.adapter.disconnect("remote-one")
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(["worker-" + receipt["attempt_id"] + ":remote-one"], outcome["suspended"])
        return task_id, receipt

    def test_stale_contact_suspends_with_the_claim_held_and_no_failure(self) -> None:
        task_id, receipt = self.suspended()
        self.assertEqual(TaskState.RECONCILE_PENDING, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("SUSPENDED", self.one("SELECT state FROM leases")["state"])
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM retry_decisions"))
        self.assertEqual("RUNNING", self.one("SELECT status FROM attempts")["status"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('LEASE_EXPIRED','MISSING_RESULT','RETRY_DECISION_RECORDED')"))
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_LEASE_SUSPENDED'"))
        # Contact stays lost: nothing changes and nothing is released.
        again = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual([], again["suspended"]); self.assertEqual(1, len(again["pending"]))
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])

    def test_reconnect_to_running_resumes_the_same_work(self) -> None:
        task_id, receipt = self.suspended()
        self.adapter.reconnect("remote-one")
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["resumed"]))
        self.assertEqual(TaskState.RUNNING, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("ACTIVE", self.one("SELECT state FROM leases")["state"])
        self.assertEqual(1, len(self.adapter.launches))
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM attempts")))

    def test_reconnect_to_exited_stops_at_result_pending_without_acceptance(self) -> None:
        task_id, receipt = self.suspended()
        self.adapter.reconnect("remote-one")
        runner = self.one("SELECT runner_id FROM runtime_runs")["runner_id"]
        self.adapter.runners[("remote-one", runner)].state = "EXITED"
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["result_pending"]))
        self.assertEqual(TaskState.RESULT_PENDING, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual("EXITED", self.one("SELECT state FROM runtime_runs")["state"])
        evidence = json.loads(self.one("SELECT evidence_json FROM runtime_runs")["evidence_json"])
        self.assertEqual("sha256(canonical ResultManifest 1.0)", evidence["evidence_digest_definition"])
        self.assertEqual(64, len(evidence["remote_exit_evidence_digest"]))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM verification_runs")) if self._has_table("verification_runs") else None
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_RECONCILED'"))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('ATTEMPT_ACCEPTED','TASK_ACCEPTED')"))
        # RESULT_PENDING remote work is left for repatriation, not churned.
        self.expire()
        self.assertEqual([], self.controller.reconcile_runtime()["machine_reconciliation"]["suspended"])

    def _has_table(self, name: str) -> bool:
        return bool(self.controller.db.query("SELECT 1 FROM sqlite_master WHERE name=?", (name,)))

    def test_reconnect_to_proven_absent_stalls_and_records_the_retry_decision_atomically(self) -> None:
        task_id, receipt = self.suspended()
        self.adapter.reconnect("remote-one")
        runner = self.one("SELECT runner_id FROM runtime_runs")["runner_id"]
        self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["stalled"]))
        self.assertEqual(TaskState.STALLED, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM capability_claims")["state"])
        decisions = self.controller.db.query("SELECT failure_class FROM retry_decisions")
        self.assertEqual(["MISSING_RESULT"], [row["failure_class"] for row in decisions])
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='MISSING_RESULT'")))

    def test_unknown_or_unproven_answers_stay_pending(self) -> None:
        task_id, receipt = self.suspended()
        self.adapter.reconnect("remote-one")
        runner = self.one("SELECT runner_id FROM runtime_runs")["runner_id"]
        for answer in (InspectResult(InspectState.UNKNOWN), InspectResult(InspectState.ABSENT, None, ""), InspectResult(InspectState.EXITED, "not-a-digest")):
            self.adapter.inspect_override[("remote-one", runner)] = answer
            outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
            self.assertEqual(1, len(outcome["pending"]), answer)
            self.assertEqual(TaskState.RECONCILE_PENDING, self.one("SELECT state FROM tasks")["state"])
            self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM retry_decisions"))

    def test_task_state_never_returns_to_ready_and_is_not_redispatched(self) -> None:
        task_id, receipt = self.suspended()
        self.assertFalse(can_transition(TaskState.RECONCILE_PENDING, TaskState.READY))
        self.assertEqual([], self.controller.refresh_ready())
        replay = self.controller.dispatch_task(task_id)
        self.assertTrue(replay["idempotent_replay"]); self.assertEqual(receipt["attempt_id"], replay["attempt_id"])
        self.assertEqual(1, len(self.adapter.launches)); self.assertEqual(1, len(self.controller.db.query("SELECT * FROM attempts")))

    def test_restart_with_a_suspended_lease_reconciles_without_redispatch(self) -> None:
        task_id, receipt = self.suspended()
        restarted = self._open(); restarted.machine_adapter = self.adapter
        self.adapter.reconnect("remote-one")
        outcome = restarted.recover()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["resumed"]))
        self.assertEqual(TaskState.RUNNING, restarted.db.query("SELECT state FROM tasks")[0]["state"])
        self.assertEqual(1, len(self.adapter.launches)); self.assertEqual(1, len(restarted.db.query("SELECT * FROM attempts")))
        # And without an adapter after restart the work simply stays held.
        blind = self._open(); blind.machine_adapter = None
        self.expire(); self.adapter.disconnect("remote-one")
        blind.reconcile_runtime(); blind.reconcile_runtime()
        self.assertEqual("ACTIVE", blind.db.query("SELECT state FROM capability_claims")[0]["state"])

    def test_orphan_claims_on_unknown_machines_are_held_and_visible(self) -> None:
        task_id, receipt = self.dispatch_remote()
        with self.controller.db.transaction() as connection:
            for table in ("workers", "leases", "capability_claims", "runtime_runs"):
                connection.execute(f"UPDATE {table} SET machine_id='ghost-machine'")
        self.expire()
        for _ in range(2):
            outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
            self.assertEqual(1, len(outcome["orphan_machine_claims"]))
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM retry_decisions"))
        self.assertEqual([], self.controller.expire_stale_leases())
        events = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='CAPACITY_RELEASE_WITHHELD'")
        self.assertEqual(["MACHINE_UNKNOWN"], [json.loads(row[0])["proof_code"] for row in events])
        # Even a recovery sweep cannot release it.
        self.controller.recover()
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])

    def test_duplicate_dispatch_is_prevented_at_every_layer(self) -> None:
        task_id, receipt = self.dispatch_remote()
        replay = self.controller.dispatch_task(task_id)
        self.assertTrue(replay["idempotent_replay"]); self.assertEqual(1, len(self.adapter.launches))
        again = self.adapter.launch("remote-one", dispatch_id=receipt["dispatch_id"], runner_id=receipt["runner_id"], packet_digest="x")
        self.assertTrue(again.idempotent); self.assertEqual(1, len(self.adapter.launches))
        with self.assertRaises(sqlite3.IntegrityError):
            with self.controller.db.transaction() as connection:
                connection.execute(
                    "INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state,machine_id) "
                    "SELECT 'dup',worker_id,task_id,attempt_id||'x',worktree_id||'x',lease_started,lease_expires,last_heartbeat,'SUSPENDED','remote-one' FROM leases",
                )

    def test_launch_with_lost_contact_is_held_for_reconciliation_not_retried(self) -> None:
        self.onboard()
        task_id = self.plan_task()
        self.adapter.disconnect("remote-one")
        with self.assertRaisesRegex(ConductorError, "held for reconciliation"):
            self.controller.dispatch_task(task_id)
        self.assertEqual(TaskState.RECONCILE_PENDING, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("SUSPENDED", self.one("SELECT state FROM leases")["state"])
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual([], self.adapter.launches)
        self.adapter.reconnect("remote-one")
        self.assertTrue(self.controller.dispatch_task(task_id)["idempotent_replay"])
        self.assertEqual([], self.adapter.launches)

    def test_remote_cancel_holds_capacity_until_the_machine_proves_the_stop(self) -> None:
        task_id, receipt = self.dispatch_remote()
        self.adapter.disconnect("remote-one")
        held = self.controller.cancel_task(task_id)
        self.assertEqual(TaskState.CANCEL_REQUESTED, held["state"])
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])
        self.adapter.reconnect("remote-one")
        done = self.controller.cancel_task(task_id)
        self.assertEqual(TaskState.CANCELED, done["state"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual([("remote-one", receipt["runner_id"])], self.adapter.stops)

    def test_operator_actions_for_reconcile_pending_wait_and_cancel_only(self) -> None:
        actions = [item["action"] for item in legal_operator_actions(TaskState.RECONCILE_PENDING, "SHADOW")]
        self.assertEqual(["wait", "cancel"], actions)
        for target in (TaskState.RUNNING, TaskState.RESULT_PENDING, TaskState.STALLED, TaskState.CANCEL_REQUESTED, TaskState.HUMAN_APPROVAL_REQUIRED):
            self.assertTrue(can_transition(TaskState.RECONCILE_PENDING, target), target)
        for target in (TaskState.READY, TaskState.QUEUED, TaskState.LEASED, TaskState.FAILED, TaskState.ACCEPTED, TaskState.REWORK):
            self.assertFalse(can_transition(TaskState.RECONCILE_PENDING, target), target)
        for source in (TaskState.LEASED, TaskState.RUNNING, TaskState.RESULT_PENDING):
            self.assertTrue(can_transition(source, TaskState.RECONCILE_PENDING), source)
        for source in (TaskState.READY, TaskState.QUEUED, TaskState.STALLED, TaskState.ACCEPTED, TaskState.VERIFYING_CODE):
            self.assertFalse(can_transition(source, TaskState.RECONCILE_PENDING), source)


class LocalOnlyEvidenceTests(MachineFixture):
    """A remote row is never judged by this host's /proc, panes, sockets, or sessions."""

    def _local_and_remote(self) -> tuple[str, str]:
        self.onboard()
        remote_task = self.plan_task("remote-side")
        remote = self.controller.dispatch_task(remote_task)
        # Make the local candidate win the next selection by retiring the remote capability.
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE capability_id='remote-runner@remote-one'")
        local_task = self.plan_task("local-side")
        local = self.controller.dispatch_task(local_task)
        self.assertEqual("local", self.one("SELECT machine_id FROM leases WHERE task_id=?", (local_task,))["machine_id"])
        return remote["worker_id"], local["worker_id"]

    def test_colliding_panes_and_pids_are_attributed_to_their_own_machine(self) -> None:
        self.adapter.fixed_pid = os.getpid()      # a pid that is alive locally
        self.adapter.fixed_session = "shared-session"
        remote_worker, local_worker = self._local_and_remote()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET herdr_pane_id='w1:p1' WHERE worker_id=?", (remote_worker,))
        self.assertEqual(2, len(self.controller.db.query("SELECT 1 FROM workers WHERE herdr_pane_id='w1:p1'")))
        self.expire()
        probes: list[object] = []
        def record(name):
            def probe(*args, **kwargs):
                probes.append((name, args))
                return None
            return probe
        with patch("forgecommand.controller.process_identity", side_effect=record("identity")), \
             patch("forgecommand.controller.process_matches", side_effect=lambda *a, **k: probes.append(("matches", a)) or False), \
             patch("forgecommand.controller.process_absent", side_effect=lambda *a, **k: probes.append(("absent", a)) or True):
            # The local pane is gone from the snapshot, so only the LOCAL worker is judged.
            self.controller.reconcile_runtime(); self.controller.expire_stale_leases(); self.controller.recover()
        self.assertFalse([item for item in probes if os.getpid() in item[1]], probes)
        remote = self.one("SELECT state FROM leases WHERE worker_id=?", (remote_worker,))["state"]
        self.assertIn(remote, {"ACTIVE", "SUSPENDED"})
        self.assertEqual("ACTIVE", self.one("SELECT c.state FROM capability_claims c JOIN workers w ON w.worker_id=? WHERE c.machine_id='remote-one'", (remote_worker,))["state"])
        self.assertEqual([], [row for row in self.controller.db.query("SELECT * FROM retry_decisions WHERE attempt_id=(SELECT attempt_id FROM leases WHERE worker_id=?)", (remote_worker,))])

    def test_remote_pid_that_does_not_exist_locally_is_not_judged_dead(self) -> None:
        self.adapter.fixed_pid = 2 ** 22 - 3   # certainly absent from this host
        remote_worker, _local = self._local_and_remote()
        self.expire()
        self.controller.reconcile_runtime(); self.controller.recover()
        lease = self.one("SELECT state FROM leases WHERE worker_id=?", (remote_worker,))["state"]
        self.assertIn(lease, {"ACTIVE", "SUSPENDED"})
        self.assertNotEqual(TaskState.STALLED, self.one("SELECT t.state FROM tasks t JOIN leases l ON l.task_id=t.task_id WHERE l.worker_id=?", (remote_worker,))["state"])
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims WHERE machine_id='remote-one'")["state"])

    def test_runtime_identity_is_machine_qualified(self) -> None:
        task_id, receipt = self.dispatch_remote()
        row = self.one("SELECT * FROM runtime_runs")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE runtime_runs SET session_id='s' WHERE runner_id=?", (row["runner_id"],))
            connection.execute(
                "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,session_id,machine_id) "
                "SELECT runner_id||'-local',task_id,attempt_id||'-local',dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,'s','local' FROM runtime_runs WHERE 0",
            )
        with self.assertRaises(sqlite3.IntegrityError):
            with self.controller.db.transaction() as connection:
                connection.execute(
                    "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,session_id,machine_id) "
                    "SELECT runner_id||'-dup',task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,session_id,machine_id FROM runtime_runs",
                )

    def test_documentation_never_addresses_a_remote_workers_pane(self) -> None:
        task_id, receipt = self.dispatch_remote()
        attempt = self.one("SELECT attempt_id FROM attempts")["attempt_id"]
        with self.controller.db.transaction() as connection:
            columns = [row[1] for row in connection.execute("PRAGMA table_info(documentation_jobs)")]
        self.assertIn("documentation_job_id", columns)
        self.controller.herdr.prompt_agent = lambda *a, **k: (_ for _ in ()).throw(AssertionError("no local pane may be contacted"))
        with self.controller.db.transaction() as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            values = {"documentation_job_id": "doc-1", "task_id": task_id, "attempt_id": attempt}
            required = [row for row in connection.execute("PRAGMA table_info(documentation_jobs)") if row["notnull"] and row["dflt_value"] is None and row["name"] not in values]
            for column in required:
                values[column["name"]] = 0 if str(column["type"]).upper().startswith("INT") else "x"
            connection.execute(f"INSERT INTO documentation_jobs({','.join(values)}) VALUES({','.join('?' for _ in values)})", tuple(values.values()))
        with self.assertRaisesRegex(ConductorError, "controller host only"):
            self.controller.dispatch_documentation("doc-1")


if __name__ == "__main__":
    unittest.main()
