"""D-013 / F-028: qualified dispatch, the unqualified-output trust invariant, release binding, and their operator surfaces.

This module deliberately does NOT use ``fast_fixtures.assume_qualified_dispatch()``: it exercises the real gate, the real build rule and
the real trust invariant.  The only fixed value is the controller build (``fast_fixtures.TEST_BUILD``), so records can be bound to it.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import __version__, build_identity as build_module, cli, database as database_module, model_change as mc, qualification_gate as gate
from forgecommand.controller import Controller
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, Database, read_only_connection
from forgecommand.environment_contracts import FleetManifest, QualificationEvent, QualificationRecord, payload_sha256
from forgecommand.errors import ConfigurationError
from forgecommand.fleet_lifecycle import FleetLifecycle
from forgecommand.operator_state import operator_view
from forgecommand.packets import atomic_write_json
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.runtime.omp import LEGACY_ALIASES, RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID, capability_label
from forgecommand.profiles import INVALID_CODE, EffectivePolicy, OperatingPolicyRefusal, effective_policy_for
from forgecommand.qualification_gate import (
    QualificationVerdict, QualifiedDispatchRefusal, attempt_qualification, qualification_invalidation, qualified_capability, trust_refusal,
)
from forgecommand.states import TaskState
from forgecommand.structured_agents import StructuredReview
from tests import fast_fixtures, test_environment_eligibility
from tests.agent_tool_seam import accepts_any_record
from tests.review_world import ReviewWorld
from tests import test_controller
from tests.test_environment_contracts import DIGEST, fleet_body, qualification_body
from tests.job_world import LegacyReviewRouter

BUILD = fast_fixtures.TEST_BUILD
OTHER_BUILD = "d" * 64
ENDPOINT = "local-primary"
CAPABILITY = PANE_ADAPTER_ID + ":" + ENDPOINT      # ECO-D-252: the pane runtime's neutral id; pages and terminal lines show only the endpoint
SHOWN = f"endpoint {ENDPOINT!r}"
CATALOG = b'{"data":[{"id":"example-model"}]}'      # FC-43b3: dispatch now reads the endpoint; this fixture serves the one model the Fleet qualified, so the catalog digest below is its real one
PRIMARY = {"provider": "example-provider", "model": "example-model", "build": "example-model", "resource_profile": "local-gpu",
           "catalog_digest": hashlib.sha256(json.dumps({"model_ids": ["example-model"]}, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
           "config_digest": "b" * 64, "harness_digest": "c" * 64}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def fix_build(case: unittest.TestCase, digest: str = BUILD) -> None:
    """Fix the controller build identity for one test (the real one is a digest of the source tree)."""
    build_module.controller_build.cache_clear()
    patcher = patch("forgecommand.build_identity.compute_build_digest", return_value=digest)
    patcher.start()
    case.addCleanup(patcher.stop)
    case.addCleanup(build_module.controller_build.cache_clear)


def iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


class QualifiedWorld(unittest.TestCase):
    """A controller whose primary endpoint is qualifiable (schema 1.2 identity equal to a Fleet manifest endpoint)."""

    policy_edit = None  # callable(policies_body) -> None, applied before the controller is built

    def setUp(self) -> None:
        fix_build(self)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        controller_path = self.root / "config" / "controller.json"
        body = json.loads(controller_path.read_text())
        identity = PRIMARY["provider"] + "/" + PRIMARY["model"]
        body["inference_primary_model_identity"] = identity
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == ENDPOINT:
                endpoint["model_identity"] = identity
                endpoint["catalog_digest"] = PRIMARY["catalog_digest"]
        controller_path.write_text(json.dumps(body))
        if self.policy_edit is not None:
            policies_path = self.root / "config" / "policies.json"
            policies = json.loads(policies_path.read_text())
            self.policy_edit(policies)
            policies_path.write_text(json.dumps(policies))
        self.build_controller()
        self.now = datetime.now(UTC)

    def build_controller(self) -> None:
        self.controller = Controller.from_root(self.root)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui", allow_unchecked_results=True)
        health = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        health.start()
        self.addCleanup(health.stop)
        self.controller.end_check_seams = mc.Seams(fetch=lambda *args, **kwargs: CATALOG)      # (no real server: the observation at dispatch reads this catalog)

    # The ordinary controller dispatch / result helpers, reused as written.
    dispatch = test_controller.ControllerTests.dispatch
    result_packet = test_controller.ControllerTests.result_packet

    # ------------------------------------------------------------ Fleet and qualification seeding
    def fleet_payload(self) -> dict:
        fleet = copy.deepcopy(fleet_body())
        endpoint = fleet["payload"]["endpoints"][0]
        endpoint.update(endpoint_id=ENDPOINT, capability_id="capability-one", url="http://127.0.0.1:8001", roles=["implementation"], tools=["acp"], max_output=16384, **PRIMARY)
        fleet["payload"]["activation_policy"]["required_suites"][0]["role"] = "implementation"
        fleet["payload"]["activation_policy"]["confirmation_required"] = False
        fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        return fleet

    def record(self, manifest_digest: str, *, qid: str = "qualification-one", kind: str = "QUICK", build: str | None = BUILD, result: str = "PASS",
               observed: datetime | None = None, expires: datetime | None = None, agent_tool: dict | None = None) -> QualificationRecord:
        body = copy.deepcopy(qualification_body(manifest_digest))
        payload = body["payload"]
        payload.update(qualification_id=qid, endpoint_id=ENDPOINT, roles=["implementation"], kind=kind, result=result, max_output=16384, **PRIMARY,
                       observed_at=iso(observed or self.now - timedelta(hours=1)), expires_at=iso(expires or self.now + timedelta(days=1)))
        if build is None:
            payload.pop("controller_build", None)
        else:
            payload["controller_build"] = build
        if agent_tool is not None:
            payload["agent_tool"] = dict(agent_tool)
        body["object_id"] = qid
        body["payload_sha256"] = payload_sha256(payload)
        return QualificationRecord.from_object(body)

    def activate(self, *records: dict, event_id: str = "activation-one") -> FleetManifest:
        """Append the Fleet and the records, then plan, confirm and activate it (each record is ``record()`` keyword arguments)."""
        ledger, life = self.controller.contract_ledger, self.controller.fleet_lifecycle
        manifest = ledger.append_fleet(FleetManifest.from_object(self.fleet_payload()), actor="operator-one", reason="fixture")
        self.manifest = manifest
        for index, options in enumerate(records):
            ledger.append_qualification(self.record(manifest.digest, **{"qid": f"qualification-{index + 1}", **options}), actor="operator-one", reason="fixture")
        plan = life.plan_activation(fleet_id="fleet-one", confirmation_ids=["confirm-" + event_id])
        life.record_confirmation(confirmation_id="confirm-" + event_id, confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one", plan_digest=plan["plan_digest"],
                                 deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=hashlib.sha256(json.dumps(plan["network_posture"], sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                                 expires_at=iso(self.now + timedelta(days=1)), actor="operator-one", reason="confirm")
        life.activate(event_id=event_id, plan=plan, confirmation=plan["plan_digest"], actor="operator-one", reason="activate")
        return manifest

    def activate_without_dispatch_grade(self, *records: dict, **options) -> FleetManifest:
        """FC-48f1: ``activate`` through a lifecycle whose dispatch-grade check accepts every record, for tests of the dispatch gate itself that need a Fleet to be active
        although its record is one dispatch refuses (activation can no longer produce that state through the controller's own lifecycle)."""
        controller = self.controller
        real = controller.fleet_lifecycle
        controller.fleet_lifecycle = FleetLifecycle(controller.db, controller.contract_ledger, audit=controller.db.audit, controller_version=__version__,
                                                    policy_version=controller.policy.version, dispatch_grade=accepts_any_record)
        try:
            return self.activate(*records, **options)
        finally:
            controller.fleet_lifecycle = real

    def configure_pane_transport_on_disk(self) -> None:
        """FC-48f1: a command run in this world reads the configuration from disk (ACP by default), where Fleet activation accepts only a record naming a stored agent tool.
        These worlds' records name none (the in-memory controller runs the pane transport), so the disk configuration matches; the ACP rule is covered by
        ``tests.test_fc48f1_activation_dispatch_grade``."""
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body["omp_execution"]["transport"] = "herdr-tui"
        path.write_text(json.dumps(body))

    def activate_as_build(self, build: str, *records: dict, **options) -> FleetManifest:
        """FC-48f1: ``activate`` while the controller runs ``build`` (activation accepts only records bound to the running build), then return to the test build.

        This is how a test reaches "the controller was upgraded after the Fleet was activated"."""
        build_module.controller_build.cache_clear()
        with patch("forgecommand.build_identity.compute_build_digest", return_value=build):
            try:
                return self.activate(*({"build": build, **record} for record in records), **options)
            finally:
                build_module.controller_build.cache_clear()
        # (the module-level fix_build patch is active again here and the cache refills from it)

    def revoke(self, qid: str = "qualification-1") -> None:
        row = self.controller.db.query("SELECT payload_sha256 FROM qualification_records WHERE qualification_id=?", (qid,))[0]
        payload = {"event_id": "revoke-" + qid, "event_type": "REVOKED", "actor": "operator-one", "reason": "withdrawn", "record_id": qid,
                   "record_payload_sha256": row["payload_sha256"], "occurred_at": iso(datetime.now(UTC) - timedelta(seconds=1)),
                   "successor_record_id": None, "successor_payload_sha256": None}
        event = QualificationEvent.from_object({"schema_version": "1.0", "object_id": payload["event_id"], "payload": payload, "payload_sha256": payload_sha256(payload)})
        self.controller.revoke_qualification(event, actor="operator-one", reason="withdrawn")

    # ------------------------------------------------------------ observation helpers
    def verdict(self, *, min_kind: str = "QUICK", at: datetime | None = None, role: str = "implementation", capability: str = CAPABILITY) -> QualificationVerdict:
        with self.controller.db.transaction(immediate=False) as connection:
            return qualified_capability(connection, self.controller.settings, endpoint_id=ENDPOINT, capability_id=capability, role=role,
                                        now=at or datetime.now(UTC), min_kind=min_kind, controller_build=build_module.controller_build())

    def tamper(self, trigger: str, statement: str) -> None:
        """Run ``statement`` with one immutability trigger lifted, then restore the trigger exactly (the database verifies its shape on open)."""
        with sqlite3.connect(self.controller.db.path) as connection:
            definition = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (trigger,)).fetchone()[0]
            connection.execute(f"DROP TRIGGER {trigger}")
            connection.execute(statement)
            connection.execute(definition)

    def counts(self) -> dict:
        return {table: self.controller.db.query(f"SELECT COUNT(*) c FROM {table}")[0]["c"]
                for table in ("attempts", "capability_claims", "leases", "workers", "worktrees", "attempt_qualifications")}

    def refused(self, task_id: str = "D") -> QualifiedDispatchRefusal:
        with self.assertRaises(QualifiedDispatchRefusal) as caught:
            self.dispatch(task_id)
        return caught.exception

    def row(self, attempt_id: str) -> dict | None:
        with self.controller.db.transaction(immediate=False) as connection:
            return attempt_qualification(connection, attempt_id)

    def state(self, task_id: str = "D") -> str:
        return self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"]

    def operator_item(self, subject: str) -> dict:
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            items, _truncated = operator_view(connection, settings=self.controller.settings)
        return next(item for item in items if item["subject"] == subject)

    def finish_no_change(self, receipt: dict) -> dict:
        path, packet = self.result_packet(receipt)
        atomic_write_json(path, packet)
        self.controller.ingest_result(path)
        self.controller.verify_attempt(receipt["attempt_id"])
        return self.controller.integrate_task(receipt["task_id"])


class RequiredDispatchTests(QualifiedWorld):
    def test_without_a_fleet_dispatch_is_refused_the_task_stays_ready_and_operator_state_asks_for_action(self) -> None:
        refusal = self.refused()
        self.assertEqual(("qualified_dispatch_required", "NO_ACTIVE_FLEET_EPOCH"), (refusal.code, refusal.verdict.reason_code))
        for needed in (SHOWN, "NO_ACTIVE_FLEET_EPOCH", "forgecommand qualification run --endpoint local-primary", "--activate", "Requalify on the Status page"):
            self.assertIn(needed, str(refusal))
        self.assertNotIn("QualificationRecord", str(refusal))
        self.assertEqual("READY", self.state())
        self.assertEqual({"attempts": 0, "capability_claims": 0, "leases": 0, "workers": 0, "worktrees": 0, "attempt_qualifications": 0}, self.counts())
        recorded = self.controller.db.query("SELECT details_json,reason FROM audit_events WHERE task_id='D' AND event_type='DISPATCH_DEFERRED'")
        self.assertEqual(1, len(recorded))
        details = json.loads(recorded[0]["details_json"])
        self.assertEqual("dispatch_refused", details["code"])
        self.assertIn("NO_ACTIVE_FLEET_EPOCH", details["reason"])
        self.assertIn(f"endpoint {ENDPOINT} ", details["reason"])
        self.assertIn("qualification run --endpoint local-primary --activate", details["reason"])
        self.assertLessEqual(len(details["reason"]), 300)
        item = self.operator_item("task:D")
        self.assertEqual("NEEDS_OPERATOR_ACTION", item["state"])
        self.assertIn("NO_ACTIVE_FLEET_EPOCH", item["reason"])
        # The same refusal repeated (by the serve loop, which calls dispatch_task) is recorded once, not once per cycle.
        for _ in range(2):
            with self.assertRaises(QualifiedDispatchRefusal):
                self.controller.dispatch_task("D")
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) c FROM audit_events WHERE task_id='D' AND event_type='DISPATCH_DEFERRED'")[0]["c"])
        health = self.operator_item("health:qualification")
        self.assertEqual("NEEDS_OPERATOR_ACTION", health["state"])
        self.assertIn(f"{ENDPOINT} (NO_ACTIVE_FLEET_EPOCH)", health["reason"])
        self.assertIn("qualification run --endpoint local-primary", health["next_action"]); self.assertIn("--activate", health["next_action"])

    def test_with_an_active_fleet_and_a_valid_quick_record_dispatch_proceeds_and_the_attempt_is_recorded_qualified(self) -> None:
        manifest = self.activate({"expires": self.now + timedelta(days=30)})  # D-014: inside the 7-day window the item is DEGRADED, not HEALTHY
        verdict = self.verdict()
        self.assertTrue(verdict.qualified, verdict)
        receipt = self.dispatch()
        row = self.row(receipt["attempt_id"])
        self.assertEqual("QUALIFIED", row["status"])
        record = self.controller.db.query("SELECT payload_sha256 FROM qualification_records WHERE qualification_id='qualification-1'")[0]
        self.assertEqual(("qualification-1", record["payload_sha256"], "QUICK", "fleet-one", manifest.digest, "activation-one", BUILD, 1, CAPABILITY),
                         (row["qualification_id"], row["qualification_digest"], row["kind"], row["fleet_id"], row["manifest_digest"], row["activation_event_id"],
                          row["controller_build"], row["policy_required"], row["capability_id"]))
        self.assertEqual("QUALIFIED", row["reason_code"])
        self.assertEqual("HEALTHY", self.operator_item("health:qualification")["state"])

    def test_an_attempt_created_earlier_is_gated_again_before_it_is_claimed(self) -> None:
        self.activate({})
        self.controller.add_task(task_id="D", repository_id="example/forgecommand", objective="edit", risk_class="LOW")
        self.controller.refresh_ready()
        self.controller.create_attempt("D")
        self.assertEqual("CREATED", self.controller.db.query("SELECT status FROM attempts")[0]["status"])
        self.revoke()
        with self.assertRaises(QualifiedDispatchRefusal) as caught:
            self.controller.dispatch_task("D")
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", caught.exception.verdict.reason_code)
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) c FROM capability_claims")[0]["c"])
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) c FROM leases")[0]["c"])
        self.assertEqual("CREATED", self.controller.db.query("SELECT status FROM attempts")[0]["status"])

    def test_trace_shows_the_attempt_qualification_row_and_attempts_without_one(self) -> None:
        from forgecommand.trace import trace_task
        self.activate({})
        receipt = self.dispatch()
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            shown = trace_task(connection, "D")
        self.assertEqual([receipt["attempt_id"]], [item["attempt_id"] for item in shown["attempt_qualifications"]])
        self.assertEqual(("QUALIFIED", "QUICK", BUILD), tuple(shown["attempt_qualifications"][0][key] for key in ("status", "kind", "controller_build")))
        self.assertEqual([], shown["attempts_without_qualification_record"])

    def test_the_refusal_names_the_guided_requalify_command_not_a_hand_written_record(self) -> None:
        verdict = QualificationVerdict(False, "NO_FRESH_EXACT_QUALIFICATION")
        refusal = gate.QualifiedDispatchRefusal("omp-acp:model-a", verdict, next_command="forgecommand qualification run --endpoint model-a --activate")
        self.assertIn("--endpoint model-a --activate", refusal.short_reason())
        for text in (str(refusal), refusal.short_reason()):
            self.assertIn("qualification run", text)
            self.assertIn("--activate", text)
            for old in ("QualificationRecord", "qualification record", "build-identity", "plan-activate"):
                self.assertNotIn(old, text)
        self.assertLessEqual(len(refusal.short_reason()), 300)
        generic = str(gate.QualifiedDispatchRefusal("omp-acp:model-a", verdict))
        self.assertIn("forgecommand qualification run --activate, adding the model server's endpoint id (--endpoint), your name (--actor) and the reason (--reason)", generic)

    def test_a_changed_model_server_names_model_change_not_the_status_button(self) -> None:
        verdict = QualificationVerdict(False, "RUNTIME_IDENTITY_MISMATCH")
        refusal = gate.QualifiedDispatchRefusal("omp-acp:model-a", verdict, next_command="forgecommand model change --endpoint model-a")
        self.assertIn("record the change and requalify it with: forgecommand model change --endpoint model-a", str(refusal))
        self.assertIn("no Requalify button", str(refusal))
        self.assertIn("forgecommand model change --endpoint model-a", refusal.short_reason())
        self.assertNotIn("qualification run", refusal.short_reason())

    def test_a_remote_capability_names_its_endpoint_without_the_machine(self) -> None:
        self.assertEqual("model-a", gate.capability_endpoint("omp-acp:model-a@machine-1"))
        self.assertEqual("model-a", gate.capability_endpoint("omp-acp:model-a"))
        self.assertEqual("", gate.capability_endpoint("no-endpoint"))
        refusal = gate.QualifiedDispatchRefusal("omp-acp:model-a@machine-1", QualificationVerdict(False, "NO_FRESH_EXACT_QUALIFICATION"))
        self.assertIn("qualification run --endpoint model-a --activate", refusal.short_reason())

    def test_a_kind_below_the_policy_minimum_is_refused(self) -> None:
        self.activate({"kind": "QUICK"})
        self.assertTrue(self.verdict(min_kind="QUICK").qualified)
        verdict = self.verdict(min_kind="STANDARD")
        self.assertEqual((False, "QUALIFICATION_KIND_BELOW_MINIMUM"), (verdict.qualified, verdict.reason_code))
        self.assertEqual("QUICK", self.verdict(min_kind="QUICK").kind)

    def test_a_record_without_the_running_build_or_with_another_is_stale(self) -> None:
        self.activate_without_dispatch_grade({"build": None})
        self.assertEqual("QUALIFICATION_CONTROLLER_BUILD_MISMATCH", self.verdict().reason_code)
        self.assertEqual("QUALIFICATION_CONTROLLER_BUILD_MISMATCH", self.refused().verdict.reason_code)

    def test_a_release_change_makes_a_bound_record_stale(self) -> None:
        self.activate({})
        self.assertTrue(self.verdict().qualified)
        with patch("forgecommand.build_identity.compute_build_digest", return_value=OTHER_BUILD):
            build_module.controller_build.cache_clear()
            self.assertEqual("QUALIFICATION_CONTROLLER_BUILD_MISMATCH", self.verdict().reason_code)
            self.assertEqual("QUALIFICATION_CONTROLLER_BUILD_MISMATCH", self.refused().verdict.reason_code)
            self.assertEqual("READY", self.state())
        build_module.controller_build.cache_clear()
        self.assertTrue(self.verdict().qualified)

    def test_expired_revoked_and_later_fail_records_do_not_qualify(self) -> None:
        self.activate({})
        self.assertTrue(self.verdict().qualified)
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.verdict(at=self.now + timedelta(days=2)).reason_code, "expired")
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.verdict(at=self.now - timedelta(days=2)).reason_code, "not yet observed")
        # A later FAIL for the same capability, roles and suite overtakes the older PASS even without a supersession link.
        ledger = self.controller.contract_ledger
        ledger.append_qualification(self.record(self.manifest.digest, qid="qualification-fail", result="FAIL", observed=self.now - timedelta(minutes=1)), actor="operator-one", reason="later failure")
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.verdict().reason_code, "later FAIL")
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.refused().verdict.reason_code)

    def test_a_revoked_record_does_not_qualify(self) -> None:
        self.activate({})
        self.revoke()
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.verdict().reason_code)
        self.refused()
        self.assertEqual("READY", self.state())

    def test_an_unconfigured_endpoint_unknown_role_and_corrupt_epoch_are_not_qualified(self) -> None:
        self.activate({})
        with self.controller.db.transaction(immediate=False) as connection:
            absent = qualified_capability(connection, self.controller.settings, endpoint_id="nowhere", capability_id="x", role="implementation", now=self.now, controller_build=BUILD)
            legacy = qualified_capability(connection, self.controller.settings, endpoint_id="local-large", capability_id="x", role="implementation", now=self.now, controller_build=BUILD)
        self.assertEqual("CAPABILITY_ENDPOINT_UNCONFIGURED", absent.reason_code)
        self.assertEqual("CONFIGURED_ENDPOINT_NOT_IN_FLEET", legacy.reason_code)
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.verdict(role="review").reason_code)
        self.tamper("fleet_activation_events_immutable_update", "UPDATE fleet_activation_events SET payload_json='{}'")
        self.assertEqual("FLEET_MANIFEST_MISMATCH", self.verdict().reason_code)

    def test_a_changed_runtime_identity_does_not_qualify(self) -> None:
        self.activate({})
        endpoint = self.controller.settings.endpoint(ENDPOINT)
        self.controller.settings = replace(self.controller.settings, inference_endpoints=tuple(
            replace(item, build="another-build") if item.endpoint_id == ENDPOINT else item for item in self.controller.settings.inference_endpoints))
        self.assertEqual(("RUNTIME_IDENTITY_MISMATCH", False), (self.verdict().reason_code, self.verdict().qualified))
        self.assertEqual(PRIMARY["build"], endpoint.build)


TOOL_A = {"adapter_id": RUNTIME_ADAPTER_ID, "version": "agent-tool 1.0.0", "sha256": "a1" * 32}
TOOL_B = {"adapter_id": RUNTIME_ADAPTER_ID, "version": "agent-tool 2.0.0", "sha256": "b2" * 32}
ACP_CAPABILITY = RUNTIME_ADAPTER_ID + ":" + ENDPOINT


class AgentToolGateTests(QualifiedWorld):
    """FC-48a: the gate reads the agent program a record names; ACP capabilities need it, and a FAIL of one program does not outrank another's PASS."""

    def test_an_acp_capability_is_refused_for_a_record_that_names_no_agent_tool_and_the_reason_says_to_requalify(self) -> None:
        self.activate({})
        verdict = self.verdict(capability=ACP_CAPABILITY)
        self.assertFalse(verdict.qualified)
        self.assertEqual("AGENT_TOOL_UNRECORDED", verdict.reason_code)
        self.assertIn("does not record which agent program", gate.explain(verdict.reason_code))
        self.assertIn("requalify", gate.explain(verdict.reason_code))
        self.assertIn("requalify", gate.next_step(verdict.reason_code))

    def test_an_acp_capability_qualifies_on_a_record_that_names_its_tool_and_the_verdict_carries_it(self) -> None:
        self.activate_without_dispatch_grade({"agent_tool": TOOL_A})
        verdict = self.verdict(capability=ACP_CAPABILITY)
        self.assertTrue(verdict.qualified, verdict.reason_code)
        self.assertEqual(TOOL_A, verdict.agent_tool)
        with self.controller.db.transaction(immediate=False) as connection:
            fleet, _ = gate.load_active_fleet(connection)
            record, why = gate.exact_qualification(connection, fleet, fleet.endpoints[ENDPOINT], role="implementation", now=datetime.now(UTC), min_kind="QUICK",
                                                   controller_build=build_module.controller_build(), runtime_adapter=RUNTIME_ADAPTER_ID)
        self.assertEqual("QUALIFIED", why)
        self.assertEqual(TOOL_A, gate.record_agent_tool(record))

    def test_a_record_that_names_a_tool_for_another_adapter_than_the_capabilitys_is_refused(self) -> None:
        self.activate_without_dispatch_grade({"agent_tool": TOOL_A})
        verdict = self.verdict(capability=LEGACY_ALIASES[0] + ":" + ENDPOINT)   # an older record's spelling of the pane runtime
        self.assertEqual("AGENT_TOOL_ADAPTER_MISMATCH", verdict.reason_code)
        self.assertFalse(verdict.qualified)
        self.assertIn("different runtime adapter", gate.explain(verdict.reason_code))

    def test_a_capability_of_another_runtime_is_judged_as_before_with_or_without_a_tool_free_record(self) -> None:
        self.activate({})
        verdict = self.verdict()        # CAPABILITY is the pane runtime's: no tool is required of it
        self.assertTrue(verdict.qualified, verdict.reason_code)
        self.assertIsNone(verdict.agent_tool)

    def test_a_fail_of_another_tool_leaves_this_tools_pass_usable_but_a_fail_naming_no_tool_overtakes_it(self) -> None:
        self.activate_without_dispatch_grade({"agent_tool": TOOL_A})
        self.assertTrue(self.verdict(capability=ACP_CAPABILITY).qualified)
        ledger = self.controller.contract_ledger
        ledger.append_qualification(self.record(self.manifest.digest, qid="qualification-fail-b", result="FAIL", observed=self.now - timedelta(minutes=2), agent_tool=TOOL_B),
                                    actor="operator-one", reason="candidate B failed")
        self.assertTrue(self.verdict(capability=ACP_CAPABILITY).qualified, "a FAIL of tool B does not overtake tool A's PASS")
        ledger.append_qualification(self.record(self.manifest.digest, qid="qualification-fail-a", result="FAIL", observed=self.now - timedelta(minutes=1), agent_tool=TOOL_A),
                                    actor="operator-one", reason="tool A failed")
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.verdict(capability=ACP_CAPABILITY).reason_code, "a FAIL of tool A overtakes tool A's PASS")

    def test_a_fail_naming_no_tool_overtakes_a_pass_that_names_one(self) -> None:
        self.activate_without_dispatch_grade({"agent_tool": TOOL_A})
        self.controller.contract_ledger.append_qualification(self.record(self.manifest.digest, qid="qualification-fail", result="FAIL", observed=self.now - timedelta(minutes=1)),
                                                             actor="operator-one", reason="failure without a tool")
        self.assertEqual("NO_FRESH_EXACT_QUALIFICATION", self.verdict(capability=ACP_CAPABILITY).reason_code)
        with self.controller.db.transaction(immediate=False) as connection:
            row = connection.execute("SELECT payload_sha256 FROM qualification_records WHERE qualification_id='qualification-1'").fetchone()
            self.assertEqual("QUALIFICATION_OVERTAKEN_BY_FAIL", qualification_invalidation(connection, "qualification-1", row["payload_sha256"], now=datetime.now(UTC)))

    def test_the_trust_invariant_keeps_a_pass_when_only_another_tools_fail_arrives(self) -> None:
        self.activate_without_dispatch_grade({"agent_tool": TOOL_A})
        self.controller.contract_ledger.append_qualification(self.record(self.manifest.digest, qid="qualification-fail-b", result="FAIL", observed=self.now - timedelta(minutes=1), agent_tool=TOOL_B),
                                                             actor="operator-one", reason="candidate B failed")
        with self.controller.db.transaction(immediate=False) as connection:
            row = connection.execute("SELECT payload_sha256 FROM qualification_records WHERE qualification_id='qualification-1'").fetchone()
            self.assertIsNone(qualification_invalidation(connection, "qualification-1", row["payload_sha256"], now=datetime.now(UTC)))


class MinimumKindDispatchTests(QualifiedWorld):
    @staticmethod
    def policy_edit(policies: dict) -> None:
        for profile in policies["profiles"].values():
            profile["min_qualification_kind"] = "STANDARD"

    def test_a_quick_record_does_not_satisfy_a_standard_minimum_at_dispatch(self) -> None:
        self.activate({"kind": "QUICK"})
        refusal = self.refused()
        self.assertEqual("QUALIFICATION_KIND_BELOW_MINIMUM", refusal.verdict.reason_code)
        self.assertIn("QUALIFICATION_KIND_BELOW_MINIMUM", str(refusal))
        self.assertIn("built-in suite produces QUICK qualifications only", str(refusal))
        self.assertIn("forgecommand policy set profile-option", str(refusal))
        self.assertIn("--min-qualification-kind QUICK", str(refusal))
        self.assertNotIn("QualificationRecord", str(refusal))
        self.assertEqual("READY", self.state())
        self.assertEqual(0, self.counts()["attempts"])


class RelaxedDispatchTests(QualifiedWorld):
    """The profile relaxes ``require_qualified_dispatch``; the trust invariant still holds."""

    @staticmethod
    def policy_edit(policies: dict) -> None:
        for profile in policies["profiles"].values():
            profile["require_qualified_dispatch"] = False

    def test_without_a_fleet_dispatch_proceeds_but_the_attempt_is_recorded_unqualified(self) -> None:
        receipt = self.dispatch()
        row = self.row(receipt["attempt_id"])
        self.assertEqual(("UNQUALIFIED", "NO_ACTIVE_FLEET_EPOCH", 0, None, None), (row["status"], row["reason_code"], row["policy_required"], row["qualification_id"], row["kind"]))
        self.assertEqual(BUILD, row["controller_build"])
        self.assertEqual("DEGRADED", self.operator_item("health:qualification")["state"])
        self.assertIn("not gated", self.operator_item("health:qualification")["reason"])

    def test_a_no_change_result_is_not_auto_accepted_and_is_routed_to_a_human_with_the_reason_recorded(self) -> None:
        receipt = self.dispatch()
        result = self.finish_no_change(receipt)
        self.assertEqual("VERIFIED_NO_CHANGE", result["outcome"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())
        job = self.controller.db.query("SELECT verification_json FROM integration_jobs WHERE task_id='D'")[0]
        self.assertEqual("NO_ACTIVE_FLEET_EPOCH", json.loads(job["verification_json"])["unqualified_capability"])
        self.assertTrue(json.loads(job["verification_json"])["human_gate"]["required"])
        audit = self.controller.db.query("SELECT reason FROM audit_events WHERE task_id='D' AND event_type='INTEGRATION_SIMULATED'")[0]["reason"]
        self.assertIn("unqualified_capability", audit)
        self.assertEqual("unqualified_capability:NO_ACTIVE_FLEET_EPOCH", self.controller._attempt_trust_refusal(receipt["attempt_id"]))

    def test_a_pre_schema_42_attempt_without_a_row_is_human_gated(self) -> None:
        receipt = self.dispatch()
        self.tamper("attempt_qualifications_immutable_delete", "DELETE FROM attempt_qualifications")  # exactly an attempt created before schema 42
        self.assertIsNone(self.row(receipt["attempt_id"]))
        self.assertEqual("unqualified_capability:LEGACY_ATTEMPT_NO_QUALIFICATION_RECORD", self.controller._attempt_trust_refusal(receipt["attempt_id"]))
        self.assertEqual("VERIFIED_NO_CHANGE", self.finish_no_change(receipt)["outcome"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())

    def test_with_a_qualified_capability_a_no_change_result_is_accepted_as_before(self) -> None:
        self.activate({})
        receipt = self.dispatch()
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])      # FC-43c1: dispatch writes a PENDING end check; nothing settles it until the end-check slice, so the test does
        self.assertEqual("QUALIFIED", self.row(receipt["attempt_id"])["status"])
        self.assertIsNone(self.controller._attempt_trust_refusal(receipt["attempt_id"]))
        self.finish_no_change(receipt)
        self.assertEqual("ACCEPTED", self.state())

    def test_qualified_at_dispatch_but_revoked_before_review_is_human_gated(self) -> None:
        self.activate({})
        receipt = self.dispatch()
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])      # FC-43c1: dispatch writes a PENDING end check; nothing settles it until the end-check slice, so the test does
        self.revoke()
        self.assertEqual("unqualified_capability:QUALIFICATION_REVOKED", self.controller._attempt_trust_refusal(receipt["attempt_id"]))
        self.finish_no_change(receipt)
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state())

    def test_qualified_at_dispatch_but_overtaken_by_a_later_fail_is_human_gated(self) -> None:
        self.activate({})
        receipt = self.dispatch()
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])      # FC-43c1: dispatch writes a PENDING end check; nothing settles it until the end-check slice, so the test does
        self.controller.contract_ledger.append_qualification(
            self.record(self.manifest.digest, qid="qualification-fail", result="FAIL", observed=datetime.now(UTC) - timedelta(seconds=1)), actor="operator-one", reason="failure")
        self.assertEqual("unqualified_capability:QUALIFICATION_OVERTAKEN_BY_FAIL", self.controller._attempt_trust_refusal(receipt["attempt_id"]))

    def test_expiry_after_dispatch_does_not_invalidate_the_output(self) -> None:
        self.activate({})
        receipt = self.dispatch()
        fast_fixtures.settle_end_check(self.controller.db, receipt["attempt_id"])      # FC-43c1: dispatch writes a PENDING end check; nothing settles it until the end-check slice, so the test does
        later = datetime.now(UTC) + timedelta(days=30)
        with self.controller.db.transaction(immediate=False) as connection:
            self.assertIsNone(trust_refusal(connection, receipt["attempt_id"], now=later))
            self.assertFalse(qualified_capability(connection, self.controller.settings, endpoint_id=ENDPOINT, capability_id=CAPABILITY, role="implementation",
                                                  now=later, controller_build=BUILD).qualified, "but a NEW dispatch at that time is not qualified")

    def test_a_routine_pass_supersession_does_not_invalidate_but_an_unreadable_record_does(self) -> None:
        self.activate({})
        receipt = self.dispatch()
        row = self.row(receipt["attempt_id"])
        with self.controller.db.transaction(immediate=False) as connection:
            self.assertIsNone(qualification_invalidation(connection, row["qualification_id"], row["qualification_digest"]))
            self.assertEqual("QUALIFICATION_RECORD_MISSING", qualification_invalidation(connection, "qualification-missing", "0" * 64))


class PolicyTests(unittest.TestCase):
    def layers(self, repository: dict, operating: dict | None = None) -> EffectivePolicy:
        body = {"profiles": {"p": {**repository, **({"operating_profile": "o-v1"} if operating is not None else {})}}}
        if operating is not None:
            body["operating_profiles"] = {"o-v1": {"schema_version": "1.0", "profile_id": "o-v1", "version": "1", **operating}}
        return effective_policy_for(body, "p")

    def test_the_flag_is_or_composed_and_absent_means_false(self) -> None:
        self.assertEqual((False, "QUICK"), self.layers({}).qualification_requirement())
        self.assertEqual((True, "QUICK"), self.layers({"require_qualified_dispatch": True}).qualification_requirement())
        self.assertEqual((True, "QUICK"), self.layers({}, {"requirements": {"require_qualified_dispatch": True}}).qualification_requirement())
        self.assertEqual((True, "QUICK"), self.layers({"require_qualified_dispatch": True}, {"requirements": {"require_qualified_dispatch": False}}).qualification_requirement())

    def test_the_minimum_kind_is_the_strictest_across_layers_and_defaults_to_quick(self) -> None:
        self.assertEqual("QUICK", self.layers({}).min_qualification_kind)
        self.assertEqual("STANDARD", self.layers({"min_qualification_kind": "STANDARD"}).min_qualification_kind)
        self.assertEqual("EXTENDED", self.layers({"min_qualification_kind": "STANDARD"}, {"min_qualification_kind": "EXTENDED"}).min_qualification_kind)
        self.assertEqual("EXTENDED", self.layers({"min_qualification_kind": "EXTENDED"}, {"min_qualification_kind": "QUICK"}).min_qualification_kind)
        self.assertIn("min_qualification_kind", {item["rule"] for item in self.layers({"min_qualification_kind": "STANDARD"}).explain()})

    def test_an_invalid_kind_is_refused_at_policy_load(self) -> None:
        for repository, operating in (({"min_qualification_kind": "FULL"}, None), ({"min_qualification_kind": "quick"}, None), ({"min_qualification_kind": 3}, None),
                                      ({}, {"min_qualification_kind": "FULL"})):
            with self.subTest(repository=repository, operating=operating), self.assertRaises(OperatingPolicyRefusal) as caught:
                self.layers(repository, operating)
            self.assertEqual(INVALID_CODE, caught.exception.code)

    def test_every_shipped_profile_requires_qualified_dispatch(self) -> None:
        shipped = json.loads((Path(__file__).resolve().parents[1] / "config" / "policies.json").read_text())
        self.assertTrue(shipped["profiles"])
        for name, profile in shipped["profiles"].items():
            with self.subTest(name):
                self.assertIs(True, profile["require_qualified_dispatch"])
                self.assertEqual((True, "QUICK"), effective_policy_for(shipped, name).qualification_requirement())

    def test_a_policy_recorded_before_the_flag_existed_still_reads_back_as_not_required(self) -> None:
        payload = self.layers({"controller_can_push": True}).to_payload()
        old = copy.deepcopy(payload)
        del old["policy"]["flags"]["require_qualified_dispatch"]
        rebuilt = EffectivePolicy.from_payload(old)
        self.assertEqual((False, "QUICK"), rebuilt.qualification_requirement())
        self.assertNotIn("min_qualification_kind", payload["policy"], "the default kind is not part of the recorded payload, so older digests are stable")
        stronger = self.layers({"min_qualification_kind": "EXTENDED"})
        self.assertEqual("EXTENDED", EffectivePolicy.from_payload(stronger.to_payload()).min_qualification_kind)
        bad = copy.deepcopy(stronger.to_payload()); bad["policy"]["min_qualification_kind"] = "FULL"
        with self.assertRaises(OperatingPolicyRefusal):
            EffectivePolicy.from_payload(bad)


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "db.sqlite3"
        Database(self.path).migrate()

    def test_schema_42_is_registered_and_the_script_is_pinned(self) -> None:
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 42)
        script = Path(database_module.__file__).parent / "migrations" / "042_attempt_qualifications.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), MIGRATION_DIGESTS[42])
        self.assertTrue(database_module.MIGRATION_STEPS[42].atomic and database_module.MIGRATION_STEPS[42].verifiers)
        self.assertIn("legacy attempt", script.read_text(encoding="utf-8"))
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            columns = [row[1] for row in connection.execute("PRAGMA table_info(attempt_qualifications)")]
        self.assertEqual(["attempt_id", "capability_id", "status", "reason_code", "qualification_id", "qualification_digest", "kind", "fleet_id",
                          "manifest_digest", "activation_event_id", "controller_build", "policy_required", "recorded_at"], columns)

    def test_rows_are_append_only_and_checked(self) -> None:
        world_attempt = "attempt-1"
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("INSERT INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES('p','1.0','1','{}','now')")
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,credential_profile,policy_profile,created_at,updated_at) VALUES('r','1.0','github','o','https://example.invalid/r','https://example.invalid/r','/tmp/r','main','private','none','p','now','now')")
            connection.execute("INSERT INTO tasks(task_id,repository_id,objective,risk_class,state,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,priority,current_attempt,created_at,updated_at) VALUES('t','r','o','LOW','READY','none','[]','[]',3,50,0,'now','now')")
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                               (world_attempt, "t", 1, "d", "a" * 40, "/tmp/x", "{}", "v", "p", "1.0", "CREATED"))
            insert = "INSERT INTO attempt_qualifications(attempt_id,capability_id,status,reason_code,controller_build,policy_required,recorded_at) VALUES(?,?,?,?,?,?,?)"
            connection.execute(insert, (world_attempt, "cap", "UNQUALIFIED", "NO_ACTIVE_FLEET_EPOCH", BUILD, 1, "now"))
            for statement in ("UPDATE attempt_qualifications SET status='QUALIFIED'", "DELETE FROM attempt_qualifications"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"):
                    connection.execute(statement)
            with self.assertRaises(sqlite3.IntegrityError):  # one row per attempt
                connection.execute(insert, (world_attempt, "cap", "UNQUALIFIED", "X", BUILD, 1, "now"))
            for bad in (("attempt-x", "cap", "UNQUALIFIED", "X", BUILD, 1, "now"), (world_attempt, "cap", "MAYBE", "X", BUILD, 1, "now"),
                        (world_attempt, "cap", "UNQUALIFIED", "X", "short", 1, "now"), (world_attempt, "cap", "UNQUALIFIED", "X", BUILD, 2, "now"),
                        (world_attempt, "cap", "QUALIFIED", "QUALIFIED", BUILD, 1, "now")):  # QUALIFIED without ids
                with self.subTest(bad), self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(insert, bad)

    def test_the_verifier_rejects_a_table_with_a_missing_trigger(self) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute("DROP TRIGGER attempt_qualifications_immutable_update")
            with self.assertRaisesRegex(ConfigurationError, "schema-42"):
                Database._verify_attempt_qualifications_shape(connection)


class BuildIdentityTests(unittest.TestCase):
    def test_the_build_digest_is_deterministic_and_covers_the_package_files(self) -> None:
        build_module.controller_build.cache_clear()
        self.addCleanup(build_module.controller_build.cache_clear)
        first = build_module.compute_build_digest()
        self.assertEqual(first, build_module.compute_build_digest())
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        self.assertEqual(build_module.controller_build(), build_module.controller_build())
        root = Path(build_module.__file__).resolve().parent
        expected = hashlib.sha256()
        for path in sorted((item for item in root.rglob("*") if item.is_file() and item.suffix in (".py", ".sql", ".json", ".in") and "__pycache__" not in item.parts),
                           key=lambda item: item.relative_to(root).as_posix()):
            expected.update(f"{path.relative_to(root).as_posix()}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
        self.assertEqual(expected.hexdigest(), first)

    def test_the_cli_prints_the_identity_read_only_without_a_root_or_database(self) -> None:
        with tempfile.TemporaryDirectory() as empty, redirect_stdout(io.StringIO()) as out:
            code = cli.main(["--root", empty, "qualification", "build-identity"])
            self.assertEqual([], list(Path(empty).iterdir()), "nothing was created")
        self.assertEqual(0, code)
        printed = json.loads(out.getvalue())
        self.assertEqual({"controller_build", "version", "release_id", "source_commit", "distributions", "python", "sqlite"}, set(printed))
        self.assertEqual((build_module.controller_build(), __version__), (printed["controller_build"], printed["version"]))
        self.assertEqual("qualification build-identity", cli._inspection_name(cli.build_parser().parse_args(["qualification", "build-identity"])))

    def test_a_record_may_carry_the_build_alone_or_with_the_assistant_extension_and_must_validate_it(self) -> None:
        body = copy.deepcopy(qualification_body())
        self.assertEqual(build_module.controller_build(), QualificationRecord.from_object(body).envelope.payload["controller_build"])
        del body["payload"]["controller_build"]; body["payload_sha256"] = payload_sha256(body["payload"])
        self.assertNotIn("controller_build", QualificationRecord.from_object(body).envelope.payload)
        for bad in ("short", "G" * 64, 7, None):
            broken = copy.deepcopy(body); broken["payload"]["controller_build"] = bad; broken["payload_sha256"] = payload_sha256(broken["payload"])
            with self.subTest(bad), self.assertRaises(ConfigurationError):
                QualificationRecord.from_object(broken)


class UnqualifiedReviewTests(ReviewWorld):
    """The review pipeline never reviews, or trusts, output from a capability without a valid qualification (real trust rule, flag relaxed)."""

    def setUp(self) -> None:
        fix_build(self)
        relaxed = patch("forgecommand.profiles.EffectivePolicy.qualification_requirement", lambda policy: (False, policy.min_qualification_kind))
        relaxed.start()
        self.addCleanup(relaxed.stop)
        super().setUp()

    def router(self) -> Mock:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview("PASS", "bounded review", (), ()), "CODEX", "gpt-5.6-sol")
        self.controller.review_router = router
        return router

    def test_model_review_is_skipped_and_the_work_goes_to_a_human_with_the_unqualified_reason(self) -> None:
        self.set_policy([self.rule("cross", "CROSS_MODEL")])
        receipt = self.candidate_attempt()
        self.assertEqual("UNQUALIFIED", self.db.query("SELECT status FROM attempt_qualifications WHERE attempt_id=?", (receipt["attempt_id"],))[0]["status"])
        router = self.router()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        self.assertIn("unqualified_capability:", outcome["reason"])
        router.legacy.assert_not_called()
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ESCALATE", 1, None, None), (decision["decision"], decision["human_gated"], decision["reviewer_provider"], decision["reviewer_session_id"]))
        self.assertIn("unqualified_capability:", decision["findings_json"])
        self.assertIn("no model reviewed this work", decision["findings_json"])

    def test_the_no_model_shortcuts_are_skipped_too(self) -> None:
        self.set_policy([self.rule("det", "DETERMINISTIC_ONLY")])
        receipt = self.candidate_attempt()
        self.set_checks(receipt["attempt_id"], True)
        router = self.router()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        self.assertIn("unqualified_capability:", outcome["reason"])
        router.legacy.assert_not_called()
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ESCALATE", 1, 1), (decision["decision"], decision["escalated"], decision["human_gated"]))


class PlannedDispatchTests(ReviewWorld):
    """A plan-owned task never selects an unqualified capability; with none left the dispatch is refused and the exclusion is recorded."""

    def setUp(self) -> None:
        fix_build(self)
        super().setUp()

    def test_an_unqualified_capability_is_excluded_with_a_recorded_reason_and_the_task_stays_ready(self) -> None:
        with self.assertRaises(QualifiedDispatchRefusal) as caught:
            self.controller_tests.dispatch_run_owned(task_id="planned-task")
        self.assertEqual("qualified_dispatch_required", caught.exception.code)
        self.assertIn(capability_label(caught.exception.capability_id), str(caught.exception))
        self.assertEqual(0, self.db.query("SELECT COUNT(*) c FROM attempts")[0]["c"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) c FROM capability_claims")[0]["c"])
        task_id = self.db.query("SELECT task_id FROM tasks")[0]["task_id"]
        self.assertEqual("READY", self.task_state(task_id))
        excluded = self.db.query("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='DISPATCH_CAPABILITY_EXCLUDED_UNQUALIFIED'", (task_id,))
        self.assertEqual(1, len(excluded))
        details = json.loads(excluded[0]["details_json"])
        self.assertIn(caught.exception.capability_id, details["excluded"])
        self.assertIsNone(details["selected"])
        deferred = self.db.query("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='DISPATCH_DEFERRED'", (task_id,))
        self.assertEqual(1, len(deferred))
        self.assertIn(caught.exception.verdict.reason_code, json.loads(deferred[0]["details_json"])["reason"])


class EnvironmentBuildRuleTests(unittest.TestCase):
    """The EnvironmentSpec eligibility decision applies the same build and kind rules."""

    def setUp(self) -> None:
        fix_build(self)
        self.base = test_environment_eligibility.EnvironmentEligibilityIntegrationTests("test_exact_selection_is_non_launching_and_health_changes_block")
        self.base.setUp()
        self.addCleanup(self.base.tearDown)

    def test_a_record_bound_to_another_build_blocks_selection_and_a_rebound_one_clears_it(self) -> None:
        service, execution, node_id, now, ledger, life = self.base._activated_fixture()
        self.assertEqual("AVAILABLE", service.evaluate(execution, node_id, now=now)["availability"])
        with patch("forgecommand.build_identity.compute_build_digest", return_value=OTHER_BUILD):
            build_module.controller_build.cache_clear()
            blocked = service.evaluate(execution, node_id, now=now)
        build_module.controller_build.cache_clear()
        self.assertEqual("BLOCKED", blocked["availability"])
        self.assertIn("QUALIFICATION_CONTROLLER_BUILD_MISMATCH", blocked["reason_codes"])
        self.assertEqual("AVAILABLE", service.evaluate(execution, node_id, now=now)["availability"])

    def test_a_policy_minimum_kind_above_the_record_blocks_selection(self) -> None:
        service, execution, node_id, now, ledger, life = self.base._activated_fixture()
        with self.base.database.transaction() as connection:
            repository = connection.execute("SELECT policy_profile FROM repositories").fetchone()["policy_profile"]
        policies = {"schema_version": "1.0", "version": "1", "profiles": {repository: {"min_qualification_kind": "STANDARD"}}}
        service.policy_body = {**service.policy_body, **policies}
        blocked = service.evaluate(execution, node_id, now=now)
        self.assertEqual(("BLOCKED", ["QUALIFICATION_KIND_BELOW_MINIMUM"]), (blocked["availability"], blocked["reason_codes"]))


class EnvironmentPathTests(unittest.TestCase):
    """The EnvironmentSpec eligibility path applies the same build and kind rules through the same helpers."""

    def test_both_paths_use_the_shared_rule(self) -> None:
        from forgecommand import environment_eligibility as eligibility
        self.assertIs(gate.record_usable_on_connection, eligibility._record_usable_on_connection)
        self.assertIs(gate.record_from_connection, eligibility._record_from_connection)
        self.assertIs(gate.exact_qualification, eligibility.exact_qualification)
        self.assertIs(gate.endpoint_identity_matches, eligibility.endpoint_identity_matches)
        self.assertIs(gate.load_active_fleet, eligibility.load_active_fleet)


if __name__ == "__main__":
    unittest.main()
