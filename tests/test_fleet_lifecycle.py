import copy
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from forgecommand import __version__
from forgecommand.contract_ledger import ContractLedger
from forgecommand.contracts import TaskBrief
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.environment_contracts import (
    FleetManifest, QualificationEvent, QualificationRecord, payload_sha256,
    qualification_availability,
)
from forgecommand.errors import ConfigurationError
from tests.agent_tool_seam import accepts_any_record
from forgecommand.fleet_lifecycle import FleetLifecycle, _digest
from tests.test_environment_contracts import fleet_body, qualification_body
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FleetLifecycleTests(unittest.TestCase):
    now = datetime(2026, 9, 24, 13, tzinfo=UTC)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "fleet.sqlite3")
        self.db.migrate()
        self.ledger = ContractLedger(self.db, audit=self.db.audit, controller_version=__version__, policy_version="test")
        self.life = FleetLifecycle(self.db, self.ledger, audit=self.db.audit, controller_version=__version__, policy_version="test", clock=lambda: self.now, dispatch_grade=accepts_any_record)
        self.manifest = self.ledger.append_fleet(FleetManifest.from_object(fleet_body()), actor="tester", reason="import")
        self.ledger.append_qualification(QualificationRecord.from_object(qualification_body()), actor="operator-one", reason="record")
        # Overrides derive only from this persisted controller plan-node; the
        # test never grants a caller-supplied capability requirement.
        with self.db.transaction() as connection:
            brief = TaskBrief.legacy(task_id="task-one", repository_id="repo-one", objective="test", write_scope=["src/**"], checks=["python3 -m unittest"], created_at="2026-09-24T12:00:00+00:00", submitter_identity="tester")
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?,?,?)", ("policy-one", "1.0", "test", "{}", "now"))
            connection.execute("""INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", ("repo-one","1.0","github","owner","none","none",self.temp.name,"main","private","none","none","policy-one","change_request","[]","now","now"))
            connection.execute("INSERT INTO task_briefs VALUES(?,?,?,?,?,?,?)", (brief.brief_id,brief.schema_version,"repo-one",brief.canonical_bytes().decode("utf-8"),brief.digest,"tester","now"))
            connection.execute("INSERT INTO repository_contexts VALUES(?,?,?,?,?,?,?,?,?)", ("context-one","1.0","repo-one","a" * 40,"context-digest","{}","now","2999-01-01T00:00:00+00:00",1))
            connection.execute("INSERT INTO objective_plans(plan_id,schema_version,brief_id,brief_digest,repository_id,context_id,context_digest,planner_identity,status,created_at,plan_spec_id,plan_spec_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", ("plan-one","1.0",brief.brief_id,brief.digest,"repo-one","context-one","context-digest","planner","PLANNED","now",None,None))
            connection.execute("""INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at,brief_id,brief_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", ("task-one","repo-one","QUEUED","test","MEDIUM","none","[]","[]","now","now",brief.brief_id,brief.digest))
            requirement = {"repository_id":"repo-one","model_role":"complex","required_tools":["git"],"minimum_context":1024,"risk_class":"MEDIUM","slots":1,"minimum_tier":"terra"}
            connection.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,assigned_capability_id,status) VALUES(?,?,?,?,?,?,?,?)", ("plan-one","node-one","task-one",0,"[]",json.dumps(requirement, sort_keys=True),None,"WAITING_CAPABILITY"))

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def requirement(**changes):
        value = {"role": "complex", "tools": ["git"], "minimum_tier": "terra", "risk_class": "MEDIUM", "minimum_context": 1024, "minimum_output": 512, "slots": 1, "resource_profile": "local", "supports_developer_role": True, "supports_multiple_system_messages": True}
        value.update(changes)
        return value

    def activate(self):
        plan = self.life.plan_activation(fleet_id="fleet-one", confirmation_ids=["operator-confirmation"])
        self.life.record_confirmation(
            confirmation_id="operator-confirmation", confirmation_type="FLEET_ACTIVATION",
            fleet_id="fleet-one", plan_digest=plan["plan_digest"],
            deployment_profile_id=plan["deployment_profile_id"],
            network_posture_digest=_digest(plan["network_posture"]),
            expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="operator confirmation",
        )
        result = self.life.activate(event_id="activation-one", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")
        self.assertTrue(result["logical_only"])
        self.activation_plan = plan
        return plan

    def test_status_names_the_deployment_profile_without_any_qualification(self):
        state = self.life.status(fleet_id="fleet-one")
        self.assertEqual(state["deployment_profile_id"], self.manifest.envelope.payload["deployment_profile_id"])
        self.assertEqual(state["deployment_profile_id"], "profile-one")

    def test_fresh_current_schema_and_logical_per_role_state(self):
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 30)
        self.assertEqual(self.life.status(fleet_id="fleet-one")["activation"], "INACTIVE")
        self.activate()
        state = self.life.status(fleet_id="fleet-one")
        self.assertEqual(state["activation"], "ACTIVE")
        self.assertEqual(state["capabilities"]["capability-one"]["roles"]["complex"]["availability"], "AVAILABLE")
        self.assertFalse(state["capabilities"]["capability-one"]["dispatch_effective"])
        # An exact retry returns the original evidence even after consuming its
        # one-time confirmation and advancing current validation state.
        self.assertTrue(self.life.activate(event_id="activation-one", plan=self.activation_plan, confirmation=self.activation_plan["plan_digest"], actor="tester", reason="activate")["idempotent"])

    def test_the_dashboard_fleet_route_reads_a_reactivated_fleet(self):
        """Deployment 2026-10-08: every re-activation links its predecessor inside the payload ({event_id, payload_sha256}), and the
        dashboard's fleet route compared flat keys that do not exist, so it answered 503 and the Status page never finished a refresh."""
        from forgecommand.queries import QueryService
        self.activate()
        plan = self.life.plan_activation(fleet_id="fleet-one", confirmation_ids=["operator-confirmation-two"])
        self.life.record_confirmation(
            confirmation_id="operator-confirmation-two", confirmation_type="FLEET_ACTIVATION",
            fleet_id="fleet-one", plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"],
            network_posture_digest=_digest(plan["network_posture"]),
            expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="operator confirmation",
        )
        self.life.activate(event_id="activation-two", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="re-activate")
        linked = self.db.query("SELECT predecessor_event_id FROM fleet_activation_events WHERE event_id='activation-two'")[0]["predecessor_event_id"]
        self.assertEqual("activation-one", linked)
        data = QueryService(self.db.path).project("fleet", limit=50, offset=0)["data"]
        self.assertEqual(("fleet-one", "activation-two"), (data["activation_head"]["fleet_id"], data["activation_head"]["event_id"]))

    def test_manifest_import_without_qualification_is_unavailable(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Database(Path(directory) / "unqualified.sqlite3")
            database.migrate()
            ledger = ContractLedger(
                database, audit=database.audit, controller_version=__version__, policy_version="test"
            )
            ledger.append_fleet(
                FleetManifest.from_object(fleet_body()), actor="tester", reason="import only"
            )
            lifecycle = FleetLifecycle(
                database, ledger, audit=database.audit,
                controller_version=__version__, policy_version="test", clock=lambda: self.now, dispatch_grade=accepts_any_record,
            )
            self.assertEqual(lifecycle.status(fleet_id="fleet-one")["activation"], "INACTIVE")
            with self.assertRaisesRegex(ConfigurationError, "fresh PASS qualification"):
                lifecycle.plan_activation(
                    fleet_id="fleet-one", confirmation_ids=["operator-confirmation"]
                )

    def test_one_qualification_record_covering_multiple_roles_is_snapshotted_once(self):
        manifest_body = copy.deepcopy(fleet_body())
        manifest_body["object_id"] = "fleet-multi-role"
        manifest_body["payload"]["fleet_id"] = "fleet-multi-role"
        manifest_body["payload"]["endpoints"][0]["roles"] = ["complex", "review"]
        manifest_body["payload"]["activation_policy"]["required_suites"] = [
            {"capability_id": "capability-one", "role": role,
             "suite_id": "quick-suite", "suite_version": "1"}
            for role in ("complex", "review")
        ]
        manifest_body["payload_sha256"] = payload_sha256(manifest_body["payload"])
        manifest = self.ledger.append_fleet(
            FleetManifest.from_object(manifest_body), actor="tester", reason="multi-role import"
        )
        record_body = copy.deepcopy(qualification_body(manifest.digest))
        record_body["object_id"] = "qualification-multi-role"
        record_body["payload"]["qualification_id"] = "qualification-multi-role"
        record_body["payload"]["roles"] = ["complex", "review"]
        record_body["payload_sha256"] = payload_sha256(record_body["payload"])
        record = self.ledger.append_qualification(
            QualificationRecord.from_object(record_body), actor="operator-one", reason="multi-role record"
        )

        plan = self.life.plan_activation(
            fleet_id="fleet-multi-role", confirmation_ids=["multi-role-confirmation"]
        )

        self.assertEqual(plan["qualification_snapshot"], [{
            "qualification_id": record.envelope.object_id,
            "payload_sha256": record.digest,
        }])
        self.assertEqual(plan["selected_capability_roles"], [
            {"capability_id": "capability-one", "role": "complex"},
            {"capability_id": "capability-one", "role": "review"},
        ])

    def test_capability_override_never_downgrades_or_assumes_load(self):
        self.activate()
        unavailable = self.life.plan_override(task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one")
        self.assertIn("LOAD_UNKNOWN", unavailable["reason_codes"])
        self.assertEqual(unavailable["availability"], "UNKNOWN")
        self.assertFalse(unavailable["capacity_recorded"])
        self.assertFalse(unavailable["dispatch_effective"])
        caller_load = self.life.plan_override(task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one")
        self.assertEqual(caller_load["availability"], "UNKNOWN")
        self.assertFalse(caller_load["capacity_recorded"])
        self.assertFalse(caller_load["dispatch_effective"])
        recorded = self.life.set_override(event_id="override-one", plan=caller_load, actor="tester", reason="capability only")
        self.assertFalse(recorded["capacity_recorded"])
        self.assertFalse(recorded["dispatch_effective"])
        with self.assertRaisesRegex(ConfigurationError, "not authority"):
            self.life.plan_override(task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", requirement=self.requirement())

    def test_task_override_set_clear_are_idempotent_and_not_dispatch_effective(self):
        self.activate()
        plan = self.life.plan_override(task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one")
        first = self.life.set_override(event_id="task-override-one", task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", plan=plan, actor="tester", reason="record intent")
        again = self.life.set_override(event_id="task-override-one", task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", plan=plan, actor="tester", reason="record intent")
        self.assertFalse(first["dispatch_effective"])
        self.assertTrue(again["idempotent"])
        clear = self.life.clear_override(event_id="task-override-clear", task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", actor="tester", reason="clear intent")
        clear_again = self.life.clear_override(event_id="task-override-clear", task_id="task-one", fleet_id="fleet-one", requested_capability_id="capability-one", selected_capability_id="capability-one", actor="tester", reason="clear intent")
        self.assertFalse(clear["dispatch_effective"])
        self.assertTrue(clear_again["idempotent"])
        with self.db.connect() as connection:
            snapshot = connection.execute("SELECT schema_version,payload_json FROM task_override_requirement_snapshots").fetchone()
        stored = json.loads(snapshot["payload_json"])
        self.assertEqual(snapshot["schema_version"], "1.0")
        self.assertEqual(set(stored), {"schema_version", "object_id", "payload", "payload_sha256"})
        self.assertEqual(stored["payload"]["repository_id"], "repo-one")
        with self.db.connect() as connection:
            connection.execute("DROP TRIGGER task_override_requirement_snapshots_immutable_update")
            connection.execute("UPDATE task_override_requirement_snapshots SET requirement_digest=?", ("f" * 64,))
        with self.assertRaisesRegex(ConfigurationError, "task override snapshot projection"):
            self.ledger.replay_contract_ledger()

    def test_activation_confirmation_is_bound_and_rejected_after_qualification_revoke(self):
        plan = self.life.plan_activation(fleet_id="fleet-one", confirmation_ids=["operator-confirmation"])
        self.life.record_confirmation(
            confirmation_id="operator-confirmation", confirmation_type="FLEET_ACTIVATION",
            fleet_id="fleet-one", plan_digest=plan["plan_digest"],
            deployment_profile_id=plan["deployment_profile_id"],
            network_posture_digest=_digest(plan["network_posture"]),
            expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="operator confirmation",
        )
        with self.assertRaisesRegex(ConfigurationError, "confirmation"):
            self.life.activate(event_id="activation-bad", plan=plan, confirmation="wrong", actor="tester", reason="activate")

        record = self.ledger.get_qualification("qualification-one")
        assert record is not None
        event_payload = {
            "event_id": "qualification-revoke", "record_id": record.envelope.object_id,
            "record_payload_sha256": record.digest, "event_type": "REVOKED", "actor": "tester",
            "reason": "revoke for test", "occurred_at": "2026-09-24T13:00:00+00:00",
            "successor_record_id": None, "successor_payload_sha256": None,
        }
        event = QualificationEvent.from_object({
            "schema_version": "1.0", "object_id": "qualification-revoke", "payload": event_payload,
            "payload_sha256": payload_sha256(event_payload),
        })
        self.ledger.append_event(event, actor="tester", reason="revoke for test")
        with self.assertRaisesRegex(ConfigurationError, "qualification snapshot is unavailable"):
            self.life.activate(event_id="activation-revoked", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")

    def test_qualification_supersession_invalidates_active_snapshot_and_corrupt_chain_fails_closed(self):
        self.activate()
        original = self.ledger.get_qualification("qualification-one")
        assert original is not None
        successor_body = copy.deepcopy(qualification_body(self.manifest.digest))
        successor_body["object_id"] = "qualification-successor"
        successor_body["payload"]["qualification_id"] = "qualification-successor"
        successor_body["payload"]["observed_at"] = "2026-09-24T13:01:00+00:00"
        successor_body["payload"]["result"] = "FAIL"
        successor_body["payload_sha256"] = payload_sha256(successor_body["payload"])
        successor = QualificationRecord.from_object(successor_body)
        event_payload = {
            "event_id": "qualification-superseded",
            "record_id": original.envelope.object_id,
            "record_payload_sha256": original.digest,
            "event_type": "SUPERSEDED",
            "actor": "operator-one",
            "reason": "new observation",
            "occurred_at": "2026-09-24T13:01:00+00:00",
            "successor_record_id": successor.envelope.object_id,
            "successor_payload_sha256": successor.digest,
        }
        event = QualificationEvent.from_object({
            "schema_version": "1.0",
            "object_id": "qualification-superseded",
            "payload": event_payload,
            "payload_sha256": payload_sha256(event_payload),
        })
        self.ledger.supersede_qualification(successor, event, actor="operator-one", reason="new observation")
        state = self.life.status(fleet_id="fleet-one")
        self.assertEqual(state["capabilities"]["capability-one"]["availability"], "UNAVAILABLE")

        with self.db.connect() as connection:
            connection.execute("DROP TRIGGER fleet_activation_events_immutable_update")
            connection.execute(
                "UPDATE fleet_activation_events SET payload_sha256=? WHERE event_id=?",
                ("f" * 64, "activation-one"),
            )
            connection.execute(
                "CREATE TRIGGER fleet_activation_events_immutable_update "
                "BEFORE UPDATE ON fleet_activation_events "
                "BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END"
            )
        with self.assertRaisesRegex(ConfigurationError, "predecessor|projection|payload digest"):
            self.life.status(fleet_id="fleet-one")

    def test_confirmation_actor_and_activation_retry_binding_are_exact(self):
        plan = self.life.plan_activation(fleet_id="fleet-one", confirmation_ids=["other-actor-confirmation"])
        self.life.record_confirmation(confirmation_id="other-actor-confirmation", confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one", plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=_digest(plan["network_posture"]), expires_at="2026-09-25T00:00:00+00:00", actor="operator-two", reason="operator confirmation")
        with self.assertRaisesRegex(ConfigurationError, "confirmation is not exact/current"):
            self.life.activate(event_id="actor-mismatch", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")
        plan = self.life.plan_activation(fleet_id="fleet-one", confirmation_ids=["exact-confirmation"])
        self.life.record_confirmation(confirmation_id="exact-confirmation", confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one", plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=_digest(plan["network_posture"]), expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="operator confirmation")
        self.life.activate(event_id="exact-retry", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")
        with self.assertRaisesRegex(ConfigurationError, "immutable activation event ID collision"):
            self.life.activate(event_id="exact-retry", plan={**plan, "logical_only": False}, confirmation=plan["plan_digest"], actor="tester", reason="activate")

    def test_cross_fleet_profile_activation_consumes_both_required_confirmations(self):
        self.activate()
        fleet = copy.deepcopy(fleet_body())
        fleet["object_id"] = "fleet-two"
        fleet["payload"]["fleet_id"] = "fleet-two"
        fleet["payload"]["deployment_profile_id"] = "profile-two"
        fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        second = self.ledger.append_fleet(FleetManifest.from_object(fleet), actor="tester", reason="import")
        qualification = copy.deepcopy(qualification_body(manifest_digest=second.digest))
        qualification["object_id"] = "qualification-two"
        qualification["payload"]["qualification_id"] = "qualification-two"
        qualification["payload"]["deployment_profile_id"] = "profile-two"
        qualification["payload_sha256"] = payload_sha256(qualification["payload"])
        self.ledger.append_qualification(QualificationRecord.from_object(qualification), actor="operator-one", reason="record")
        plan = self.life.plan_activation(fleet_id="fleet-two", confirmation_ids=["two-activate", "two-profile"])
        for confirmation_id, kind in (("two-activate", "FLEET_ACTIVATION"), ("two-profile", "PROFILE_CHANGE")):
            self.life.record_confirmation(confirmation_id=confirmation_id, confirmation_type=kind, fleet_id="fleet-two", plan_digest=plan["plan_digest"], deployment_profile_id="profile-two", network_posture_digest=_digest(plan["network_posture"]), expires_at="2026-09-25T00:00:00+00:00", actor="tester", reason="operator confirmation")
        result = self.life.activate(event_id="activation-two", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="profile change")
        self.assertFalse(result["idempotent"])
        self.assertEqual(self.db.query("SELECT COUNT(*) AS count FROM fleet_confirmation_consumptions WHERE activation_event_id=?", ("activation-two",))[0]["count"], 2)

    def test_override_rejects_each_capability_constraint_and_records_no_dispatch_authority(self):
        self.activate()
        with self.assertRaisesRegex(ConfigurationError, "not authority"):
            self.life.plan_override(
                task_id="task-one", fleet_id="fleet-one",
                requested_capability_id="capability-one", selected_capability_id="capability-one",
                requirement=self.requirement(),
            )
        result = self.life.plan_override(
            task_id="task-one", fleet_id="fleet-one",
            requested_capability_id="capability-one", selected_capability_id="capability-one",
        )
        self.assertEqual(result["availability"], "UNKNOWN")
        self.assertIn("LOAD_UNKNOWN", result["reason_codes"])
        self.assertFalse(result["dispatch_effective"])
