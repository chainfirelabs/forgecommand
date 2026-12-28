"""Bounded Slice-6 queued-execution persistence regressions."""
from __future__ import annotations

import tempfile
import unittest
import copy
import json
import sqlite3
import subprocess
import hashlib
from datetime import UTC, datetime
from pathlib import Path

from forgecommand.check_catalog import resolve
from forgecommand.contract_ledger import ContractLedger
from forgecommand.database import Database
from forgecommand.environment_preview import inspect, preview, edit
from forgecommand.errors import ConfigurationError
from forgecommand import __version__
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, canonical_json_bytes
from tests.agent_tool_seam import accepts_any_record
from forgecommand.fleet_lifecycle import FleetLifecycle, _digest
from tests.test_environment_contracts import fleet_body, qualification_body
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Slice6ExecutionSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.database = Database(Path(self.temp.name) / "state.sqlite3")
        self.database.migrate()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_schema22_exact_composites_and_event_indexes_exist(self) -> None:
        with self.database.connect() as connection:
            node_sql = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='environment_execution_nodes'").fetchone()[0]
            event_sql = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='environment_execution_events'").fetchone()[0]
            binding_sql = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='environment_attempt_bindings'").fetchone()[0]
            indexes = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        self.assertIn("REFERENCES plan_nodes(plan_id,node_id,task_id)", node_sql)
        self.assertIn("REFERENCES environment_attempt_bindings(execution_id,node_id,task_id,attempt_id)", event_sql)
        self.assertIn("REFERENCES environment_executions(execution_id,saga_id,saga_digest)", binding_sql)
        self.assertTrue({"environment_execution_one_root_idx", "environment_execution_one_child_idx", "environment_execution_one_started_idx", "environment_execution_one_blocked_node_idx"} <= indexes)

    def test_direct_argv_catalog_is_complete_and_change_sensitive(self) -> None:
        policy = {"check_catalog": {"schema_version": "1.0", "checks": {"repo/unit": {"argv": ["/bin/true"]}}}}
        digest, values = resolve(policy, ["repo/unit"])
        self.assertEqual(values[0]["argv"], ["/bin/true"])
        changed = {"check_catalog": {"schema_version": "1.0", "checks": {"repo/unit": {"argv": ["/bin/false"]}}}}
        self.assertNotEqual(digest, resolve(changed, ["repo/unit"])[0])
        with self.assertRaises(ConfigurationError):
            resolve(policy, ["repo/missing"])

    def test_future_binding_and_review_require_authoritative_activation_epoch_columns(self) -> None:
        """The future-only rows carry the activation ledger sequence, not a caller epoch."""
        with self.database.connect() as connection:
            binding = {row[1] for row in connection.execute("PRAGMA table_info(environment_attempt_bindings)")}
            review = {row[1] for row in connection.execute("PRAGMA table_info(environment_review_invocations)")}
            review_sql = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='environment_review_invocations'").fetchone()[0]
        self.assertIn("activation_epoch", binding)
        self.assertTrue({"fleet_id", "manifest_digest", "activation_event_digest", "activation_epoch", "qualification_digest"} <= review)
        self.assertIn("REFERENCES fleet_activation_events(fleet_id,event_id,payload_sha256)", review_sql)

    def test_future_attempt_and_review_authoritative_chain_replays(self) -> None:
        prepared, registry, policy_path = self._prepared(); ledger, saga = self._prepare_saga(prepared, registry, policy_path)
        execution = ledger.execute_environment_saga(saga["saga_id"], policy_body=self.policy, actor="operator", reason="execute")["execution_id"]
        manifest = ledger.append_fleet(FleetManifest.from_object(fleet_body()), actor="tester", reason="fleet")
        qualification = ledger.append_qualification(QualificationRecord.from_object(qualification_body()), actor="operator-one", reason="qualification")
        # Keep the historical shared fixture intact while fixing this
        # authoritative-chain test at a deterministic point inside its PASS
        # observation window.
        life = FleetLifecycle(self.database, ledger, audit=self.database.audit, controller_version=__version__, policy_version="test",
                              clock=lambda: datetime(2026, 9, 24, 12, 1, tzinfo=UTC), dispatch_grade=accepts_any_record)
        plan = life.plan_activation(fleet_id="fleet-one", confirmation_ids=["confirm-one"])
        life.record_confirmation(confirmation_id="confirm-one", confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one", plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=_digest(plan["network_posture"]), expires_at="2099-01-01T00:00:00+00:00", actor="tester", reason="confirm")
        life.activate(event_id="activation-one", plan=plan, confirmation=plan["plan_digest"], actor="tester", reason="activate")
        node = self.database.query("SELECT * FROM environment_execution_nodes WHERE execution_id=?", (execution,))[0]; activation = self.database.query("SELECT * FROM fleet_activation_events WHERE event_id='activation-one'")[0]
        identity = {"worker":"executor"}; executor = hashlib.sha256(canonical_json_bytes(identity)).hexdigest(); attempt_id = "environment-attempt-one"
        with self.database.transaction() as c:
            c.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)", (attempt_id,node["task_id"],1,"environment-dispatch-one",node["base_sha"],"/result","{}","test","test","1.1","CREATED"))
            payload = {"attempt_id":attempt_id,"execution_id":execution,"node_id":node["node_id"],"task_id":node["task_id"],"saga_id":saga["saga_id"],"saga_digest":saga["saga_id"] and self.database.query("SELECT saga_digest FROM environment_executions WHERE execution_id=?", (execution,))[0]["saga_digest"],"environment_id":prepared.envelope["payload"]["environment_spec"]["object_id"],"spec_digest":prepared.envelope["payload"]["environment_spec"]["payload_sha256"],"member_id":node["member_id"],"repository_id":node["repository_id"],"ref":node["ref"],"base_sha":node["base_sha"],"fleet_id":"fleet-one","manifest_digest":manifest.digest,"activation_event_id":"activation-one","activation_event_digest":activation["payload_sha256"],"activation_epoch":activation["sequence_id"],"qualification_id":qualification.envelope.object_id,"qualification_digest":qualification.digest,"capability_id":"capability-one","endpoint_id":"endpoint-one","profile_id":"profile-one","executor_identity":identity,"executor_identity_digest":executor,"task_override_event_id":None,"requirement_digest":"a"*64,"task_packet_digest":"b"*64}
            digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
            c.execute("INSERT INTO environment_attempt_bindings(payload_sha256,payload_json,attempt_id,execution_id,node_id,task_id,saga_id,saga_digest,environment_id,spec_digest,member_id,repository_id,ref,base_sha,fleet_id,manifest_digest,activation_event_id,activation_event_digest,activation_epoch,qualification_id,qualification_digest,capability_id,endpoint_id,profile_id,executor_identity_json,executor_identity_digest,task_override_event_id,requirement_digest,task_packet_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (digest,canonical_json_bytes(payload).decode(),attempt_id,execution,node["node_id"],node["task_id"],payload["saga_id"],payload["saga_digest"],payload["environment_id"],payload["spec_digest"],node["member_id"],node["repository_id"],node["ref"],node["base_sha"],"fleet-one",manifest.digest,"activation-one",activation["payload_sha256"],activation["sequence_id"],qualification.envelope.object_id,qualification.digest,"capability-one","endpoint-one","profile-one",canonical_json_bytes(identity).decode(),executor,None,"a"*64,"b"*64))
            previous = c.execute("SELECT event_id,payload_sha256 FROM environment_execution_events WHERE execution_id=? ORDER BY sequence_id DESC LIMIT 1", (execution,)).fetchone(); event_id = "attempt-bound-one"; event = {"event_id":event_id,"execution_id":execution,"event_type":"ATTEMPT_BOUND","node_id":node["node_id"],"task_id":node["task_id"],"attempt_id":attempt_id,"artifact_evidence_digest":None,"blocker":None,"predecessor_event_id":previous["event_id"],"predecessor_event_digest":previous["payload_sha256"]}; event_digest = hashlib.sha256(canonical_json_bytes(event)).hexdigest()
            c.execute("INSERT INTO environment_execution_events(event_id,execution_id,payload_sha256,payload_json,event_type,node_id,task_id,attempt_id,artifact_evidence_digest,predecessor_event_id,predecessor_event_digest,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (event_id,execution,event_digest,canonical_json_bytes(event).decode(),"ATTEMPT_BOUND",node["node_id"],node["task_id"],attempt_id,None,previous["event_id"],previous["payload_sha256"],"now","tester","bound"))
            reviewer = "c" * 64; review_id = "review-one"; review = {"invocation_id":review_id,"execution_id":execution,"node_id":node["node_id"],"task_id":node["task_id"],"attempt_id":attempt_id,"request_digest":"d"*64,"output_digest":"e"*64,"evidence_digest":"f"*64,"decision":"PASSED","executor_identity_digest":executor,"reviewer_identity_digest":reviewer,"fleet_id":"fleet-one","manifest_digest":manifest.digest,"capability_id":"capability-one","activation_event_id":"activation-one","activation_event_digest":activation["payload_sha256"],"activation_epoch":activation["sequence_id"],"qualification_id":qualification.envelope.object_id,"qualification_digest":qualification.digest}; review_digest = hashlib.sha256(canonical_json_bytes(review)).hexdigest()
            c.execute("INSERT INTO environment_review_invocations(payload_sha256,payload_json,invocation_id,execution_id,node_id,task_id,attempt_id,request_digest,output_digest,evidence_digest,decision,executor_identity_digest,reviewer_identity_digest,fleet_id,manifest_digest,capability_id,activation_event_id,activation_event_digest,activation_epoch,qualification_id,qualification_digest,started_at,completed_at,failure_class) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (review_digest,canonical_json_bytes(review).decode(),review_id,execution,node["node_id"],node["task_id"],attempt_id,"d"*64,"e"*64,"f"*64,"PASSED",executor,reviewer,"fleet-one",manifest.digest,"capability-one","activation-one",activation["payload_sha256"],activation["sequence_id"],qualification.envelope.object_id,qualification.digest,"now","now",None))
            review_event = {"event_id":"review-passed-one","execution_id":execution,"event_type":"REVIEW_PASSED","node_id":node["node_id"],"task_id":node["task_id"],"attempt_id":attempt_id,"artifact_evidence_digest":None,"blocker":None,"predecessor_event_id":event_id,"predecessor_event_digest":event_digest}; review_event_digest = hashlib.sha256(canonical_json_bytes(review_event)).hexdigest()
            c.execute("INSERT INTO environment_execution_events(event_id,execution_id,payload_sha256,payload_json,event_type,node_id,task_id,attempt_id,artifact_evidence_digest,predecessor_event_id,predecessor_event_digest,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ("review-passed-one",execution,review_event_digest,canonical_json_bytes(review_event).decode(),"REVIEW_PASSED",node["node_id"],node["task_id"],attempt_id,None,event_id,event_digest,"now","tester","review"))
        self.assertEqual(self.database.query("SELECT activation_epoch FROM environment_attempt_bindings")[0][0], activation["sequence_id"])
        ledger.replay_contract_ledger()

    def _prepared(self, *, service=False, incomplete=False):
        checkout = self.root / "repo"; checkout.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(checkout)], check=True)
        subprocess.run(["git", "-C", str(checkout), "config", "user.name", "test"], check=True)
        subprocess.run(["git", "-C", str(checkout), "config", "user.email", "test@example.invalid"], check=True)
        (checkout / "README").write_text("fixture")
        subprocess.run(["git", "-C", str(checkout), "add", "README"], check=True)
        subprocess.run(["git", "-C", str(checkout), "commit", "-qm", "initial"], check=True)
        head = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], check=True, text=True, capture_output=True).stdout.strip()
        registry = self.root / "registry.json"
        registry.write_text(json.dumps({"repositories": [{"repository_id":"owner/repo", "member_id":"repo", "checkout":str(checkout), "ref":"refs/heads/main", "base_sha":head, "scopes":["repo/src/**"], "checks":["repo/unit"], "context_digest":"a"*64}]}))
        self.policy = {"policy_id":"local", "policy_digest":"b"*64, "qualification_requirements":["qualified"], "acceptance_criteria":["passes"], "check_catalog":{"schema_version":"1.0", "checks":{"owner/repo/unit":{"argv":["/bin/true"], "repository":"owner/repo"}}}}      # (spec check repo/unit is the catalog check owner/repo/unit; b1a-1c)
        preview_policy = dict(self.policy)
        policy_path = self.root / "policy.json"; policy_path.write_text(json.dumps(preview_policy))
        with self.database.transaction() as c:
            c.execute("INSERT INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES(?,?,?,?,?)", ("local", "1.0", "1", json.dumps(preview_policy), "now"))
            c.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,credential_profile,policy_profile,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", ("owner/repo", "1.0", "github", "owner", "https://example.invalid/owner/repo", "https://example.invalid/owner/repo", str(checkout), "main", "private", "none", "local", "now", "now"))
        inspected = inspect([str(checkout)], registry_path=registry, policy_path=policy_path)
        prepared = preview(inspected, policy_path=policy_path)
        if service:
            nodes = copy.deepcopy(prepared.envelope["payload"]["environment_spec"]["payload"]["nodes"])
            nodes.append({"node_id":"svc", "kind":"service", "member_id":None, "depends_on":[], "inputs":[], "outputs":[], "scopes":[], "checks":[], "order":1})
            prepared = edit(prepared, {"service_nodes":["svc"], "nodes":nodes}, policy_path=policy_path)
        if incomplete:
            nodes = copy.deepcopy(prepared.envelope["payload"]["environment_spec"]["payload"]["nodes"])
            nodes[0]["outputs"] = []
            prepared = edit(prepared, {"nodes":nodes, "artifacts":[]}, policy_path=policy_path)
        return prepared, registry, policy_path

    def _prepare_saga(self, prepared, registry, policy_path):
        ledger = ContractLedger(self.database, audit=self.database.audit, controller_version=__version__, policy_version="test")
        return ledger, ledger.prepare_environment_saga(prepared, registry_path=str(registry), policy_path=str(policy_path), confirmation=prepared.digest, actor="operator", reason="prepare")

    def test_fresh_schema21_to22_migration_and_shape_rejection(self):
        # Build a physical schema-21 file. Lowering user_version on a current
        # database leaves future immutable tables behind and is not a valid
        # migration fixture.
        path = self.root / "schema21.sqlite3"
        migration_root = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
        with sqlite3.connect(path) as connection:
            for script in sorted(migration_root.glob("*.sql")):
                if int(script.name.split("_", 1)[0]) <= 21:
                    connection.executescript(script.read_text(encoding="utf-8"))
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 21)
        historical = Database(path)
        historical.migrate()
        with historical.connect() as c:
            c.execute("DROP TRIGGER environment_attempt_bindings_immutable_update")
        with self.assertRaises(ConfigurationError):
            historical.connect()

    def test_execution_materializes_exact_repository_semantics_and_is_idempotent(self):
        prepared, registry, policy_path = self._prepared()
        ledger, saga = self._prepare_saga(prepared, registry, policy_path)
        first = ledger.execute_environment_saga(saga["saga_id"], policy_body=self.policy, actor="operator", reason="execute")
        again = ledger.execute_environment_saga(saga["saga_id"], policy_body=self.policy, actor="operator", reason="execute")
        self.assertFalse(first["idempotent"]); self.assertTrue(again["idempotent"]); self.assertEqual(first["queued_nodes"], 1)
        execution = ledger.environment_execution_status(first["execution_id"])
        self.assertEqual(execution["state"], "STARTED")
        node = self.database.query("SELECT * FROM environment_execution_nodes")[0]
        task = self.database.query("SELECT * FROM tasks")[0]
        self.assertEqual(task["state"], "QUEUED"); self.assertEqual(task["allowed_write_scope_json"], '["src/**"]')
        self.assertEqual(node["repository_id"], "owner/repo")
        self.assertEqual(len(self.database.query("SELECT * FROM attempts")), 0)
        self.assertEqual(len(self.database.query("SELECT * FROM leases")), 0)

    def test_service_and_incomplete_nodes_are_factual_blockers_without_tasks(self):
        prepared, registry, policy_path = self._prepared(service=True, incomplete=True)
        ledger, saga = self._prepare_saga(prepared, registry, policy_path)
        result = ledger.execute_environment_saga(saga["saga_id"], policy_body=self.policy, actor="operator", reason="execute")
        self.assertEqual(result["queued_nodes"], 0)
        blockers = self.database.query("SELECT node_id,event_type,payload_json FROM environment_execution_events WHERE event_type='NODE_BLOCKED'")
        self.assertEqual(len(blockers), 2)
        self.assertEqual({json.loads(row["payload_json"])["blocker"] for row in blockers}, {"UNSATISFIED_PRECONDITION", "NON_EXECUTABLE_NODE_KIND"})
        self.assertEqual(self.database.query("SELECT * FROM tasks"), [])

    def test_catalog_change_after_prepare_rejects_execution_without_writes(self):
        prepared, registry, policy_path = self._prepared()
        ledger, saga = self._prepare_saga(prepared, registry, policy_path)
        changed = copy.deepcopy(self.policy); changed["check_catalog"]["checks"]["owner/repo/unit"]["argv"] = ["/bin/false"]
        before = {table: len(self.database.query(f"SELECT * FROM {table}")) for table in ("environment_executions", "tasks", "audit_events")}
        with self.assertRaisesRegex(ConfigurationError, "check catalog"):
            ledger.execute_environment_saga(saga["saga_id"], policy_body=changed, actor="operator", reason="execute")
        after = {table: len(self.database.query(f"SELECT * FROM {table}")) for table in before}
        self.assertEqual(before, after)

    def test_replay_corruption_of_execution_node_and_event_is_read_only_and_rejected(self):
        prepared, registry, policy_path = self._prepared()
        ledger, saga = self._prepare_saga(prepared, registry, policy_path)
        result = ledger.execute_environment_saga(saga["saga_id"], policy_body=self.policy, actor="operator", reason="execute")
        with self.database.connect() as c:
            c.execute("DROP TRIGGER environment_execution_nodes_immutable_update")
            c.execute("UPDATE environment_execution_nodes SET ref='refs/heads/tampered' WHERE execution_id=?", (result["execution_id"],))
        with self.assertRaisesRegex(ConfigurationError, "node projection"):
            ledger.replay_contract_ledger()
        with sqlite3.connect(self.database.path) as c:
            self.assertEqual(c.execute("SELECT ref FROM environment_execution_nodes").fetchone()[0], "refs/heads/tampered")

    def test_composite_foreign_keys_reject_orphan_node_and_event_rows(self):
        with self.assertRaises(sqlite3.IntegrityError):
            with self.database.transaction() as c:
                c.execute("INSERT INTO environment_execution_nodes(execution_id,node_id,payload_sha256,payload_json,node_digest,node_kind,member_id,repository_id,ref,base_sha,scopes_digest,checks_digest,dependencies_digest,inputs_digest,outputs_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ("missing","n","a"*64,"{}","b"*64,"service",None,None,None,None,"c"*64,"d"*64,"e"*64,"f"*64,"0"*64))
        with self.assertRaises(sqlite3.IntegrityError):
            with self.database.transaction() as c:
                c.execute("INSERT INTO environment_execution_events(event_id,execution_id,payload_sha256,payload_json,event_type,predecessor_event_id,predecessor_event_digest,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?)", ("e","missing","a"*64,"{}","STARTED",None,None,"now","actor","reason"))

    def _corrupt_future_projection(self, target: str, field: str) -> None:
        self.test_future_attempt_and_review_authoritative_chain_replays()
        ledger = ContractLedger(self.database, audit=self.database.audit, controller_version=__version__, policy_version="test")
        execution = self.database.query("SELECT execution_id FROM environment_executions")[0]["execution_id"]
        with sqlite3.connect(self.database.path) as c:
            c.execute("PRAGMA foreign_keys=OFF")
            c.execute("DROP TRIGGER environment_attempt_bindings_immutable_update")
            c.execute("DROP TRIGGER environment_review_invocations_immutable_update")
            row = c.execute("SELECT * FROM environment_review_invocations WHERE execution_id=?", (execution,)).fetchone()
            cols = [item[1] for item in c.execute("PRAGMA table_info(environment_review_invocations)")]
            value = {"capability_id":"wrong-capability", "activation_epoch":999999, "qualification_digest":"0"*64, "executor_identity_digest":"1"*64}[field]
            payload = json.loads(row[cols.index("payload_json")]); payload[field] = value
            encoded = canonical_json_bytes(payload).decode(); digest = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
            c.execute(f"UPDATE environment_review_invocations SET {field}=?, payload_json=?, payload_sha256=? WHERE execution_id=?", (value, encoded, digest, execution))
        with self.assertRaises(ConfigurationError):
            ledger.replay_contract_ledger()

    def test_replay_rejects_wrong_reviewer_capability(self):
        self._corrupt_future_projection("review", "capability_id")

    def test_replay_rejects_wrong_review_activation_epoch(self):
        self._corrupt_future_projection("review", "activation_epoch")

    def test_replay_rejects_wrong_review_qualification(self):
        self._corrupt_future_projection("review", "qualification_digest")

    def test_replay_rejects_wrong_review_executor_identity(self):
        self._corrupt_future_projection("review", "executor_identity_digest")

    def test_replay_rejects_missing_attempt_bound_event(self):
        self.test_future_attempt_and_review_authoritative_chain_replays()
        ledger = ContractLedger(self.database, audit=self.database.audit, controller_version=__version__, policy_version="test")
        execution = self.database.query("SELECT execution_id FROM environment_executions")[0]["execution_id"]
        with sqlite3.connect(self.database.path) as c:
            c.execute("DROP TRIGGER environment_execution_events_immutable_delete")
            c.execute("DELETE FROM environment_execution_events WHERE execution_id=? AND event_type='ATTEMPT_BOUND'", (execution,))
        with self.assertRaises(ConfigurationError): ledger.replay_contract_ledger()

    def test_replay_rejects_missing_review_passed_event(self):
        self.test_future_attempt_and_review_authoritative_chain_replays()
        ledger = ContractLedger(self.database, audit=self.database.audit, controller_version=__version__, policy_version="test")
        execution = self.database.query("SELECT execution_id FROM environment_executions")[0]["execution_id"]
        with sqlite3.connect(self.database.path) as c:
            c.execute("DROP TRIGGER environment_execution_events_immutable_delete")
            c.execute("DELETE FROM environment_execution_events WHERE execution_id=? AND event_type='REVIEW_PASSED'", (execution,))
        with self.assertRaises(ConfigurationError): ledger.replay_contract_ledger()

    def test_replay_rejects_duplicate_attempt_bound_event(self):
        self.test_future_attempt_and_review_authoritative_chain_replays()
        ledger = ContractLedger(self.database, audit=self.database.audit, controller_version=__version__, policy_version="test")
        execution = self.database.query("SELECT execution_id FROM environment_executions")[0]["execution_id"]
        with sqlite3.connect(self.database.path) as c:
            c.execute("DROP TRIGGER environment_execution_events_immutable_update")
            row = c.execute("SELECT * FROM environment_execution_events WHERE execution_id=? AND event_type='ATTEMPT_BOUND'", (execution,)).fetchone()
            self.assertIsNotNone(row)
            c.execute("UPDATE environment_execution_events SET event_type='REVIEW_PASSED' WHERE sequence_id=?", (row[0],))
        with self.assertRaises(ConfigurationError): ledger.replay_contract_ledger()
