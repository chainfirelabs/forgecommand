import copy
import tempfile
import unittest
import sqlite3
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from forgecommand.adapter_conformance import make_plan, run_plan
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.adapter_ledger import AdapterEvidenceLedger
from forgecommand.environment_contracts import payload_sha256
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def profile():
    digest = "a" * 64
    payload = {"adapter_id":"codex-default-v1","adapter_kind":"codex-cli","adapter_protocol":"herdr-structured-assistant-v1","executable":"/opt/codex","endpoint_binding":None,"provider":"openai","model":"fixed-model","build":"fixed-build","harness_digest":digest,"configuration_digest":digest,"roles":["planner"],"capabilities":{"structured_output":True,"tools_disabled":True,"read_only":True,"cancellation":True,"offline":False,"usage_reporting":False},"limits":{"timeout_seconds":1,"input_bytes":1,"output_bytes":1,"stderr_bytes":1,"max_concurrency":1},"network_policy":"PROVIDER_REQUIRED","credential_profile_id":None,"qualification_binding":None}
    return {"schema_version":"1.0","object_id":"codex-default-v1","payload":payload,"payload_sha256":payload_sha256(payload)}


def runtime_profile():
    digest = "b" * 64
    capabilities = {"discovery":True,"readiness":True,"create":True,"deliver":True,"observe":True,"cancel":True,"reconcile":True,"structured_result":True,"usage_reporting":False,"offline":True}
    limits = {"message_bytes":1,"file_bytes":1,"attempt_write_bytes":1,"output_bytes":1,"runtime_seconds":1,"max_concurrency":1}
    payload = {"runtime_adapter_id":"omp-acp-default-v1","adapter_kind":"omp-acp","adapter_protocol":"acp-1","executable":"/opt/omp","executable_digest":digest,"build":"fixed-build","configuration_digest":digest,"capabilities":capabilities,"limits":limits,"sandbox":"bubblewrap-networkless-v1","command_policy":"beta-2.0-v1","credential_profile_id":None}
    return {"schema_version":"1.0","object_id":"omp-acp-default-v1","payload":payload,"payload_sha256":payload_sha256(payload)}


class AdapterConformanceTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory(); self.path = Path(self.root.name) / "ledger.db"
        Database(self.path).migrate()
        self.plan = make_plan(profile(), profile_type="ASSISTANT", conformance_id="conformance-one")

    def tearDown(self): self.root.cleanup()

    def test_plan_is_pure_deterministic_and_tamper_rejected(self):
        with patch("forgecommand.adapter_conformance.Database", side_effect=AssertionError("database")), patch("forgecommand.adapter_conformance.DeterministicFakeAssistant", side_effect=AssertionError("fake")):
            self.assertEqual(self.plan, make_plan(profile(), profile_type="ASSISTANT", conformance_id="conformance-one"))
        changed = copy.deepcopy(self.plan); changed["payload"]["build"] = "other"
        with self.assertRaises(Exception): run_plan(changed, expected_type="ASSISTANT", confirm=changed["payload_sha256"], database=self.path, actor="operator", reason="test")

    def test_schema27_idempotency_redaction_and_authority_delta(self):
        before = {name: Database(self.path).query(f"SELECT count(*) AS n FROM {name}")[0]["n"] for name in ("fleet_manifests","qualification_records","tasks","runtime_runs")}
        first = run_plan(self.plan, expected_type="ASSISTANT", confirm=self.plan["payload_sha256"], database=self.path, actor="operator", reason="test")
        with patch("forgecommand.adapter_conformance.DeterministicFakeAssistant.complete", side_effect=AssertionError("second fake")):
            second = run_plan(self.plan, expected_type="ASSISTANT", confirm=self.plan["payload_sha256"], database=self.path, actor="operator", reason="test")
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 30); self.assertEqual(first["status"], "CONFORMANT"); self.assertTrue(second["replayed"])
        self.assertNotIn("fixed-model", str(first["evidence"])); self.assertEqual(before, {name: Database(self.path).query(f"SELECT count(*) AS n FROM {name}")[0]["n"] for name in before})

    def test_started_only_recovery_is_unknown_without_rerun(self):
        with patch("forgecommand.adapter_conformance.DeterministicFakeAssistant.complete", side_effect=RuntimeError("interrupt")):
            with self.assertRaises(RuntimeError): run_plan(self.plan, expected_type="ASSISTANT", confirm=self.plan["payload_sha256"], database=self.path, actor="operator", reason="test")
        with patch("forgecommand.adapter_conformance.DeterministicFakeAssistant.complete", side_effect=AssertionError("rerun")):
            recovered = run_plan(self.plan, expected_type="ASSISTANT", confirm=self.plan["payload_sha256"], database=self.path, actor="operator", reason="test")
        self.assertEqual(recovered["status"], "UNKNOWN")

    def test_runtime_fixed_suite_covers_every_operation_and_null_telemetry(self):
        plan = make_plan(runtime_profile(), profile_type="RUNTIME", conformance_id="runtime-one")
        cases = plan["payload"]["suite"]["cases"]
        operations = plan["payload"]["implementation"]["operations"]
        self.assertEqual([item["operation"] for item in cases[:len(operations)]], operations)
        self.assertEqual(cases[-1]["case_id"], "null-telemetry")
        outcome = run_plan(plan, expected_type="RUNTIME", confirm=plan["payload_sha256"], database=self.path, actor="operator", reason="test")
        self.assertEqual(outcome["status"], "CONFORMANT"); self.assertTrue(all(item["pass"] for item in outcome["evidence"]["cases"]))
        self.assertTrue(all(item["telemetry"] == {"source":"DETERMINISTIC_FAKE","values":None,"reason":"NOT_REPORTED"} for item in outcome["evidence"]["cases"]))

    def test_existing_conformance_id_cannot_be_rebound_to_another_plan(self):
        run_plan(self.plan, expected_type="ASSISTANT", confirm=self.plan["payload_sha256"], database=self.path, actor="operator", reason="test")
        changed = profile(); changed["payload"]["build"] = "different"; changed["payload_sha256"] = payload_sha256(changed["payload"])
        conflicting = make_plan(changed, profile_type="ASSISTANT", conformance_id="conformance-one")
        with self.assertRaises(Exception):
            run_plan(conflicting, expected_type="ASSISTANT", confirm=conflicting["payload_sha256"], database=self.path, actor="operator", reason="test")
        Database(self.path).connect().close()  # canonical terminal evidence replays on open

    def test_maximum_conformance_id_has_bounded_generated_event_ids(self):
        identifier = "x" * 128
        plan = make_plan(profile(), profile_type="ASSISTANT", conformance_id=identifier)
        run_plan(plan, expected_type="ASSISTANT", confirm=plan["payload_sha256"], database=self.path, actor="operator", reason="test")
        ids = [row["event_id"] for row in Database(self.path).query("SELECT event_id FROM adapter_conformance_events")]
        self.assertTrue(ids and all(len(item) <= 128 for item in ids))

    def test_schema26_to_27_preserves_profiles_and_rolls_back_on_verifier_failure(self):
        path = Path(self.root.name) / "schema26.db"
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            for item in sorted(files("forgecommand").joinpath("migrations").iterdir(), key=lambda p: p.name):
                if int(item.name.split("_", 1)[0]) <= 26: connection.executescript(item.read_text())
        old = Database(path); AdapterEvidenceLedger(old).append_assistant_profile(__import__("forgecommand.adapter_contracts", fromlist=["AssistantAdapterProfile"]).AssistantAdapterProfile.from_object(profile()), actor="operator", reason="old")
        before = old.query("SELECT payload_json,payload_sha256 FROM assistant_adapter_profiles")[0]
        with patch.object(Database, "_verify_adapter_conformance_shape", side_effect=Exception("fail")):
            with self.assertRaises(Exception): old.migrate()
        self.assertEqual(old.query("PRAGMA user_version")[0][0], 26)
        old.migrate(); after = old.query("SELECT payload_json,payload_sha256 FROM assistant_adapter_profiles")[0]
        self.assertEqual(tuple(before), tuple(after)); self.assertEqual(old.query("PRAGMA foreign_key_check"), [])

    def test_terminal_evidence_and_preexisting_profile_replay_are_semantically_verified(self):
        AdapterEvidenceLedger(Database(self.path)).append_assistant_profile(__import__("forgecommand.adapter_contracts", fromlist=["AssistantAdapterProfile"]).AssistantAdapterProfile.from_object(profile()), actor="original", reason="original evidence")
        run_plan(self.plan, expected_type="ASSISTANT", confirm=self.plan["payload_sha256"], database=self.path, actor="different", reason="conformance")
        with Database(self.path).transaction() as connection:
            connection.execute("DROP TRIGGER adapter_conformance_events_immutable_update")
            row = connection.execute("SELECT payload_json FROM adapter_conformance_events WHERE event_type='CONFORMANT'").fetchone()
            forged = __import__("json").loads(row["payload_json"]); forged["evidence"] = {}
            from forgecommand.environment_contracts import canonical_json_bytes
            connection.execute("UPDATE adapter_conformance_events SET payload_json=?,payload_sha256=? WHERE event_type='CONFORMANT'", (canonical_json_bytes(forged).decode(), payload_sha256(forged)))
        with self.assertRaises(Exception): Database(self.path).connect()
