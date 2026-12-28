"""Schema-28 cancellation ledger regression coverage; no process is spawned."""
from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from forgecommand.adapter_contracts import ASSISTANT_PROTOCOL, AssistantAdapterProfile
from forgecommand.adapter_ledger import AdapterEvidenceLedger
from forgecommand.assistant_cancellation import CANCELLATION_POLICY_DIGEST, ENVIRONMENT_NAMES_DIGEST, AssistantCancellationLedger
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.environment_contracts import payload_sha256
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

DIGEST, SHA, NOW = "a" * 64, "b" * 40, "2026-01-01T00:00:00+00:00"


def profile() -> AssistantAdapterProfile:
    payload = {"adapter_id":"codex-default-v1","adapter_kind":"codex-cli","adapter_protocol":ASSISTANT_PROTOCOL,"executable":"/opt/codex","endpoint_binding":None,"provider":"openai","model":"model","build":"build","harness_digest":DIGEST,"configuration_digest":DIGEST,"roles":["planner"],"capabilities":{"structured_output":True,"tools_disabled":True,"read_only":True,"cancellation":True,"offline":False,"usage_reporting":False},"limits":{"timeout_seconds":1,"input_bytes":1,"output_bytes":1,"stderr_bytes":1,"max_concurrency":1},"network_policy":"PROVIDER_REQUIRED","credential_profile_id":None,"qualification_binding":None}
    return AssistantAdapterProfile.from_object({"schema_version":"1.0","object_id":"codex-default-v1","payload":payload,"payload_sha256":payload_sha256(payload)})


def intent(item: AssistantAdapterProfile) -> dict[str, object]:
    p = item.to_object()["payload"]
    return {"invocation_id":"invoke-one","adapter_id":item.envelope.object_id,"adapter_digest":item.digest,"invocation_kind":"PLANNER","role":"planner","repository_id":"repo-one","base_sha":SHA,"candidate_sha":None,"evidence_digest":None,"provider":p["provider"],"model":p["model"],"build":p["build"],"harness_digest":p["harness_digest"],"configuration_digest":p["configuration_digest"],"credential_profile_id":None,"effective_limits_digest":payload_sha256({"limits":p["limits"]}),"session_id":"session-one","instance_id":"instance-one","request_digest":DIGEST,"response_schema_digest":DIGEST,"fallback_chain_digest":DIGEST,"fallback_from_invocation_id":None,"offline_policy":"ONLINE","idempotency_key":"key-one","recorded_at":NOW,"actor":"operator","reason":"test"}


def binding(item: AssistantAdapterProfile, start_digest: str) -> dict[str, object]:
    return {"schema_version":"1.0","process_binding_id":"binding-one","invocation_id":"invoke-one","invocation_digest":payload_sha256(intent(item)),"adapter_id":item.envelope.object_id,"adapter_digest":item.digest,"started_event_id":"start-one","started_event_digest":start_digest,"session_id":"session-one","instance_id":"instance-one","pid":10,"boot_id":"12345678-1234-1234-1234-123456789abc","process_start_ticks":"123","process_group_id":10,"executable_path":"/opt/codex","executable_digest":DIGEST,"configuration_digest":DIGEST,"environment_names_digest":ENVIRONMENT_NAMES_DIGEST,"limits_digest":payload_sha256({"limits":item.to_object()["payload"]["limits"]}),"cancellation_policy_digest":CANCELLATION_POLICY_DIGEST,"spawned_at":NOW}


def cancel_root(bind: dict[str, object], bind_digest: str) -> dict[str, object]:
    return {"schema_version":"1.0","event_id":"cancel-root","cancellation_id":"cancel-one","invocation_id":"invoke-one","invocation_digest":bind["invocation_digest"],"process_present":1,"process_binding_id":"binding-one","process_binding_digest":bind_digest,"event_type":"CANCEL_REQUESTED","request_kind":"OPERATOR","predecessor_event_id":None,"predecessor_event_digest":None,"pid":10,"boot_id":bind["boot_id"],"process_start_ticks":"123","process_group_id":10,"cancellation_policy_digest":CANCELLATION_POLICY_DIGEST,"signal_stage":None,"stop_proven":None,"exit_code":None,"assistant_terminal_event_id":None,"assistant_terminal_event_digest":None,"failure_class":None,"recorded_at":NOW}


class AssistantCancellationLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(); self.db = Database(Path(self.tmp.name) / "state.db"); self.db.migrate()
        self.evidence, self.cancel, self.profile = AdapterEvidenceLedger(self.db), AssistantCancellationLedger(self.db), profile()
        self.evidence.append_assistant_profile(self.profile, actor="operator", reason="test")
        self.evidence.append_invocation_intent(intent(self.profile), actor="operator", reason="test")
        self.start = {"event_id":"start-one","invocation_id":"invoke-one","event_type":"STARTED","predecessor_event_id":None,"predecessor_event_digest":None,"output_digest":None,"failure_class":None,"failure_digest":None,"recorded_at":NOW}
        self.start_digest = self.evidence.append_invocation_event(self.start, actor="operator", reason="test")
        self.binding = binding(self.profile, self.start_digest); self.binding_digest = self.cancel.append_process_binding(self.binding, actor="operator", reason="test")

    def tearDown(self) -> None: self.tmp.cleanup()

    def test_schema28_binding_and_cancellation_chain_replay_exactly(self) -> None:
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 30)
        root = cancel_root(self.binding, self.binding_digest)
        root_digest = self.cancel.append_cancellation_event(root, actor="operator", reason="operator cancel")
        assistant = {"event_id":"terminal-one","invocation_id":"invoke-one","event_type":"CANCELED","predecessor_event_id":"start-one","predecessor_event_digest":self.start_digest,"output_digest":None,"failure_class":"CANCELLATION","failure_digest":DIGEST,"recorded_at":NOW}
        done = copy.deepcopy(root); done.update({"event_id":"cancel-stop","event_type":"STOP_PROVEN","predecessor_event_id":"cancel-root","predecessor_event_digest":root_digest,"signal_stage":"TERM","stop_proven":1,"assistant_terminal_event_id":"terminal-one","assistant_terminal_event_digest":payload_sha256(assistant),"failure_class":"CANCELLATION"})
        with self.db.transaction() as connection:
            terminal_digest = self.evidence.append_invocation_event(assistant, actor="operator", reason="stopped", connection=connection)
            self.cancel.append_cancellation_event(done, actor="operator", reason="stopped", connection=connection)
        self.assertEqual(done["assistant_terminal_event_digest"], terminal_digest)
        self.assertEqual(self.cancel.append_process_binding(self.binding, actor="replayer", reason="after terminal"), self.binding_digest)
        self.assertEqual(self.cancel.append_cancellation_event(root, actor="replayer", reason="after terminal"), root_digest)
        self.assertEqual(self.cancel.append_cancellation_event(done, actor="replayer", reason="after terminal"), payload_sha256(done))
        self.assertEqual(self.cancel.replay(), {"assistant_process_bindings": 1, "assistant_cancellation_events": 2})
        self.assertEqual(self.db.query("PRAGMA foreign_key_check"), [])

    def test_replay_identity_root_and_terminal_forks_fail_closed(self) -> None:
        root = cancel_root(self.binding, self.binding_digest); root_digest = self.cancel.append_cancellation_event(root, actor="operator", reason="cancel")
        self.assertEqual(self.cancel.append_cancellation_event(root, actor="operator", reason="cancel"), root_digest)
        changed = copy.deepcopy(root); changed["request_kind"] = "TIMEOUT"
        with self.assertRaises(ConfigurationError): self.cancel.append_cancellation_event(changed, actor="operator", reason="cancel")
        second = copy.deepcopy(root); second["event_id"] = "cancel-two"; second["cancellation_id"] = "cancel-two"
        with self.assertRaises(ConfigurationError): self.cancel.append_cancellation_event(second, actor="operator", reason="cancel")
        malformed = copy.deepcopy(root); malformed["event_id"] = "bad-terminal"; malformed["event_type"] = "STOP_PROVEN"; malformed["predecessor_event_id"] = "cancel-root"; malformed["predecessor_event_digest"] = root_digest; malformed["signal_stage"] = "TERM"; malformed["stop_proven"] = 1; malformed["assistant_terminal_event_id"] = "missing"; malformed["assistant_terminal_event_digest"] = DIGEST; malformed["failure_class"] = "CANCELLATION"
        with self.assertRaises(ConfigurationError): self.cancel.append_cancellation_event(malformed, actor="operator", reason="bad")

    def test_exact_replays_ignore_later_audit_context(self) -> None:
        root = cancel_root(self.binding, self.binding_digest)
        root_digest = self.cancel.append_cancellation_event(root, actor="operator", reason="first")
        self.assertEqual(self.cancel.append_process_binding(self.binding, actor="different-actor", reason="later replay"), self.binding_digest)
        self.assertEqual(self.cancel.append_cancellation_event(root, actor="different-actor", reason="later replay"), root_digest)

    def test_pre_spawn_root_permanently_blocks_a_later_binding(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = Database(Path(directory) / "unbound.db"); database.migrate()
            evidence, cancellation, item = AdapterEvidenceLedger(database), AssistantCancellationLedger(database), profile()
            evidence.append_assistant_profile(item, actor="operator", reason="test")
            evidence.append_invocation_intent(intent(item), actor="operator", reason="test")
            started = {"event_id":"start-one","invocation_id":"invoke-one","event_type":"STARTED","predecessor_event_id":None,"predecessor_event_digest":None,"output_digest":None,"failure_class":None,"failure_digest":None,"recorded_at":NOW}
            started_digest = evidence.append_invocation_event(started, actor="operator", reason="test")
            unbound = binding(item, started_digest)
            root = cancel_root(unbound, "c" * 64)
            root.update({"event_id":"cancel-pre-spawn", "cancellation_id":"cancel-pre-spawn", "process_present":0, "process_binding_id":None, "process_binding_digest":None, "pid":None, "boot_id":None, "process_start_ticks":None, "process_group_id":None})
            cancellation.append_cancellation_event(root, actor="operator", reason="before spawn")
            with self.assertRaises(ConfigurationError):
                cancellation.append_process_binding(unbound, actor="operator", reason="late spawn")

    def test_binding_cannot_substitute_an_equivalent_but_unbound_profile(self) -> None:
        # Insert a second profile reference directly: the binding check must
        # reject the intent/profile tuple before accepting any profile body.
        profile_row = self.db.query("SELECT payload_json,schema_version,adapter_kind,adapter_protocol,recorded_at,recorded_by,reason FROM assistant_adapter_profiles WHERE adapter_id=?", (self.profile.envelope.object_id,))[0]
        alternate_digest = "c" * 64
        forged = copy.deepcopy(self.binding)
        forged["process_binding_id"], forged["adapter_id"], forged["adapter_digest"] = "binding-alternate", "codex-alternate-v1", alternate_digest
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO assistant_adapter_profiles(adapter_id,payload_sha256,payload_json,schema_version,adapter_kind,adapter_protocol,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?)", ("codex-alternate-v1", alternate_digest, *tuple(profile_row)))
            with self.assertRaises(ConfigurationError):
                self.cancel.append_process_binding(forged, actor="operator", reason="profile substitution", connection=connection)

    def test_terminal_must_be_persisted_before_cancellation_terminal(self) -> None:
        root = cancel_root(self.binding, self.binding_digest)
        root_digest = self.cancel.append_cancellation_event(root, actor="operator", reason="cancel")
        pending = copy.deepcopy(root); pending.update({"event_id":"cancel-stop", "event_type":"STOP_PROVEN", "predecessor_event_id":"cancel-root", "predecessor_event_digest":root_digest, "signal_stage":"TERM", "stop_proven":1, "assistant_terminal_event_id":"terminal-one", "assistant_terminal_event_digest":"c" * 64, "failure_class":"CANCELLATION"})
        with self.assertRaises(ConfigurationError):
            with self.db.transaction() as connection:
                self.cancel.append_cancellation_event(pending, actor="operator", reason="wrong order", connection=connection)
        self.assertEqual(self.db.query("SELECT count(*) AS n FROM assistant_cancellation_events")[0]["n"], 1)

    def test_raw_trigger_enforces_terminal_mappings_and_root_projection(self) -> None:
        def raw_case(event_type: str, terminal_type: str, terminal_failure: str | None, *, valid: bool, tuple_drift: bool = False, malformed_root: bool = False) -> None:
            with tempfile.TemporaryDirectory() as directory:
                database = Database(Path(directory) / "raw.db"); database.migrate()
                evidence, cancellation, item = AdapterEvidenceLedger(database), AssistantCancellationLedger(database), profile()
                evidence.append_assistant_profile(item, actor="operator", reason="test")
                evidence.append_invocation_intent(intent(item), actor="operator", reason="test")
                start = {"event_id":"start-one","invocation_id":"invoke-one","event_type":"STARTED","predecessor_event_id":None,"predecessor_event_digest":None,"output_digest":None,"failure_class":None,"failure_digest":None,"recorded_at":NOW}
                start_digest = evidence.append_invocation_event(start, actor="operator", reason="test")
                bind = binding(item, start_digest); bind_digest = cancellation.append_process_binding(bind, actor="operator", reason="test")
                root = cancel_root(bind, bind_digest)
                root_digest = cancellation.append_cancellation_event(root, actor="operator", reason="test")
                terminal = {"event_id":"terminal-one","invocation_id":"invoke-one","event_type":terminal_type,"predecessor_event_id":"start-one","predecessor_event_digest":start_digest,"output_digest":DIGEST if terminal_type in {"SUCCEEDED", "CLARIFICATION"} else None,"failure_class":terminal_failure,"failure_digest":None if terminal_type in {"SUCCEEDED", "CLARIFICATION"} else DIGEST,"recorded_at":NOW}
                terminal_digest = evidence.append_invocation_event(terminal, actor="operator", reason="test")
                if malformed_root:
                    values = ("bad-root", "bad-root", "d" * 64, "{}", "invoke-one", bind["invocation_digest"], 1, bind["process_binding_id"], bind_digest, "CANCEL_REQUESTED", "OPERATOR", None, None, 10, bind["boot_id"], bind["process_start_ticks"], 10, CANCELLATION_POLICY_DIGEST, "TERM", None, None, None, None, None, NOW, "operator", "test")
                else:
                    stage = "TERM" if event_type != "RESULT_WON" else "NONE"
                    failure = "CANCELLATION" if event_type == "STOP_PROVEN" else (None if event_type == "RESULT_WON" else "UNKNOWN_FAILURE")
                    proven = 1 if event_type != "UNKNOWN" else 0
                    values = ("raw-event", "cancel-one", "d" * 64, "{}", "invoke-one", bind["invocation_digest"], 1, bind["process_binding_id"], bind_digest, event_type, "OPERATOR", "cancel-root", root_digest, 11 if tuple_drift else 10, bind["boot_id"], bind["process_start_ticks"], 11 if tuple_drift else 10, CANCELLATION_POLICY_DIGEST, stage, proven, None, "terminal-one", terminal_digest, failure, NOW, "operator", "test")
                sql = "INSERT INTO assistant_cancellation_events(event_id,cancellation_id,payload_sha256,payload_json,invocation_id,invocation_digest,process_present,process_binding_id,process_binding_digest,event_type,request_kind,predecessor_event_id,predecessor_event_digest,pid,boot_id,process_start_ticks,process_group_id,cancellation_policy_digest,signal_stage,stop_proven,exit_code,assistant_terminal_event_id,assistant_terminal_event_digest,failure_class,recorded_at,recorded_by,reason) VALUES(" + ",".join("?" for _ in values) + ")"
                if valid:
                    with database.transaction() as connection: connection.execute(sql, values)
                else:
                    with self.assertRaises(Exception):
                        with database.transaction() as connection: connection.execute(sql, values)

        raw_case("STOP_PROVEN", "CANCELED", "CANCELLATION", valid=True)
        raw_case("RESULT_WON", "SUCCEEDED", None, valid=True)
        raw_case("UNKNOWN", "UNKNOWN", "UNKNOWN_FAILURE", valid=True)
        raw_case("STOP_PROVEN", "UNKNOWN", "UNKNOWN_FAILURE", valid=False)
        raw_case("RESULT_WON", "UNKNOWN", "UNKNOWN_FAILURE", valid=False)
        raw_case("UNKNOWN", "CANCELED", "CANCELLATION", valid=False)
        raw_case("STOP_PROVEN", "CANCELED", "CANCELLATION", valid=False, tuple_drift=True)
        raw_case("STOP_PROVEN", "CANCELED", "CANCELLATION", valid=False, malformed_root=True)

    def test_physical_tamper_and_process_projection_forgery_fail_closed(self) -> None:
        forged = copy.deepcopy(self.binding); forged["pid"] = 11
        with self.assertRaises(ConfigurationError): self.cancel.append_process_binding(forged, actor="operator", reason="forged")
        with self.db.transaction() as connection: connection.execute("DROP INDEX assistant_cancellation_event_chain_idx")
        with self.assertRaises(ConfigurationError): self.db.connect()

    def test_exact_trigger_verification_rejects_a_lookalike_body(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("DROP TRIGGER assistant_cancellation_events_chain_insert")
            connection.execute("CREATE TRIGGER assistant_cancellation_events_chain_insert BEFORE INSERT ON assistant_cancellation_events BEGIN SELECT RAISE(ABORT,'invalid assistant cancellation chain') WHERE 0; END")
        with self.assertRaises(ConfigurationError): self.db.connect()

    def test_physical_verifier_preserves_quoted_enum_and_raise_literals(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute("UPDATE sqlite_master SET sql=replace(sql, 'CANCEL_REQUESTED', 'cancel_requested') WHERE type='table' AND name='assistant_cancellation_events'")
            connection.execute("PRAGMA writable_schema=OFF")
        with self.assertRaises(ConfigurationError): self.db.connect()

    def test_schema27_to_current_migration_preserves_existing_bytes(self) -> None:
        import sqlite3
        from importlib.resources import files
        path = Path(self.tmp.name) / "schema27.db"
        with sqlite3.connect(path) as connection:
            for item in sorted(files("forgecommand").joinpath("migrations").iterdir(), key=lambda item: item.name):
                if int(item.name.split("_", 1)[0]) <= 27: connection.executescript(item.read_text())
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 27)
        old = Database(path)
        legacy = AdapterEvidenceLedger(old); saved = legacy.append_assistant_profile(profile(), actor="operator", reason="legacy")
        before = old.query("SELECT payload_json,payload_sha256 FROM assistant_adapter_profiles WHERE adapter_id='codex-default-v1'")[0]
        old.migrate()
        self.assertEqual(old.query("PRAGMA user_version")[0][0], CURRENT_SCHEMA_VERSION)
        self.assertEqual(tuple(before), tuple(old.query("SELECT payload_json,payload_sha256 FROM assistant_adapter_profiles WHERE adapter_id='codex-default-v1'")[0]))
        self.assertEqual(saved, profile().digest)
        self.assertEqual(old.query("SELECT count(*) AS n FROM assistant_process_bindings")[0]["n"], 0)
        self.assertEqual(old.query("SELECT count(*) AS n FROM assistant_absence_clearances")[0]["n"], 0)

    def test_schema28_verifier_failure_rolls_back_to_schema27(self) -> None:
        import sqlite3
        from importlib.resources import files
        from unittest.mock import patch
        path = Path(self.tmp.name) / "rollback-schema27.db"
        with sqlite3.connect(path) as connection:
            for item in sorted(files("forgecommand").joinpath("migrations").iterdir(), key=lambda item: item.name):
                if int(item.name.split("_", 1)[0]) <= 27:
                    connection.executescript(item.read_text())
        with patch.object(Database, "_verify_assistant_cancellation_shape", side_effect=ConfigurationError("forced verifier failure")):
            with self.assertRaises(ConfigurationError):
                Database(path).migrate()
        with sqlite3.connect(path) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 27)
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assistant_process_bindings'").fetchone())

    def test_schema28_replay_failure_rolls_back_to_schema27(self) -> None:
        import sqlite3
        from importlib.resources import files
        from unittest.mock import patch
        path = Path(self.tmp.name) / "rollback-replay-schema27.db"
        with sqlite3.connect(path) as connection:
            for item in sorted(files("forgecommand").joinpath("migrations").iterdir(), key=lambda item: item.name):
                if int(item.name.split("_", 1)[0]) <= 27:
                    connection.executescript(item.read_text())
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('preserve','bytes','now')")
        with patch.object(Database, "_verify_assistant_cancellation_replay", side_effect=ConfigurationError("forced replay failure")):
            with self.assertRaises(ConfigurationError):
                Database(path).migrate()
        with sqlite3.connect(path) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 27)
            self.assertEqual(connection.execute("SELECT value FROM controller_metadata WHERE key='preserve'").fetchone()[0], "bytes")
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assistant_process_bindings'").fetchone())
