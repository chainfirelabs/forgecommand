import copy
import json
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from forgecommand import __version__
from forgecommand.contract_ledger import ContractLedger
from forgecommand.database import Database
from forgecommand.environment_contracts import (
    EnvironmentSpec, FleetManifest, ManualPublicationRecord, QualificationEvent,
    QualificationRecord, legacy_repository_environment, payload_sha256,
)
from forgecommand.errors import ConfigurationError
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from tests.test_environment_contracts import DIGEST, environment_body, fleet_body, publication_body, qualification_body
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ContractLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "ledger.sqlite3")
        self.db.migrate()
        self.ledger = ContractLedger(self.db, audit=self.db.audit, controller_version=__version__, policy_version="test")

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _legacy_facts() -> dict[str, object]:
        return {
            "repository_id": "repo-one", "member_id": "member-one",
            "base_sha": "a" * 40, "ref": "refs/heads/main",
            "scopes": ["member-one/src/**"], "checks": ["member-one/unit"],
            "policy": {"policy_id": "policy-one", "policy_digest": "b" * 64, "ordering": "TOPOLOGICAL"},
            "risk": "LOW", "acceptance_criteria": ["member-one/pass"],
            "qualification_requirements": ["member-one/qualified"],
        }

    def _append_complete_ledger(self):
        environment = self.ledger.append_environment(EnvironmentSpec.from_object(environment_body()), actor="tester", reason="append")
        fleet = self.ledger.append_fleet(FleetManifest.from_object(fleet_body()), actor="tester", reason="append")
        qualification = self.ledger.append_qualification(QualificationRecord.from_object(qualification_body()), actor="operator-one", reason="append")
        event_payload = {"event_id": "event-replay", "event_type": "REVOKED", "actor": "tester", "reason": "test", "record_id": qualification.envelope.object_id, "record_payload_sha256": qualification.digest, "occurred_at": "2026-09-24T13:00:00+00:00", "successor_record_id": None, "successor_payload_sha256": None}
        self.ledger.append_event(QualificationEvent.from_object({"schema_version": "1.0", "object_id": "event-replay", "payload": event_payload, "payload_sha256": payload_sha256(event_payload)}), actor="tester", reason="append")
        self.ledger.append_publication(ManualPublicationRecord.from_object(publication_body()), actor="tester", reason="append")
        self.ledger.append_environment_host_binding(binding_id="binding-replay", environment_id=environment.envelope.object_id, member_id="repo-one", host_path="/ledger-replay", actor="tester", reason="bind")
        return environment, fleet, qualification

    def _supersession(self, predecessor_tool, successor_tool):
        """Append a fleet and a predecessor record, then try to supersede it with a successor that differs only in the agent tool."""
        def tool(sha):
            return {"adapter_id": RUNTIME_ADAPTER_ID, "version": "agent-tool 1.2.3", "sha256": sha}
        def record(object_id, observed, agent_tool):
            body = copy.deepcopy(qualification_body())
            body["object_id"] = body["payload"]["qualification_id"] = object_id
            body["payload"]["observed_at"] = observed
            body["payload"]["expires_at"] = "2099-01-01T00:00:00+00:00"
            if agent_tool is not None:
                body["payload"]["agent_tool"] = agent_tool
            body["payload_sha256"] = payload_sha256(body["payload"])
            return QualificationRecord.from_object(body)
        self.ledger.append_fleet(FleetManifest.from_object(fleet_body()), actor="tester", reason="append")
        original = self.ledger.append_qualification(record("qualification-one", "2026-09-24T12:00:00+00:00", None if predecessor_tool is None else tool(predecessor_tool)), actor="operator-one", reason="append")
        successor = record("qualification-two", "2026-09-24T12:30:00+00:00", None if successor_tool is None else tool(successor_tool))
        payload = {"event_id": "event-supersede", "event_type": "SUPERSEDED", "actor": "operator-one", "reason": "new observation", "record_id": original.envelope.object_id,
                   "record_payload_sha256": original.digest, "occurred_at": "2026-09-24T13:00:00+00:00", "successor_record_id": "qualification-two", "successor_payload_sha256": successor.digest}
        event = QualificationEvent.from_object({"schema_version": "1.0", "object_id": "event-supersede", "payload": payload, "payload_sha256": payload_sha256(payload)})
        return self.ledger.supersede_qualification(successor, event, actor="operator-one", reason="new observation")

    def test_a_supersession_that_changes_the_agent_tool_is_refused_as_a_changed_binding(self):
        for label, before, after in (("tool to another tool", "c" * 64, "d" * 64), ("none to a tool", None, "d" * 64), ("a tool to none", "c" * 64, None)):
            with self.subTest(label):
                self.tearDown()
                self.setUp()
                with self.assertRaisesRegex(ConfigurationError, "supersession binding changed"):
                    self._supersession(before, after)
                self.assertEqual(self.db.query("SELECT COUNT(*) AS n FROM qualification_records")[0]["n"], 1)

    def test_a_supersession_with_the_same_agent_tool_or_none_on_both_sides_is_accepted(self):
        for label, both in (("same tool", "c" * 64), ("no tool on either side", None)):
            with self.subTest(label):
                self.tearDown()
                self.setUp()
                self.assertEqual(self._supersession(both, both).envelope.object_id, "qualification-two")

    def _counts(self) -> dict[str, int]:
        tables = ("environment_specs", "environment_host_bindings", "audit_events")
        with self.db.connect() as connection:
            return {table: int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]) for table in tables}

    def test_roundtrip_idempotence_derivation_and_immutable_rows(self):
        environment = self.ledger.append_environment(EnvironmentSpec.from_object(environment_body()), actor="tester", reason="append")
        self.assertEqual(self.ledger.append_environment(environment, actor="tester", reason="retry").digest, environment.digest)
        fleet = self.ledger.append_fleet(FleetManifest.from_object(fleet_body()), actor="tester", reason="append")
        qualification = self.ledger.append_qualification(QualificationRecord.from_object(qualification_body()), actor="operator-one", reason="append")
        event_payload = {"event_id": "event-one", "event_type": "REVOKED", "actor": "tester", "reason": "test", "record_id": qualification.envelope.object_id, "record_payload_sha256": qualification.digest, "occurred_at": "2026-09-24T13:00:00+00:00", "successor_record_id": None, "successor_payload_sha256": None}
        event = {"schema_version": "1.0", "object_id": "event-one", "payload": event_payload, "payload_sha256": payload_sha256(event_payload)}
        self.ledger.append_event(QualificationEvent.from_object(event), actor="tester", reason="append")
        publication = self.ledger.append_publication(ManualPublicationRecord.from_object(publication_body()), actor="tester", reason="append")
        self.assertEqual(self.ledger.get_environment(environment.envelope.object_id).digest, environment.digest)
        self.assertEqual(self.ledger.qualification_status(qualification.envelope.object_id, fleet.envelope.object_id, now=datetime(2026, 9, 24, 14, tzinfo=UTC)), "UNAVAILABLE")
        self.assertEqual(self.ledger.publication_receipt(publication.envelope.object_id), "PENDING")
        with self.assertRaisesRegex(Exception, "immutable"):
            with self.db.transaction() as connection:
                connection.execute("UPDATE environment_specs SET reason='no' WHERE environment_id=?", (environment.envelope.object_id,))

    def test_duplicate_append_and_host_binding_do_not_change_payload_digest(self):
        first, first_bindings = legacy_repository_environment(
            repository_id="repo-one", member_id="member-one", base_sha="a" * 40,
            ref="refs/heads/main", scopes=["member-one/src/**"], checks=["member-one/unit"],
            policy={"policy_id": "policy-one", "policy_digest": "b" * 64, "ordering": "TOPOLOGICAL"},
            risk="LOW", acceptance_criteria=["member-one/pass"], qualification_requirements=["member-one/qualified"],
            host_checkout="/one",
        )
        second, second_bindings = legacy_repository_environment(
            repository_id="repo-one", member_id="member-one", base_sha="a" * 40,
            ref="refs/heads/main", scopes=["member-one/src/**"], checks=["member-one/unit"],
            policy={"policy_id": "policy-one", "policy_digest": "b" * 64, "ordering": "TOPOLOGICAL"},
            risk="LOW", acceptance_criteria=["member-one/pass"], qualification_requirements=["member-one/qualified"],
            host_checkout="/two",
        )
        self.assertEqual(first.digest, second.digest)
        self.assertNotEqual(first_bindings, second_bindings)
        stored = self.ledger.append_environment(first, source="LEGACY_ADAPTER", legacy_repository_id="repo-one", actor="tester", reason="import")
        replay = self.ledger.append_environment(second, source="LEGACY_ADAPTER", legacy_repository_id="repo-one", actor="tester", reason="retry")
        self.assertEqual(stored.digest, replay.digest)
        self.ledger.append_environment_host_binding(binding_id="binding-one", environment_id=stored.envelope.object_id, member_id="member-one", host_path="/one", actor="tester", reason="bind")
        self.ledger.append_environment_host_binding(binding_id="binding-two", environment_id=stored.envelope.object_id, member_id="member-one", host_path="/two", predecessor_binding_id="binding-one", actor="tester", reason="bind")
        self.assertEqual(self.ledger.get_environment(stored.envelope.object_id).digest, stored.digest)

    def test_all_contract_ledger_tables_are_immutable(self):
        environment = self.ledger.append_environment(EnvironmentSpec.from_object(environment_body()), actor="tester", reason="append")
        fleet = self.ledger.append_fleet(FleetManifest.from_object(fleet_body()), actor="tester", reason="append")
        qualification = self.ledger.append_qualification(QualificationRecord.from_object(qualification_body()), actor="operator-one", reason="append")
        event_payload = {"event_id": "event-immutable", "event_type": "REVOKED", "actor": "tester", "reason": "test", "record_id": qualification.envelope.object_id, "record_payload_sha256": qualification.digest, "occurred_at": "2026-09-24T13:00:00+00:00", "successor_record_id": None, "successor_payload_sha256": None}
        event = {"schema_version": "1.0", "object_id": "event-immutable", "payload": event_payload, "payload_sha256": payload_sha256(event_payload)}
        self.ledger.append_event(QualificationEvent.from_object(event), actor="tester", reason="append")
        publication = self.ledger.append_publication(ManualPublicationRecord.from_object(publication_body()), actor="tester", reason="append")
        rows = {
            "environment_specs": ("environment_id", environment.envelope.object_id),
            "fleet_manifests": ("fleet_id", fleet.envelope.object_id),
            "qualification_records": ("qualification_id", qualification.envelope.object_id),
            "qualification_events": ("event_id", "event-immutable"),
            "manual_publication_records": ("publication_id", publication.envelope.object_id),
        }
        with self.db.connect() as connection:
            for table, (column, value) in rows.items():
                with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"):
                    connection.execute(f"UPDATE {table} SET reason='tampered' WHERE {column}=?", (value,))
                with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"):
                    connection.execute(f"DELETE FROM {table} WHERE {column}=?", (value,))

    def test_reference_collision_and_normalized_binding_fail_closed(self):
        environment = self.ledger.append_environment(EnvironmentSpec.from_object(environment_body()), actor="tester", reason="append")
        collision = environment_body(); collision["payload"]["risk"] = "HIGH"; collision["payload_sha256"] = payload_sha256(collision["payload"])
        with self.assertRaises(ConfigurationError):
            self.ledger.append_environment(EnvironmentSpec.from_object(collision), actor="tester", reason="collision")
        with self.assertRaises(ConfigurationError):
            self.ledger.append_environment_host_binding(binding_id="binding-one", environment_id=environment.envelope.object_id, member_id="repo-one", host_path="relative", actor="tester", reason="binding")

    def test_legacy_import_is_atomic_idempotent_and_appends_changed_binding(self):
        facts = self._legacy_facts()
        before = self._counts()
        with self.assertRaises(ConfigurationError):
            self.ledger.import_legacy_repository_environment(host_checkout="relative", actor="tester", reason="import", **facts)
        self.assertEqual(self._counts(), before)

        first = self.ledger.import_legacy_repository_environment(host_checkout="/ledger-one", actor="tester", reason="import", **facts)
        after_first = self._counts()
        retried = self.ledger.import_legacy_repository_environment(host_checkout="/ledger-one", actor="tester", reason="retry", **facts)
        self.assertEqual(retried.digest, first.digest)
        self.assertEqual(self._counts(), after_first, "an exact retry must add no audit or binding")

        self.ledger.import_legacy_repository_environment(host_checkout="/ledger-two", actor="tester", reason="relocate", **facts)
        with self.db.connect() as connection:
            rows = list(connection.execute("SELECT binding_id,host_path,predecessor_binding_id FROM environment_host_bindings ORDER BY sequence_id"))
        self.assertEqual([row["host_path"] for row in rows], ["/ledger-one", "/ledger-two"])
        self.assertIsNone(rows[0]["predecessor_binding_id"])
        self.assertEqual(rows[1]["predecessor_binding_id"], rows[0]["binding_id"])
        self.assertNotEqual(rows[0]["binding_id"], rows[1]["binding_id"])

    def test_legacy_import_conflict_rolls_back_every_new_row_and_audit(self):
        facts = self._legacy_facts()
        item, _ = legacy_repository_environment(host_checkout=None, **facts)
        self.ledger.append_environment(item, source="NATIVE", actor="tester", reason="seed-conflict")
        before = self._counts()
        with self.assertRaisesRegex(ConfigurationError, "metadata collision"):
            self.ledger.import_legacy_repository_environment(host_checkout="/never-bound", actor="tester", reason="import", **facts)
        self.assertEqual(self._counts(), before)

    def test_replay_is_consistent_read_only_and_rejects_projection_corruption(self):
        self._append_complete_ledger()
        # SQLite may update its transient shared-memory lock map for a
        # consistent WAL snapshot.  The durable database and WAL must remain
        # byte-for-byte and timestamp unchanged.
        watched = [self.db.path, Path(str(self.db.path) + "-wal")]
        def snapshot():
            return {path: None if not path.exists() else (path.stat().st_mtime_ns, path.read_bytes()) for path in watched}
        before = snapshot()
        summary = self.ledger.replay_contract_ledger()
        self.assertEqual({key: len(value) for key, value in summary.items()}, {"environments": 1, "fleets": 1, "qualifications": 1, "events": 1, "publications": 1, "bindings": 1, "activations": 0, "confirmations": 0, "confirmation_consumptions": 0, "fleet_overrides": 0, "task_override_snapshots": 0, "task_overrides": 0, "environment_sagas": 0, "saga_members": 0})
        after = snapshot()
        # A read-only SQLite snapshot may materialize an empty WAL sidecar on
        # this platform.  It contains no durable evidence; the database and
        # any non-empty WAL must remain byte-for-byte unchanged.
        self.assertEqual(after[self.db.path], before[self.db.path], "replay must not write the database")
        if before[Path(str(self.db.path) + "-wal")] is not None:
            self.assertEqual(after[Path(str(self.db.path) + "-wal")], before[Path(str(self.db.path) + "-wal")], "replay must not change durable WAL evidence")
        else:
            sidecar = after[Path(str(self.db.path) + "-wal")]
            self.assertTrue(sidecar is None or sidecar[1] == b"")

        with self.db.connect() as connection:
            connection.execute("DROP TRIGGER qualification_records_immutable_update")
            connection.execute("UPDATE qualification_records SET suite_id='tampered' WHERE qualification_id='qualification-one'")
        with self.assertRaisesRegex(ConfigurationError, "projection|immutable"):
            self.ledger.replay_contract_ledger()

    def test_replay_rejects_host_binding_relationship_corruption(self):
        environment, _, _ = self._append_complete_ledger()
        self.ledger.append_environment_host_binding(binding_id="binding-replay-next", environment_id=environment.envelope.object_id, member_id="repo-one", host_path="/ledger-replay-next", predecessor_binding_id="binding-replay", actor="tester", reason="bind")
        with self.db.connect() as connection:
            connection.execute("DROP TRIGGER environment_host_bindings_immutable_update")
            connection.execute("UPDATE environment_host_bindings SET predecessor_binding_id='binding-replay-next' WHERE binding_id='binding-replay'")
        with self.assertRaisesRegex(ConfigurationError, "host binding chain|immutable"):
            self.ledger.replay_contract_ledger()

    def test_event_retry_rejects_damaged_sql_projection(self):
        self._append_complete_ledger()
        event_payload = {"event_id": "event-replay", "event_type": "REVOKED", "actor": "tester", "reason": "test", "record_id": "qualification-one", "record_payload_sha256": QualificationRecord.from_object(qualification_body()).digest, "occurred_at": "2026-09-24T13:00:00+00:00", "successor_record_id": None, "successor_payload_sha256": None}
        event = QualificationEvent.from_object({"schema_version": "1.0", "object_id": "event-replay", "payload": event_payload, "payload_sha256": payload_sha256(event_payload)})
        with self.db.connect() as connection:
            connection.execute("DROP TRIGGER qualification_events_immutable_update")
            connection.execute("UPDATE qualification_events SET occurred_at='2027-01-01T00:00:00+00:00' WHERE event_id='event-replay'")
        with self.assertRaisesRegex(ConfigurationError, "projection|immutable"):
            self.ledger.append_event(event, actor="tester", reason="retry")

    def test_publication_retry_rejects_damaged_sql_projection(self):
        self._append_complete_ledger()
        publication = ManualPublicationRecord.from_object(publication_body())
        with self.db.connect() as connection:
            connection.execute("DROP TRIGGER manual_publication_records_immutable_update")
            connection.execute("UPDATE manual_publication_records SET receipt_state='UNKNOWN' WHERE publication_id='publication-one'")
        with self.assertRaisesRegex(ConfigurationError, "projection|immutable"):
            self.ledger.append_publication(publication, actor="tester", reason="retry")

    def test_migration_byte_limit_and_composite_predecessors_fail_closed(self):
        # Character counts are insufficient for UTF-8 contract blobs.
        oversized = json.dumps({"text": "é" * 131_072}, ensure_ascii=False)
        self.assertLess(len(oversized), 262_144)
        self.assertGreater(len(oversized.encode("utf-8")), 262_144)
        with self.db.connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO environment_specs(environment_id,payload_sha256,schema_version,payload_json,source,legacy_repository_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?)", ("oversize-env", "f" * 64, "1.0", oversized, "NATIVE", None, "2026-09-24T12:00:00+00:00", "tester", "test"))

        environment, _, _ = self._append_complete_ledger()
        other = self.ledger.import_legacy_repository_environment(host_checkout=None, actor="tester", reason="import", **{**self._legacy_facts(), "repository_id": "repo-two", "member_id": "member-two", "scopes": ["member-two/src/**"], "checks": ["member-two/unit"], "acceptance_criteria": ["member-two/pass"], "qualification_requirements": ["member-two/qualified"]})
        binding_values = ("binding-cross", environment.envelope.object_id, "other-member", "/cross", "binding-replay", "2026-09-24T12:00:00+00:00", "tester", "test")
        with self.db.connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO environment_host_bindings(binding_id,environment_id,member_id,host_path,predecessor_binding_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?)", binding_values)
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO environment_host_bindings(binding_id,environment_id,member_id,host_path,predecessor_binding_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?)", ("binding-cross-env", other.envelope.object_id, "member-two", "/cross-env", "binding-replay", "2026-09-24T12:00:00+00:00", "tester", "test"))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO manual_publication_records(publication_id,payload_sha256,schema_version,payload_json,environment_id,repository_id,receipt_state,observed_at,expires_at,predecessor_publication_id,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", ("publication-cross", "e" * 64, "1.0", "{}", environment.envelope.object_id, "other/repository", "PENDING", "2026-09-24T12:00:00+00:00", "2026-10-01T12:00:00+00:00", "publication-one", "2026-09-24T12:00:00+00:00", "tester", "test"))

    def test_replay_accepts_independent_publication_roots_for_one_repository(self):
        self._append_complete_ledger()
        second = copy.deepcopy(publication_body())
        second["object_id"] = "publication-two"
        second["payload"]["publication_id"] = "publication-two"
        second["payload_sha256"] = payload_sha256(second["payload"])
        self.ledger.append_publication(ManualPublicationRecord.from_object(second), actor="tester", reason="independent observation")
        summary = self.ledger.replay_contract_ledger()
        self.assertEqual(summary["publications"], [ManualPublicationRecord.from_object(publication_body()).digest, ManualPublicationRecord.from_object(second).digest])
