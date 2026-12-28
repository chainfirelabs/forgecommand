"""Schema 32 (result transfers): upgrade, failure safety, constraints, immutability, shape verification."""
from __future__ import annotations

import shutil
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import SCHEMA32_TABLES, drop_schema32_objects

SHA = "a" * 40
DIGEST = "b" * 64


def insert_transfer(connection: sqlite3.Connection, **overrides: object) -> None:
    row = {
        "transfer_id": "transfer-1", "attempt_id": "attempt-1", "task_id": "task-1", "machine_id": "remote-one",
        "source_runner_id": "runner-1", "source_worktree_id": "wt-1", "manifest_digest": DIGEST, "base_sha": SHA,
        "remote_candidate_sha": "c" * 40, "remote_tree_sha": "d" * 40, "artifact_sha256": "e" * 64, "artifact_bytes": 10,
        "packet_sha256": "f" * 64, "state": "REQUESTED", "requested_at": "now", "requested_by": "op",
        "request_reason": "why", "updated_at": "now",
    }
    row.update(overrides)
    columns = ",".join(row)
    connection.execute(f"INSERT INTO result_transfers({columns}) VALUES({','.join('?' * len(row))})", tuple(row.values()))


class SchemaThirtyTwoMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("INSERT INTO machine_manifest_imports(machine_id,schema_version,payload_json,payload_sha256,imported_at,imported_by,reason) VALUES('remote-one','1.0','{}',?,'now','op','why')", (DIGEST,))
            connection.commit()
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            drop_schema32_objects(connection)
            connection.execute("PRAGMA user_version=31")

    def backups(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.pre-v31-*.sqlite"))

    def test_upgrade_adds_the_tables_keeps_rows_and_makes_a_backup(self) -> None:
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 32)
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM machine_manifest_imports").fetchone()[0])
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
            self.assertTrue(set(SCHEMA32_TABLES) <= names)
        self.assertEqual(1, len(self.backups()))
        self.assertEqual(0o600, stat.S_IMODE(self.backups()[0].stat().st_mode))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(31, connection.execute("PRAGMA user_version").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(1, len(self.backups()))

    def test_failing_032_leaves_v31_intact_and_a_verified_backup(self) -> None:
        with patch.object(Database, "_verify_result_transfers_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-32 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(31, connection.execute("PRAGMA user_version").fetchone()[0])
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
            self.assertFalse(names & set(SCHEMA32_TABLES))
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM machine_manifest_imports").fetchone()[0])
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(31, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_edited_032_script_is_refused_before_anything_changes(self) -> None:
        scripts = Path(self.temp.name) / "scripts"
        shutil.copytree(Path(database_module.__file__).parent / "migrations", scripts)
        with (scripts / "032_result_transfers.sql").open("a", encoding="utf-8") as handle:
            handle.write("\nDROP TABLE leases;\n")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "032 does not match its pinned digest"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(31, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual([], self.backups())

    def test_plan_entry_and_digest_exist_for_032(self) -> None:
        self.assertIn(32, MIGRATION_STEPS)
        self.assertTrue(MIGRATION_STEPS[32].atomic and MIGRATION_STEPS[32].verifiers)
        self.assertIn(32, MIGRATION_DIGESTS)


class ResultTransferTableTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)

    def test_state_machine_and_shape_constraints(self) -> None:
        for state in ("REQUESTED", "RECEIVED", "QUARANTINED", "VERIFIED"):
            insert_transfer(self.connection, transfer_id=f"t-{state}", artifact_sha256=("1" if state == "REQUESTED" else "2" if state == "RECEIVED" else "3" if state == "QUARANTINED" else "4") * 64, state=state)
        insert_transfer(self.connection, transfer_id="t-rej", artifact_sha256="5" * 64, state="REJECTED", rejection_code="TRUNCATED")
        for overrides in (
            {"state": "BOGUS"}, {"machine_id": "local"}, {"manifest_digest": "X" * 64}, {"base_sha": "abc"},
            {"artifact_bytes": -1}, {"state": "REJECTED"}, {"rejection_code": "X"},  # code without REJECTED state
            {"quarantine_ref": "refs/heads/main"}, {"remote_candidate_sha": "zz"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(sqlite3.IntegrityError):
                insert_transfer(self.connection, transfer_id="t-bad", artifact_sha256="9" * 64, **overrides)

    def test_attempt_and_artifact_digest_are_unique(self) -> None:
        insert_transfer(self.connection)
        with self.assertRaises(sqlite3.IntegrityError):
            insert_transfer(self.connection, transfer_id="transfer-2")
        insert_transfer(self.connection, transfer_id="transfer-3", attempt_id="attempt-2")  # same artifact, other attempt

    def test_identity_is_immutable_but_state_advances_and_verified_is_terminal(self) -> None:
        insert_transfer(self.connection)
        for column, value in (("attempt_id", "other"), ("manifest_digest", "0" * 64), ("artifact_sha256", "0" * 64), ("machine_id", "m2"), ("remote_tree_sha", "9" * 40)):
            with self.subTest(column=column), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                self.connection.execute(f"UPDATE result_transfers SET {column}=?", (value,))
        self.connection.execute("UPDATE result_transfers SET state='RECEIVED',received_at='now'")
        self.connection.execute("UPDATE result_transfers SET state='VERIFIED',local_candidate_sha=?", ("7" * 40,))
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            self.connection.execute("UPDATE result_transfers SET state='REQUESTED'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            self.connection.execute("DELETE FROM result_transfers")

    def test_events_are_append_only_and_bounded(self) -> None:
        insert_transfer(self.connection)
        self.connection.execute("INSERT INTO result_transfer_events(transfer_id,event_type,state,detail_json,actor,recorded_at) VALUES('transfer-1','REQUESTED','REQUESTED','{}','op','now')")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            self.connection.execute("UPDATE result_transfer_events SET actor='x'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            self.connection.execute("DELETE FROM result_transfer_events")
        for event_type, detail in (("PUSHED", "{}"), ("REQUESTED", "not json"), ("REQUESTED", '"' + "x" * 5000 + '"')):
            with self.subTest(event_type=event_type), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute("INSERT INTO result_transfer_events(transfer_id,event_type,state,detail_json,actor,recorded_at) VALUES('transfer-1',?,'REQUESTED',?,'op','now')", (event_type, detail))

    def test_verifier_detects_a_weakened_restored_database(self) -> None:
        self.connection.execute("DROP TRIGGER result_transfers_verified_terminal")
        self.connection.commit()
        with self.assertRaisesRegex(ConfigurationError, "schema-32"):
            Database(self.path).migrate()


if __name__ == "__main__":
    unittest.main()
