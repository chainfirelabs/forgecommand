"""Schema 38: audit correlation columns, indexes, and the append-only audit log."""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, CORRELATION_KEYS, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import SCHEMA38_COLUMNS, drop_schema38_objects

MIGRATION = Path(database_module.__file__).parent / "migrations" / "038_audit_correlation.sql"


class SchemaThirtyEightMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('probe','kept','now')")
            drop_schema38_objects(connection)
            connection.execute(
                "INSERT INTO audit_events(occurred_at,actor,event_type,reason,policy_version,controller_version,details_json) VALUES('then','a','OLD','r','p','v','{}')")
            connection.execute("PRAGMA user_version=37")

    def backups(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.pre-v37-*.sqlite"))

    def test_upgrade_adds_columns_keeps_old_rows_null_and_makes_a_verified_backup(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            columns = {row[1] for row in connection.execute("PRAGMA table_info(audit_events)")}
            self.assertTrue(set(CORRELATION_KEYS) <= columns)
            row = connection.execute(f"SELECT {','.join(CORRELATION_KEYS)} FROM audit_events WHERE event_type='OLD'").fetchone()
            self.assertEqual((None,) * len(CORRELATION_KEYS), row)
            self.assertEqual("kept", connection.execute("SELECT value FROM controller_metadata WHERE key='probe'").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(37, connection.execute("PRAGMA user_version").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(1, len(self.backups()))

    def test_failing_step_leaves_v37_and_a_verified_backup(self) -> None:
        with patch.object(Database, "_verify_audit_correlation_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-38 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(37, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertFalse(set(SCHEMA38_COLUMNS) & {row[1] for row in connection.execute("PRAGMA table_info(audit_events)")})
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='audit_events_immutable_update'").fetchone())
        self.assertEqual(1, len(self.backups()))
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_edited_038_script_is_refused_before_anything_changes(self) -> None:
        scripts = Path(self.temp.name) / "scripts"
        shutil.copytree(MIGRATION.parent, scripts)
        with (scripts / MIGRATION.name).open("a", encoding="utf-8") as handle:
            handle.write("\nDROP TABLE leases;\n")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "038 does not match its pinned digest"):
                Database(self.path).migrate()
        self.assertEqual([], self.backups())
        self.assertEqual(hashlib.sha256(MIGRATION.read_bytes()).hexdigest(), MIGRATION_DIGESTS[38])

    def test_audit_rows_are_append_only_and_columns_are_checked(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            for statement in ("UPDATE audit_events SET reason='forged'", "DELETE FROM audit_events"):
                with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            base = "INSERT INTO audit_events(occurred_at,actor,event_type,reason,policy_version,controller_version,details_json,%s) VALUES('t','a','E','r','p','v','{}',?)"
            for column, value in (("outcome_class", "GREAT"), ("effective_policy_digest", "short"), ("dispatch_id", ""), ("machine_id", "x" * 257)):
                with self.subTest(column), self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(base % column, (value,))
            connection.execute(base % "outcome_class", ("SUCCEEDED",))

    def test_open_verifier_detects_a_weakened_audit_log(self) -> None:
        self.assertTrue(MIGRATION_STEPS[38].atomic and MIGRATION_STEPS[38].verifiers)
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE name='audit_events_immutable_delete'").fetchone()[0]
            connection.execute("DROP TRIGGER audit_events_immutable_delete")
        with self.assertRaisesRegex(ConfigurationError, "schema-38"):
            Database(self.path).connect()
        with sqlite3.connect(self.path) as connection:
            connection.execute(trigger)
            index = connection.execute("SELECT sql FROM sqlite_master WHERE name='audit_events_machine_id_idx'").fetchone()[0]
            connection.execute("DROP INDEX audit_events_machine_id_idx")
        with self.assertRaisesRegex(ConfigurationError, "schema-38"):
            Database(self.path).connect()
        with sqlite3.connect(self.path) as connection:
            connection.execute(index)
        Database(self.path).connect().close()


if __name__ == "__main__":
    unittest.main()
