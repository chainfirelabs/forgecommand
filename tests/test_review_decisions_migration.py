"""Schema 35: the append-only review decision ledger."""
from __future__ import annotations

import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import drop_schema35_objects


class SchemaThirtyFiveMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('probe','kept','now')")
            drop_schema35_objects(connection)
            connection.execute("PRAGMA user_version=34")

    def backups(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.pre-v34-*.sqlite"))

    def test_upgrade_adds_the_ledger_keeps_existing_data_and_makes_a_verified_backup(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("kept", connection.execute("SELECT value FROM controller_metadata WHERE key='probe'").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM review_decisions").fetchone()[0])
            self.assertTrue(connection.execute("SELECT COUNT(*) FROM automated_reviews").fetchone()[0] == 0, "the compatibility table is untouched")
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(34, connection.execute("PRAGMA user_version").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(1, len(self.backups()))
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 35)

    def test_failing_step_leaves_v34_and_a_verified_backup(self) -> None:
        with patch.object(Database, "_verify_review_decisions_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-35 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(34, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='review_decisions'").fetchone())
            self.assertEqual("kept", connection.execute("SELECT value FROM controller_metadata WHERE key='probe'").fetchone()[0])
        self.assertEqual(1, len(self.backups()))
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_edited_035_script_is_refused_before_anything_changes(self) -> None:
        scripts = Path(self.temp.name) / "scripts"
        shutil.copytree(Path(database_module.__file__).parent / "migrations", scripts)
        with (scripts / "035_review_decisions.sql").open("a", encoding="utf-8") as handle:
            handle.write("\nDROP TABLE leases;\n")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "035 does not match its pinned digest"):
                Database(self.path).migrate()
        self.assertEqual([], self.backups())

    def test_plan_entry_and_open_verifiers_detect_a_weakened_ledger(self) -> None:
        self.assertTrue(MIGRATION_STEPS[35].atomic and MIGRATION_STEPS[35].verifiers)
        self.assertIn(35, MIGRATION_DIGESTS)
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            sql = connection.execute("SELECT sql FROM sqlite_master WHERE name='review_decisions_immutable_update'").fetchone()[0]
            connection.execute("DROP TRIGGER review_decisions_immutable_update")
        with self.assertRaisesRegex(ConfigurationError, "schema-35"):
            Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute(sql)
            table = connection.execute("SELECT sql FROM sqlite_master WHERE name='review_decisions'").fetchone()[0]
            weaker = table.replace("CHECK(mode NOT IN ('DETERMINISTIC_ONLY','NO_MODEL_REVIEW') OR (human_gated=1 AND reviewer_provider IS NULL AND reviewer_identity_digest IS NULL AND reviewer_session_id IS NULL AND reviewer_adapter_id IS NULL)),", "")
            self.assertNotEqual(table, weaker)
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("ALTER TABLE review_decisions RENAME TO review_decisions_old")
            connection.execute(weaker)
            connection.execute("DROP TABLE review_decisions_old")
        with self.assertRaisesRegex(ConfigurationError, "schema-35"):
            Database(self.path).migrate()


if __name__ == "__main__":
    unittest.main()
