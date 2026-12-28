"""Schema 34: the runtime profile table rebuild and the adapter enablement ledger."""
from __future__ import annotations

import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.adapter_conformance import make_plan, run_plan
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import RUNTIME_PROFILE_COLUMNS, drop_schema34_objects
from tests.test_adapter_evidence_ledger import runtime


class SchemaThirtyFourMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        database = Database(self.path)
        database.migrate()
        # A real runtime profile with a real foreign-key child: a registered conformance run that references it.
        profile = runtime()
        plan = make_plan(profile.to_object(), profile_type="RUNTIME", conformance_id="runtime-conformance")
        self.assertEqual("CONFORMANT", run_plan(plan, expected_type="RUNTIME", confirm=plan["payload_sha256"], database=self.path, actor="operator", reason="fixture")["status"])
        self.before = self.rows()
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            drop_schema34_objects(connection)
            connection.execute("PRAGMA user_version=33")
        self.assertEqual(1, len(self.before))

    def rows(self) -> list[tuple]:
        with sqlite3.connect(self.path) as connection:
            return [tuple(row) for row in connection.execute(f"SELECT {RUNTIME_PROFILE_COLUMNS} FROM runtime_adapter_profiles ORDER BY sequence_id")]

    def backups(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.pre-v33-*.sqlite"))

    def test_rebuild_preserves_every_row_digest_trigger_index_and_child_reference(self) -> None:
        # Pre-condition: the downgraded file really has the old hard-coded CHECKs.
        with sqlite3.connect(self.path) as connection:
            self.assertIn("adapter_kind='omp-acp'", "".join(connection.execute("SELECT sql FROM sqlite_master WHERE name='runtime_adapter_profiles'").fetchone()[0].split()))
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='adapter_enablement_events'").fetchone())
        Database(self.path).migrate()
        self.assertEqual(self.before, self.rows())
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())
            sql = "".join(connection.execute("SELECT sql FROM sqlite_master WHERE name='runtime_adapter_profiles'").fetchone()[0].lower().split())
            self.assertNotIn("adapter_kind='omp-acp'", sql); self.assertNotIn("adapter_protocol='acp-1'", sql)
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE tbl_name='runtime_adapter_profiles'")}
            self.assertTrue({"runtime_adapter_profile_ref_idx", "runtime_adapter_profiles_immutable_update", "runtime_adapter_profiles_immutable_delete"} <= names)
            for statement in ("UPDATE runtime_adapter_profiles SET reason='x'", "DELETE FROM runtime_adapter_profiles"):
                with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            # The child row still resolves to the rebuilt parent, and a dangling reference is still refused.
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM adapter_conformance_intents i JOIN runtime_adapter_profiles p ON p.runtime_adapter_id=i.runtime_adapter_id AND p.payload_sha256=i.runtime_adapter_digest").fetchone()[0])
            connection.execute("INSERT INTO runtime_adapter_profiles(runtime_adapter_id,payload_sha256,payload_json,schema_version,adapter_kind,adapter_protocol,recorded_at,recorded_by,reason) VALUES('other-runtime',?,'{}','1.0','any-runtime-kind','any-protocol','t','a','r')", ("c" * 64,))
            connection.rollback()
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(33, connection.execute("PRAGMA user_version").fetchone()[0])
        # Foreign keys are enforced again on normal connections after the migration step.
        with Database(self.path).transaction() as connection:
            self.assertEqual(1, connection.execute("PRAGMA foreign_keys").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(1, len(self.backups()))

    def test_failing_step_leaves_v33_untouched_with_a_verified_backup_and_foreign_keys_back_on(self) -> None:
        with patch.object(Database, "_verify_adapter_lifecycle_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-34 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(33, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='adapter_enablement_events'").fetchone())
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='runtime_adapter_profiles_v34'").fetchone())
            self.assertIn("omp-acp", connection.execute("SELECT sql FROM sqlite_master WHERE name='runtime_adapter_profiles'").fetchone()[0])
        self.assertEqual(self.before, self.rows())
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(33, connection.execute("PRAGMA user_version").fetchone()[0]); self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(self.before, self.rows())

    def test_a_rebuild_that_loses_or_alters_a_row_fails_closed(self) -> None:
        original = Database._snapshot_runtime_adapter_profiles
        def lying_snapshot(connection: sqlite3.Connection) -> None:
            original(connection)
            connection.execute("INSERT INTO temp._schema34_runtime_profile_snapshot SELECT 99,'ghost-runtime','" + "d" * 64 + "','{}','1.0','omp-acp','acp-1','t','a','r'")
        with patch.object(Database, "_snapshot_runtime_adapter_profiles", staticmethod(lying_snapshot)):
            with self.assertRaisesRegex(ConfigurationError, "did not preserve every row"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(33, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual(self.before, self.rows())
        def altering_snapshot(connection: sqlite3.Connection) -> None:
            original(connection)
            connection.execute("UPDATE temp._schema34_runtime_profile_snapshot SET reason='altered'")
        with patch.object(Database, "_snapshot_runtime_adapter_profiles", staticmethod(altering_snapshot)):
            with self.assertRaisesRegex(ConfigurationError, "did not preserve every row"):
                Database(self.path).migrate()
        self.assertEqual(self.before, self.rows())

    def test_edited_034_script_is_refused_before_anything_changes(self) -> None:
        scripts = Path(self.temp.name) / "scripts"
        shutil.copytree(Path(database_module.__file__).parent / "migrations", scripts)
        with (scripts / "034_adapter_lifecycle.sql").open("a", encoding="utf-8") as handle:
            handle.write("\nDROP TABLE leases;\n")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "034 does not match its pinned digest"):
                Database(self.path).migrate()
        self.assertEqual([], self.backups())
        self.assertEqual(self.before, self.rows())

    def test_plan_entry_and_open_verifiers_detect_a_weakened_enablement_ledger(self) -> None:
        self.assertTrue(MIGRATION_STEPS[34].atomic and MIGRATION_STEPS[34].verifiers)
        self.assertIn(34, MIGRATION_DIGESTS)
        Database(self.path).migrate()
        for name in ("adapter_enablement_events_immutable_update", "adapter_enablement_events_gate_insert", "runtime_adapter_profiles_immutable_delete"):
            with sqlite3.connect(self.path) as connection:
                sql = connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0]
                connection.execute(f"DROP TRIGGER {name}")
            with self.subTest(name), self.assertRaisesRegex(ConfigurationError, "schema-(26|34)"):
                Database(self.path).migrate()
            with sqlite3.connect(self.path) as connection:
                connection.execute(sql)
        Database(self.path).migrate()

    def test_enablement_events_must_reference_a_registered_profile_digest(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                connection.execute("INSERT INTO adapter_enablement_events(event_id,payload_sha256,payload_json,event_type,adapter_id,adapter_digest,implementation_id,actor,reason,recorded_at) VALUES('e',?,'{}','REMOVED','nobody',?,'i','a','r','t')", ("a" * 64, "b" * 64))


if __name__ == "__main__":
    unittest.main()
