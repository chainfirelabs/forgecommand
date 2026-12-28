"""Schema 33 (capacity pools): upgrade keeps claims, failure safety, immutability, verification."""
from __future__ import annotations

import json
import shutil
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import capacity, database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import drop_schema33_objects
from tests.test_machine_dispatch import MachineFixture


from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.assume_qualified_dispatch()  # D-013: these tests are not about qualification


class SchemaThirtyThreeMigrationTests(MachineFixture):
    def setUp(self) -> None:
        super().setUp()
        self.onboard()
        self.dispatch_next = lambda name: self.controller.dispatch_task(self.plan_task(name))
        self.dispatch_next("pre-upgrade")
        del self.controller
        self.path = Path(next(self.root.rglob("controller.sqlite3")))
        with sqlite3.connect(self.path) as connection:
            connection.commit()
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            drop_schema33_objects(connection)
            connection.execute("PRAGMA user_version=32")

    def backups(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.pre-v32-*.sqlite"))

    def claim_rows(self) -> list[tuple]:
        with sqlite3.connect(self.path) as connection:
            return [tuple(row) for row in connection.execute("SELECT claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,released_at,machine_id FROM capability_claims ORDER BY claim_id")]

    def test_upgrade_keeps_existing_claims_with_unknown_vectors_and_makes_a_backup(self) -> None:
        before = self.claim_rows()
        self.assertEqual(1, len(before))
        Database(self.path).migrate()
        self.assertEqual(before, self.claim_rows())
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual([(None, None)], list(connection.execute("SELECT dimension_vector_json,capacity_policy_digest FROM capability_claims")))
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM capacity_policy_activations").fetchone()[0])
        self.assertEqual(1, len(self.backups()))
        self.assertEqual(0o600, stat.S_IMODE(self.backups()[0].stat().st_mode))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(32, connection.execute("PRAGMA user_version").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(1, len(self.backups()))

    def test_legacy_claims_count_toward_pools_by_machine_and_slots(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute("SELECT slots,machine_id,dimension_vector_json FROM capability_claims WHERE state='ACTIVE'").fetchall()
        vectors = [capacity.vector_from_claim(row) for row in rows]
        rules = capacity.validate_policy({"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "p", "pools": [
            {"pool_id": "m", "selector": {"machine": ["remote-one"]}, "group_by": [], "limit": 1, "on_unknown": "refuse"}]})
        with self.assertRaises(capacity.CapacityRefusal):
            capacity.check_claim(rules, capacity.make_vector({"global": "all", "machine": "remote-one"}, slots=1), vectors)

    def test_failing_033_leaves_v32_intact_and_a_verified_backup(self) -> None:
        before = self.claim_rows()
        with patch.object(Database, "_verify_capacity_pools_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-33 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(32, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='capacity_policy_activations'").fetchone())
            self.assertFalse(any(row[1] == "dimension_vector_json" for row in connection.execute("PRAGMA table_info(capability_claims)")))
        self.assertEqual(before, self.claim_rows())
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(32, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_edited_033_script_is_refused_before_anything_changes(self) -> None:
        scripts = self.root / "scripts"
        shutil.copytree(Path(database_module.__file__).parent / "migrations", scripts)
        with (scripts / "033_capacity_pools.sql").open("a", encoding="utf-8") as handle:
            handle.write("\nDROP TABLE leases;\n")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "033 does not match its pinned digest"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(32, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual([], self.backups())

    def test_plan_entry_digest_and_verifier_detection(self) -> None:
        self.assertTrue(MIGRATION_STEPS[33].atomic and MIGRATION_STEPS[33].verifiers)
        self.assertIn(33, MIGRATION_DIGESTS)
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,?,?,?)",
                                   ("a" * 64, "VALID", "{}", "file", "r", "now", "op"))
                connection.execute("UPDATE capacity_policy_activations SET reason='x'")
            connection.rollback()
            for bad in (("a" * 64, "VALID", None, "file"), ("a" * 64, "INVALID", "{}", "file"), ("short", "VALID", "{}", "file"), ("a" * 64, "VALID", "{}", "elsewhere"), ("a" * 64, "OTHER", "{}", "file")):
                with self.subTest(bad), self.assertRaises(sqlite3.IntegrityError):
                    connection.execute("INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,'r','now','op')", bad)
            connection.execute("DROP TRIGGER capacity_policy_activations_immutable_delete")
            connection.commit()
        with self.assertRaisesRegex(ConfigurationError, "schema-33"):
            Database(self.path).migrate()


if __name__ == "__main__":
    unittest.main()
