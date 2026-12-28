"""Schema 70 (FC-28, D-084): the four job-callback tables.

A fresh install and an upgrade from 69 end with the same shape; the upgrade touches no existing row and adds only empty tables after a verified backup; the downgrade helper removes exactly the new
objects; the shape verifier refuses a file whose columns, CHECKs, foreign keys, indexes or triggers were weakened; and an older build refuses the newer file.
"""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA68_70_OBJECTS, SCHEMA71_72_TABLES, SCHEMA75_CHANGED_KEYS, SCHEMA90_NEW_KEYS, drop_schema70_objects
from tests.test_schema_upgrade_equivalence import _migrate_to as _scripts_to, _snapshot

TABLES = {"job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries"}
SCRIPT = Path(database_module.__file__).parent / "migrations" / "070_job_callbacks.sql"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def historical(path: Path, version: int) -> None:
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _scripts_to(path, version)


def rows(path: Path) -> dict[str, list]:
    with closing(sqlite3.connect(path)) as connection:
        names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {name: connection.execute(f"SELECT * FROM {name}").fetchall() for name in names}


class JobCallbackMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "controller.sqlite3"

    def test_the_step_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[70])
        self.assertTrue(MIGRATION_STEPS[70].atomic)
        self.assertEqual(("_verify_job_callbacks_shape",), MIGRATION_STEPS[70].verifiers)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 70;"))

    def test_a_fresh_install_has_the_four_tables_at_version_71(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])      # (the schema-71 work-project tables follow these)
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
        self.assertTrue(TABLES <= names)
        self.assertTrue(SCHEMA68_70_OBJECTS >= {name for name in names if name.startswith("job_callback")})
        self.assertEqual({name for name in names if name.startswith("job_callback")}, {name for name in SCHEMA68_70_OBJECTS if name.startswith("job_callback")})

    def test_the_upgrade_from_69_keeps_every_row_adds_only_empty_tables_and_writes_a_backup(self) -> None:
        historical(self.path, 69)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO policy_profiles VALUES('preserved','1.0','1','{}','now')")
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('example-automation','automation','2026-10-26T00:00:00+00:00','test')")
            connection.commit()
        before = rows(self.path)
        self.assertFalse(TABLES & set(before))
        Database(self.path).migrate()
        after = rows(self.path)
        self.assertEqual(before, {name: value for name, value in after.items() if name in before})
        self.assertEqual(TABLES | set(SCHEMA71_72_TABLES), set(after) - set(before))      # (a file at 69 also gets the schema-71 tables, which follow)
        self.assertTrue(all(not after[name] for name in TABLES))
        backup, = self.root.glob("controller.sqlite3.pre-v69-*.sqlite")
        self.assertEqual(before, rows(backup))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())

    def test_the_downgrade_helper_removes_exactly_the_new_objects_and_the_upgrade_restores_the_fresh_shape(self) -> None:
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema70_objects(connection)
            connection.execute("PRAGMA user_version=69")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual(TABLES | set(SCHEMA71_72_TABLES), {table for (kind, name), (table, _sql) in fresh.items() if (kind, name) not in gone and kind == "table"})      # (past 70 means 71 as well)
        self.assertEqual({key: value for key, value in fresh.items() if not value[0].startswith("job_callback") and value[0] not in SCHEMA71_72_TABLES and key not in SCHEMA75_CHANGED_KEYS | SCHEMA90_NEW_KEYS},
                         {key: value for key, value in gone.items() if key not in SCHEMA75_CHANGED_KEYS})      # (the rebuilt ui_layouts differs only in its page list)
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

    def tampered(self, name: str, old: str, new: str) -> Path:
        """A current database whose stored definition of ``name`` has ``old`` replaced by ``new`` (as a hand edit or a bad restore could leave it)."""
        path = self.root / (hashlib.sha256((name + old + new).encode()).hexdigest()[:12] + ".sqlite3")
        Database(path).migrate()
        with closing(sqlite3.connect(path)) as connection:
            self.assertIn(old, connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0])
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute("UPDATE sqlite_master SET sql=replace(sql,?,?) WHERE name=?", (old, new, name))
            connection.execute("PRAGMA writable_schema=OFF")
            connection.commit()
        return path

    def test_the_verifier_refuses_a_weakened_definition(self) -> None:
        for name, old, new in (
                ("job_callback_registrations", "json_array_length(hosts_json) BETWEEN 1 AND 5", "json_array_length(hosts_json)>=0"),
                ("job_callback_registrations", "state IN ('active','disabled')", "state IN ('active','disabled','other')"),
                ("job_callback_registrations", "allow_http IN (0,1)", "allow_http>=0"),
                ("job_callback_secrets", "(retired_at IS NULL AND sealed_json IS NOT NULL) OR (retired_at IS NOT NULL AND sealed_json IS NULL)", "1"),
                ("job_callback_secrets", "REFERENCES job_callback_registrations(principal_id)", ""),
                ("job_callbacks", "transport IN ('https','http')", "transport IN ('https','http','ftp')"),
                ("job_callbacks", "needs_human_count BETWEEN 0 AND 10", "needs_human_count>=0"),
                ("job_callbacks", "length(CAST(url_sealed AS BLOB)) <= 8192", "length(url_sealed)>=0"),
                ("job_callbacks", "json_type(url_sealed)='object'", "json_type(url_sealed)='array'"),
                ("job_callbacks", "REFERENCES external_jobs(job_id)", ""),
                ("job_callback_deliveries", "event IN ('job.finished','job.needs_human')", "event IN ('job.finished','job.needs_human','job.other')"),
                ("job_callback_deliveries", "attempts BETWEEN 0 AND 4", "attempts>=0"),
                ("job_callback_deliveries", "CHECK((state='pending') = (next_attempt_at IS NOT NULL))", "CHECK(1)"),
                ("job_callback_deliveries", "'registration_retired','no_secret'", "'registration_retired','no_secret','anything'"),
                ("job_callback_deliveries", "CHECK(event<>'job.finished' OR ordinal=1)", "CHECK(1)"),
                ("job_callbacks_open_idx", "(finished, checked_at)", "(finished)"),
                ("job_callback_deliveries_due_idx", "(state, next_attempt_at)", "(state)"),
                ("job_callback_secrets_principal_idx", "(principal_id, created_at)", "(principal_id)"),
                ("job_callback_deliveries_no_delete", "BEFORE DELETE", "AFTER DELETE"),
                ("job_callbacks_no_delete", "RAISE(ABORT,'job callback rows are never deleted')", "RAISE(IGNORE)"),
                ("job_callback_deliveries_identity", "NEW.body IS NOT OLD.body", "0"),
                ("job_callback_deliveries_identity", "OLD.state IN ('delivered','failed','refused')", "0"),
                ("job_callback_deliveries_identity", "RAISE(ABORT,'job callback delivery identity and end state are fixed')", "RAISE(IGNORE)")):
            with self.subTest(name=name, old=old):
                with self.assertRaises(ConfigurationError):
                    Database(self.tampered(name, old, new)).connect()

    def test_the_verifier_refuses_a_missing_trigger_or_column(self) -> None:
        for statement in ("DROP TRIGGER job_callback_deliveries_identity", "DROP TRIGGER job_callback_secrets_no_delete", "DROP INDEX job_callbacks_open_idx"):
            with self.subTest(statement=statement):
                path = self.root / (hashlib.sha256(statement.encode()).hexdigest()[:12] + ".sqlite3")
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    connection.execute(statement)
                    connection.commit()
                with self.assertRaises(ConfigurationError):
                    Database(path).connect()
        path = self.root / "column.sqlite3"
        Database(path).migrate()
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("ALTER TABLE job_callbacks ADD COLUMN extra TEXT")
            connection.commit()
        with self.assertRaises(ConfigurationError):
            Database(path).connect()

    def test_an_older_build_refuses_schema_70(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 69]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 69):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()


if __name__ == "__main__":
    unittest.main()
