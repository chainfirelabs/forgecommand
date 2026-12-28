"""FC-22.2: migration 064 adds ``ui_layouts``, where a person's saved arrangement of the Agent Map is kept (presentation data, updated in place).

* An upgrade from a genuine schema-63 file leaves every existing row alone, ends with the one table exactly as a fresh install, and writes the verified pre-upgrade backup first.
* The table keeps one row for each person, project and page; the checks hold (the page, the version, the layout object and its size, the lengths); unlike the ledgers it can be updated and deleted from.
* The schema-shape verifier refuses a missing table, a missing column and a lost check; a build that does not know schema 64 refuses the file.
* A backup of the database holds the table and its rows, and a restore returns them.
"""
from __future__ import annotations

import hashlib
import json
import shutil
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
from tests.schema_downgrade import drop_schema64_objects, SCHEMA71_72_TABLES
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql

SCRIPT = Path(database_module.__file__).parent / "migrations" / "064_ui_layouts.sql"
COLUMNS = "owner_id,project_id,page,layout_json,version,updated_at"
INSERT = f"INSERT INTO ui_layouts({COLUMNS}) VALUES(?,?,?,?,?,?)"
ROW = ("acc-0123456789abcdef", "example/example-project", "agent-map", json.dumps({"task:T-1": {"x": 120, "y": 80}}), 1, "2026-10-20T12:00:00+00:00")
OBJECTS = {"ui_layouts", "sqlite_autoindex_ui_layouts_1"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _migrate_to(path: Path, version: int) -> None:
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


class Schema63File(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 63)

    def objects(self, path: Path | None = None) -> dict[str, str | None]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {name: sql for name, sql in connection.execute("SELECT name,sql FROM sqlite_master WHERE tbl_name='ui_layouts'")}

    def everything_else(self, path: Path | None = None) -> dict[str, list[tuple]]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('ui_layouts','task_hold_events','skill_fixture_runs','task_assessment_steps','assessment_run_events') ORDER BY name")]
            return {table: list(connection.execute(f"SELECT * FROM {table}")) for table in tables}


class UpgradeTests(Schema63File):
    def test_the_script_is_pinned_and_the_step_has_a_verifier(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[64])
        self.assertEqual(("_verify_ui_layouts_shape",), MIGRATION_STEPS[64].verifiers)
        self.assertTrue(MIGRATION_STEPS[64].atomic)

    def test_an_upgrade_from_schema_63_changes_no_row_and_adds_the_one_empty_table(self) -> None:
        before = self.everything_else()
        Database(self.path).migrate()
        after = self.everything_else()
        self.assertEqual(before, {name: rows for name, rows in after.items() if name in before})
        self.assertTrue(all(not rows for name, rows in after.items() if name not in before), "later migrations add only empty ledgers")
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM ui_layouts").fetchone()[0])

    def test_the_pre_upgrade_backup_is_written_first_and_has_no_table(self) -> None:
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v63-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(63, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual({}, self.objects(backup))

    def test_an_upgrade_equals_a_fresh_install(self) -> None:
        Database(self.path).migrate()
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        upgraded, new = self.objects(), self.objects(fresh)
        self.assertEqual(set(upgraded), set(new))
        for name in new:
            self.assertEqual(_normalize_sql(new[name]), _normalize_sql(upgraded[name]), name)

    def test_an_older_build_refuses_schema_64(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 63]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 63):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(INSERT, ROW)
            connection.commit()
        current_rows = self.everything_else()
        newer_tables = {"runtime_questions", "request_cloud_events", "plan_cloud_origins", "job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries", *SCHEMA71_72_TABLES}
        self.assertTrue(all(not rows for name, rows in current_rows.items() if name in newer_tables), "newer fixture ledgers start empty")
        kept = {name: rows for name, rows in current_rows.items() if name not in newer_tables}
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema64_objects(connection)      # (past 64 means 65 and 66 as well)
            connection.execute("PRAGMA user_version=63")
            connection.commit()
        self.assertEqual({}, self.objects())
        self.assertEqual(kept, self.everything_else())
        Database(self.path).migrate()
        self.assertEqual(OBJECTS, set(self.objects()))


class TableTests(Schema63File):
    def setUp(self) -> None:
        super().setUp()
        Database(self.path).migrate()

    def run_sql(self, sql: str, *parameters: object, seed: bool = True) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            if seed:
                connection.execute(INSERT, ROW)
            connection.execute(sql, parameters)
            connection.commit()

    def test_a_layout_can_be_inserted_read_back_updated_and_deleted(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(INSERT, ROW)
            self.assertEqual(ROW, tuple(connection.execute(f"SELECT {COLUMNS} FROM ui_layouts").fetchone()))
            connection.execute("UPDATE ui_layouts SET version=2, layout_json='{}'")      # (presentation data, not a ledger: it is changed in place)
            self.assertEqual((2, "{}"), tuple(connection.execute("SELECT version,layout_json FROM ui_layouts").fetchone()))
            connection.execute("DELETE FROM ui_layouts")
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM ui_layouts").fetchone()[0])

    def test_the_checks_hold(self) -> None:
        bad = {"an empty owner": (0, ""), "a long owner": (0, "o" * 201), "a long project": (1, "p" * 201), "another page": (2, "work"), "not json": (3, "{nope"),
               "an array": (3, "[]"), "a version of 0": (4, 0), "a long layout": (3, json.dumps({"k": "v" * 66000})), "a short time": (5, "now")}
        for name, (index, value) in bad.items():
            row = list(ROW)
            row[index] = value
            with self.subTest(name), self.assertRaises(sqlite3.IntegrityError):
                with closing(sqlite3.connect(self.path)) as connection:
                    connection.execute(INSERT, row)

    def test_there_is_one_row_for_each_person_project_and_page(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.run_sql(INSERT, *ROW)                                   # (the same person, project and page)
        self.run_sql(INSERT, "acc-0123456789abcdef", "", "agent-map", "{}", 1, "2026-10-20T12:00:00+00:00")      # (the view of all projects is its own row)
        self.run_sql(INSERT, "acc-fedcba9876543210", "example/example-project", "agent-map", "{}", 1, "2026-10-20T12:00:00+00:00", seed=False)      # (another person)


class VerifierTests(Schema63File):
    def test_a_missing_table_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema64_objects(connection, keep_newer=True)
        with self.assertRaisesRegex(ConfigurationError, "ui layouts shape is incomplete"):
            Database(self.path).migrate()

    def test_a_missing_column_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("ALTER TABLE ui_layouts ADD COLUMN extra TEXT")
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()

    def test_a_lost_check_is_refused(self) -> None:
        Database(self.path).migrate()
        sql = self.objects()["ui_layouts"].replace("CHECK(page IN ('agent-map','sidebar-folders'))", "")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executescript("ALTER TABLE ui_layouts RENAME TO ui_layouts_old;")
            connection.executescript(sql + ";")
        with self.assertRaisesRegex(ConfigurationError, "ui layouts checks"):
            Database(self.path).migrate()


class BackupTests(Schema63File):
    def test_a_backup_holds_the_table_and_its_rows_and_a_restore_returns_them(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(INSERT, ROW)
            connection.commit()
        backup = Database(self.path).backup(Path(self.temp.name) / "backup.sqlite3")
        with closing(sqlite3.connect(backup)) as connection:
            self.assertEqual(OBJECTS, {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE tbl_name='ui_layouts'")})
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM ui_layouts").fetchone()[0])
        restored = Path(self.temp.name) / "restored.sqlite3"
        shutil.copy(backup, restored)
        Database(restored).migrate()
        with closing(sqlite3.connect(restored)) as connection:
            self.assertEqual(ROW, tuple(connection.execute(f"SELECT {COLUMNS} FROM ui_layouts").fetchone()))


if __name__ == "__main__":
    unittest.main()
