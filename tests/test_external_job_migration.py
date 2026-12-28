"""FC-21.2: migration 063 adds ``external_jobs`` and ``external_job_events``, the append-only ledger of jobs that automation principals submitted through a plan template.

* An upgrade from a genuine schema-62 file leaves every existing row alone, ends with the two tables and their objects exactly as a fresh install, and writes the verified pre-upgrade backup first.
* Neither table can be updated or deleted from; the checks hold (the id shapes, the risk, the objective length, the correlation id, the document list, the event kinds, the event size).
* The schema-shape verifier refuses a missing table, a missing column, a lost check, a lost index and a lost or changed trigger; a build that does not know schema 63 refuses the file.
* A backup of the database holds the tables and their rows, and a restore returns them.
"""
from __future__ import annotations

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
from tests.schema_downgrade import drop_schema63_objects, SCHEMA71_72_TABLES
from tests.test_plan_template_migration import INSERT as TEMPLATE_INSERT, ROW as TEMPLATE_ROW
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql

SCRIPT = Path(database_module.__file__).parent / "migrations" / "063_external_jobs.sql"
JOB_COLUMNS = "job_id,principal_id,template_id,template_version,target_kind,target_id,risk,objective,correlation_id,document_ids_json,request_id,intent_id,created_at"
JOB_INSERT = f"INSERT INTO external_jobs({JOB_COLUMNS}) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"
JOB = ("job-0123456789abcdef", "example-automation", "pt-0123456789abcdef", 1, "repository", "example-project", "LOW", "Tidy the docs", "ref-1", "[]", "rq-0123456789abcdef", "intent-1",
       "2026-10-20T09:00:00+00:00")
EVENT_INSERT = "INSERT INTO external_job_events(job_id,kind,details_json,actor,created_at) VALUES(?,?,?,?,?)"
EVENT = ("job-0123456789abcdef", "CONFIRMED_BY_TEMPLATE", "{}", "controller", "2026-10-20T09:01:00+00:00")
OBJECTS = {"external_jobs", "external_jobs_principal_idx", "external_jobs_immutable_update", "external_jobs_immutable_delete", "external_job_events", "external_job_events_job_idx",
           "external_job_events_immutable_update", "external_job_events_immutable_delete", "sqlite_autoindex_external_jobs_1", "sqlite_autoindex_external_jobs_2"}
TABLES = ("external_jobs", "external_job_events")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _migrate_to(path: Path, version: int) -> None:
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


class Schema62File(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 62)

    def objects(self, path: Path | None = None) -> dict[str, str | None]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {name: sql for name, sql in connection.execute("SELECT name,sql FROM sqlite_master WHERE tbl_name IN ('external_jobs','external_job_events')")}

    def everything_else(self, path: Path | None = None) -> dict[str, list[tuple]]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('external_jobs','external_job_events','ui_layouts','task_hold_events','skill_fixture_runs','task_assessment_steps','assessment_run_events') ORDER BY name")]
            return {table: list(connection.execute(f"SELECT * FROM {table}")) for table in tables}

    def seed(self, connection: sqlite3.Connection) -> None:
        connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('example-automation','automation','t','alex')")
        connection.execute(TEMPLATE_INSERT, TEMPLATE_ROW)
        connection.execute(JOB_INSERT, JOB)
        connection.execute(EVENT_INSERT, EVENT)
        connection.commit()


class UpgradeTests(Schema62File):
    def test_the_script_is_pinned_and_the_step_has_a_verifier(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(__import__("hashlib").sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[63])
        self.assertEqual(("_verify_external_jobs_shape",), MIGRATION_STEPS[63].verifiers)

    def test_an_upgrade_from_schema_62_changes_no_row_and_adds_the_two_empty_tables(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('example-automation','automation','t','alex')")
            connection.execute(TEMPLATE_INSERT, TEMPLATE_ROW)
            connection.commit()
        before = self.everything_else()
        Database(self.path).migrate()
        after = self.everything_else()
        self.assertEqual(before, {name: rows for name, rows in after.items() if name in before})
        self.assertTrue(all(not rows for name, rows in after.items() if name not in before), "later migrations add only empty ledgers")
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            for table in TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

    def test_the_pre_upgrade_backup_is_written_first_and_has_no_tables(self) -> None:
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v62-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(62, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual({}, self.objects(backup))

    def test_an_upgrade_equals_a_fresh_install(self) -> None:
        Database(self.path).migrate()
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        upgraded, new = self.objects(), self.objects(fresh)
        self.assertEqual(set(upgraded), set(new))
        for name in new:
            self.assertEqual(_normalize_sql(new[name]), _normalize_sql(upgraded[name]), name)

    def test_an_older_build_refuses_schema_63(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 62]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 62):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.seed(connection)
        current_rows = self.everything_else()
        newer_tables = {"runtime_questions", "request_cloud_events", "plan_cloud_origins", "job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries", *SCHEMA71_72_TABLES}
        self.assertTrue(all(not rows for name, rows in current_rows.items() if name in newer_tables), "newer fixture ledgers start empty")
        kept = {name: rows for name, rows in current_rows.items() if name not in newer_tables}
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema63_objects(connection)
            connection.execute("PRAGMA user_version=62")
            connection.commit()
        self.assertEqual({}, self.objects())
        self.assertEqual(kept, self.everything_else())
        Database(self.path).migrate()
        self.assertEqual(OBJECTS, set(self.objects()))


class LedgerTests(Schema62File):
    def setUp(self) -> None:
        super().setUp()
        Database(self.path).migrate()

    def run_sql(self, sql: str, *parameters: object, seed: bool = True) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            if seed:
                self.seed(connection)
            connection.execute(sql, parameters)
            connection.commit()

    def test_a_job_and_its_events_can_be_inserted_and_read_back(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            self.seed(connection)
            self.assertEqual(JOB, tuple(connection.execute(f"SELECT {JOB_COLUMNS} FROM external_jobs").fetchone()))
            self.assertEqual("CONFIRMED_BY_TEMPLATE", connection.execute("SELECT kind FROM external_job_events").fetchone()[0])

    def test_no_row_of_either_table_can_be_updated_or_deleted(self) -> None:
        for sql in ("UPDATE external_jobs SET risk='HIGH'", "DELETE FROM external_jobs", "UPDATE external_job_events SET kind='HELD_FOR_PERSON'", "DELETE FROM external_job_events"):
            with self.subTest(sql=sql), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                with closing(sqlite3.connect(self.path)) as connection:
                    connection.execute("PRAGMA foreign_keys=ON")
                    if connection.execute("SELECT COUNT(*) FROM external_jobs").fetchone()[0] == 0:
                        self.seed(connection)
                    connection.execute(sql)

    def test_the_checks_hold(self) -> None:
        bad = {"job id": (0, "job-xyz"), "risk": (6, "EXTREME"), "empty objective": (7, ""), "long objective": (7, "x" * 4001), "correlation id": (8, "has space"),
               "documents not a list": (9, "{}"), "request id": (10, "rq-1"), "target kind": (4, "folder")}
        for name, (index, value) in bad.items():
            row = list(JOB)
            row[index] = value
            with self.subTest(name), self.assertRaises(sqlite3.IntegrityError):
                with closing(sqlite3.connect(self.path)) as connection:
                    connection.execute("PRAGMA foreign_keys=ON")
                    connection.execute("INSERT OR IGNORE INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('example-automation','automation','t','alex')")
                    connection.execute("INSERT OR IGNORE INTO plan_templates(" + "template_id,version,principal_id,target_kind,target_id,member_ids_json,spec_json,spec_sha256,expires_at,confirmed_at,confirmed_by,confirmed_by_account,intent_id"
                                       + ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", TEMPLATE_ROW)
                    connection.execute(JOB_INSERT, row)

    def test_a_job_needs_a_stored_template_version_and_an_unused_request(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.run_sql(JOB_INSERT, *JOB, seed=False)      # (no template, no principal)
        with self.assertRaises(sqlite3.IntegrityError):
            self.run_sql(JOB_INSERT, *(("job-1123456789abcdef",) + JOB[1:]))      # (the request already has a job)

    def test_an_event_names_a_known_kind_a_stored_job_and_stays_small(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.run_sql(EVENT_INSERT, "job-0123456789abcdef", "OTHER", "{}", "controller", "2026-10-20T09:01:00+00:00")
        with self.assertRaises(sqlite3.IntegrityError):
            self.run_sql(EVENT_INSERT, "job-ffffffffffffffff", "HELD_FOR_PERSON", "{}", "controller", "2026-10-20T09:01:00+00:00", seed=False)
        with self.assertRaises(sqlite3.IntegrityError):
            self.run_sql(EVENT_INSERT, "job-0123456789abcdef", "HELD_FOR_PERSON", json.dumps({"x": "y" * 9000}), "controller", "2026-10-20T09:01:00+00:00")


class VerifierTests(Schema62File):
    def refused(self, mutate: str, words: str) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executescript(mutate)
        with self.assertRaisesRegex(ConfigurationError, words):
            Database(self.path).migrate()

    def test_a_missing_table_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema63_objects(connection, keep_newer=True)
        with self.assertRaisesRegex(ConfigurationError, "external jobs shape is incomplete"):
            Database(self.path).migrate()

    def test_a_lost_trigger_is_refused(self) -> None:
        self.refused("DROP TRIGGER external_jobs_immutable_delete;", "external jobs immutable triggers are incomplete")

    def test_a_trigger_that_no_longer_refuses_is_refused(self) -> None:
        self.refused("DROP TRIGGER external_job_events_immutable_update; CREATE TRIGGER external_job_events_immutable_update BEFORE UPDATE ON external_jobs BEGIN SELECT 1; END;",
                     "immutable trigger body is not exact|immutable triggers are incomplete")

    def test_a_lost_index_is_refused(self) -> None:
        self.refused("DROP INDEX external_job_events_job_idx;", "external jobs indexes are incomplete")

    def test_a_lost_check_is_refused(self) -> None:
        Database(self.path).migrate()
        sql = self.objects()["external_jobs"].replace("CHECK(risk IN ('LOW','MEDIUM','HIGH','CRITICAL'))", "")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.executescript("ALTER TABLE external_jobs RENAME TO external_jobs_old;")
            connection.executescript(sql + ";")
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()


class BackupTests(Schema62File):
    def test_a_backup_holds_the_tables_and_their_rows_and_a_restore_returns_them(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.seed(connection)
        database = Database(self.path)
        backup = database.backup(Path(self.temp.name) / "backup.sqlite3")
        with closing(sqlite3.connect(backup)) as connection:
            self.assertEqual(OBJECTS, {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE tbl_name IN ('external_jobs','external_job_events')")})
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM external_jobs").fetchone()[0])
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM external_job_events").fetchone()[0])
        restored = Path(self.temp.name) / "restored.sqlite3"
        shutil.copy(backup, restored)
        Database(restored).migrate()
        with closing(sqlite3.connect(restored)) as connection:
            self.assertEqual(JOB, tuple(connection.execute(f"SELECT {JOB_COLUMNS} FROM external_jobs").fetchone()))


if __name__ == "__main__":
    unittest.main()
