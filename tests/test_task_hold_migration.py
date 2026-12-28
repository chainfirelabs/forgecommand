"""FC-22.3: migration 065 adds ``task_hold_events``, the append-only ledger of a person's holds on a task.

* An upgrade from a genuine schema-64 file leaves every existing row alone, ends with the one table, its index and its two triggers exactly as a fresh install, and writes the verified
  pre-upgrade backup first.
* The ledger is immutable (UPDATE and DELETE are refused), refers to a task, and keeps its checks (the kind, the mode that goes with it, the lengths).
* The schema-shape verifier refuses a missing table, a missing column, a lost check and a missing or altered trigger; a build that does not know schema 65 refuses the file.
* A backup of the database holds the table and its rows, and a restore returns them.
"""
from __future__ import annotations

import hashlib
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
from tests.schema_downgrade import drop_schema65_objects, SCHEMA71_72_TABLES
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql

SCRIPT = Path(database_module.__file__).parent / "migrations" / "065_task_holds.sql"
COLUMNS = "task_id,kind,mode,reason,actor,intent_id,created_at"
INSERT = f"INSERT INTO task_hold_events({COLUMNS}) VALUES(?,?,?,?,?,?,?)"
OBJECTS = {"task_hold_events", "task_hold_events_task_idx", "task_hold_events_immutable_update", "task_hold_events_immutable_delete"}
SEED_TASK = ("T-hold", "example/example-project", "QUEUED", "an objective", 100, "LOW", "none", "[]", "[]", 3, 0, "2026-10-20T12:00:00+00:00", "2026-10-20T12:00:00+00:00")
HOLD = ("T-hold", "HOLD", "FINISH_STEP", "waiting for the design", "person", "intent-0123", "2026-10-20T12:00:00+00:00")
RELEASE = ("T-hold", "RELEASE", None, "", "person", "intent-0124", "2026-10-20T13:00:00+00:00")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _migrate_to(path: Path, version: int) -> None:
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


def seed_task(connection: sqlite3.Connection) -> None:
    """One task (with the repository and policy profile it needs), so that the foreign keys of a hold have something to refer to."""
    stamp = "2026-10-20T12:00:00+00:00"
    connection.execute("INSERT OR IGNORE INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES('example-profile','1.0','1','{}',?)", (stamp,))
    connection.execute("INSERT OR IGNORE INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                       "credential_profile,policy_profile,created_at,updated_at) VALUES('example/example-project','1.0','github','example','https://example.test/example/example-project.git',"
                       "'origin','/nowhere','main','private','example-credentials','example-profile',?,?)", (stamp, stamp))
    connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,current_attempt,created_at,updated_at) "
                       "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", SEED_TASK)


class Schema64File(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 64)

    def objects(self, path: Path | None = None) -> dict[str, str | None]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {name: sql for name, sql in connection.execute("SELECT name,sql FROM sqlite_master WHERE tbl_name='task_hold_events'")}

    def everything_else(self, path: Path | None = None) -> dict[str, list[tuple]]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('task_hold_events','skill_fixture_runs','task_assessment_steps','assessment_run_events') ORDER BY name")]
            def columns(table: str) -> str:      # (schema 78 gave tasks a name column of its own; the rows older schemas hold are compared without it)
                return ",".join(row[1] for row in connection.execute(f"PRAGMA table_info({table})") if row[1] != "display_name")
            return {table: list(connection.execute(f"SELECT {columns(table)} FROM {table}")) for table in tables}


class UpgradeTests(Schema64File):
    def test_the_script_is_pinned_and_the_step_has_a_verifier(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[65])
        self.assertEqual(("_verify_task_holds_shape",), MIGRATION_STEPS[65].verifiers)
        self.assertTrue(MIGRATION_STEPS[65].atomic)

    def test_an_upgrade_from_schema_64_changes_no_row_and_adds_the_one_empty_ledger(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            seed_task(connection)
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
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM task_hold_events").fetchone()[0])

    def test_the_pre_upgrade_backup_is_written_first_and_has_no_table(self) -> None:
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v64-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(64, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual({}, self.objects(backup))

    def test_an_upgrade_equals_a_fresh_install(self) -> None:
        Database(self.path).migrate()
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        upgraded, new = self.objects(), self.objects(fresh)
        self.assertEqual(set(upgraded), set(new))
        for name in new:
            self.assertEqual(_normalize_sql(new[name]), _normalize_sql(upgraded[name]), name)

    def test_an_older_build_refuses_schema_65(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 64]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 64):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            seed_task(connection)
            connection.execute(INSERT, HOLD)
            connection.commit()
        current_rows = self.everything_else()
        newer_tables = {"runtime_questions", "request_cloud_events", "plan_cloud_origins", "job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries", *SCHEMA71_72_TABLES}
        self.assertTrue(all(not rows for name, rows in current_rows.items() if name in newer_tables), "newer fixture ledgers start empty")
        kept = {name: rows for name, rows in current_rows.items() if name not in newer_tables}
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema65_objects(connection)
            connection.execute("PRAGMA user_version=64")
            connection.commit()
        self.assertEqual({}, self.objects())
        self.assertEqual(kept, self.everything_else())
        Database(self.path).migrate()
        self.assertEqual(OBJECTS, set(self.objects()))


class LedgerTests(Schema64File):
    def setUp(self) -> None:
        super().setUp()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            seed_task(connection)
            connection.commit()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def test_a_hold_and_its_release_can_be_appended_and_read_back_in_order(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute(INSERT, HOLD)
            connection.execute(INSERT, RELEASE)
            connection.commit()
            rows = connection.execute(f"SELECT {COLUMNS} FROM task_hold_events ORDER BY event_id").fetchall()
        self.assertEqual([HOLD, RELEASE], [tuple(row) for row in rows])

    def test_the_ledger_is_immutable(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute(INSERT, HOLD)
            connection.commit()
            for sql in ("UPDATE task_hold_events SET reason='changed'", "DELETE FROM task_hold_events"):
                with self.subTest(sql), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(sql)
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM task_hold_events").fetchone()[0])

    def test_the_checks_hold(self) -> None:
        bad = {"an unknown kind": (1, "PAUSE"), "a hold with no mode": (2, None), "a hold with another mode": (2, "STOP"), "a release with a mode": None,
               "a long reason": (3, "r" * 501), "an empty actor": (4, ""), "a long actor": (4, "a" * 129), "an empty intent": (5, ""), "a long intent": (5, "i" * 81), "a short time": (6, "now")}
        for name, change in bad.items():
            row = list(HOLD)
            if name == "a release with a mode":
                row[1], row[2] = "RELEASE", "FINISH_STEP"
            else:
                row[change[0]] = change[1]
            with self.subTest(name), self.assertRaises(sqlite3.IntegrityError), closing(self.connect()) as connection:
                connection.execute(INSERT, row)

    def test_it_refers_to_a_task(self) -> None:
        row = list(HOLD)
        row[0] = "T-nobody"
        with self.assertRaises(sqlite3.IntegrityError), closing(self.connect()) as connection:
            connection.execute(INSERT, row)

    def test_the_newest_event_decides_and_the_index_serves_it(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute(INSERT, HOLD)
            connection.execute(INSERT, RELEASE)
            connection.execute(INSERT, HOLD)
            connection.commit()
            newest = connection.execute("SELECT kind FROM task_hold_events WHERE task_id='T-hold' ORDER BY event_id DESC LIMIT 1").fetchone()[0]
            plan = " ".join(str(item) for item in connection.execute("EXPLAIN QUERY PLAN SELECT kind FROM task_hold_events WHERE task_id='T-hold' ORDER BY event_id DESC LIMIT 1"))
        self.assertEqual("HOLD", newest)
        self.assertIn("task_hold_events_task_idx", plan)


class VerifierTests(Schema64File):
    def test_a_missing_table_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema65_objects(connection, keep_newer=True)          # (the schema-66 table stays: the file says it is at the current schema)
        with self.assertRaisesRegex(ConfigurationError, "task holds shape is incomplete"):
            Database(self.path).migrate()

    def test_a_missing_column_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("ALTER TABLE task_hold_events ADD COLUMN extra TEXT")
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()

    def test_a_lost_check_is_refused(self) -> None:
        Database(self.path).migrate()
        sql = self.objects()["task_hold_events"].replace("CHECK(length(reason) <= 500)", "")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executescript("DROP TABLE task_hold_events;")
            connection.executescript(sql + ";")
        with self.assertRaisesRegex(ConfigurationError, "task holds checks"):
            Database(self.path).migrate()

    def test_a_missing_or_weakened_trigger_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("DROP TRIGGER task_hold_events_immutable_update")
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("CREATE TRIGGER task_hold_events_immutable_update BEFORE UPDATE ON task_hold_events BEGIN SELECT 1; END")
        with self.assertRaisesRegex(ConfigurationError, "immutable"):
            Database(self.path).migrate()


class BackupTests(Schema64File):
    def test_a_backup_holds_the_table_and_its_rows_and_a_restore_returns_them(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            seed_task(connection)
            connection.execute(INSERT, HOLD)
            connection.commit()
        backup = Database(self.path).backup(Path(self.temp.name) / "backup.sqlite3")
        with closing(sqlite3.connect(backup)) as connection:
            self.assertEqual(OBJECTS, {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE tbl_name='task_hold_events'")})
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM task_hold_events").fetchone()[0])
        restored = Path(self.temp.name) / "restored.sqlite3"
        shutil.copy(backup, restored)
        Database(restored).migrate()
        with closing(sqlite3.connect(restored)) as connection:
            self.assertEqual(HOLD, tuple(connection.execute(f"SELECT {COLUMNS} FROM task_hold_events").fetchone()))


if __name__ == "__main__":
    unittest.main()
