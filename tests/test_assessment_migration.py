"""FC-27.2 (D-077): migration 067 adds ``task_assessment_steps`` and ``assessment_run_events``, the ledgers behind security-assessment steps in confirmed plans.

* An upgrade from a genuine schema-66 file leaves every existing row alone, ends with the two tables, their indexes and their four triggers exactly as a fresh install, and writes the verified
  pre-upgrade backup first.
* Both ledgers are immutable (UPDATE and DELETE are refused), keep their checks (the event names, the sizes, the digests, a run id from SUBMITTED on, a report and its file for COMPLETED, the position
  0 to 2) and their foreign keys, and hold their rows after a backup and a restore.
* The schema-shape verifier refuses a missing table, a missing column, a lost check and a missing or altered trigger; a build that does not know schema 67 refuses the file.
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
from tests.schema_downgrade import drop_schema67_objects, SCHEMA71_72_TABLES
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql

SCRIPT = Path(database_module.__file__).parent / "migrations" / "067_assessment_steps.sql"
TABLES = ("task_assessment_steps", "assessment_run_events")
OBJECTS = {"task_assessment_steps", "sqlite_autoindex_task_assessment_steps_1", "task_assessment_steps_connection_idx", "task_assessment_steps_immutable_update", "task_assessment_steps_immutable_delete",
           "assessment_run_events", "assessment_run_events_step_idx", "assessment_run_events_run_idx", "assessment_run_events_immutable_update", "assessment_run_events_immutable_delete"}
SHA = "ab" * 20
HEX = "cd" * 32
STEP = ("task-1", "plan-1", 0, "assess-one", "quick-scan", "target-1")
STEP_INSERT = "INSERT INTO task_assessment_steps(task_id,plan_id,position,connection_id,profile,target_id) VALUES(?,?,?,?,?,?)"
COLUMNS = ("task_id,attempt_id,candidate_sha,position,connection_id,profile,target_id,idempotency_key,event,ts_run_id,outcome_code,summary_json,report_sha256,evidence_ref,created_at")
EVENT = ("task-1", "attempt-1", SHA, 0, "assess-one", "quick-scan", "target-1", "fc27-key", "COMPLETED", "run-1", "OK", json.dumps({"counts": {"HIGH": 1}}), HEX, "assessment-evidence/task-1/r.json",
         "2026-10-22T09:00:00+00:00")
EVENT_INSERT = f"INSERT INTO assessment_run_events({COLUMNS}) VALUES({','.join('?' * 15)})"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _migrate_to(path: Path, version: int) -> None:
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


class Schema66File(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 66)

    def objects(self, path: Path | None = None) -> dict[str, str | None]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {name: sql for name, sql in connection.execute("SELECT name,sql FROM sqlite_master WHERE tbl_name IN ('task_assessment_steps','assessment_run_events')")}

    def everything_else(self, path: Path | None = None) -> dict[str, list[tuple]]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('task_assessment_steps','assessment_run_events') ORDER BY name")]
            return {table: list(connection.execute(f"SELECT * FROM {table}")) for table in tables}


class UpgradeTests(Schema66File):
    def test_the_script_is_pinned_and_the_step_has_a_verifier(self) -> None:
        self.assertEqual(99, CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[67])
        self.assertEqual(("_verify_assessment_steps_shape",), MIGRATION_STEPS[67].verifiers)
        self.assertTrue(MIGRATION_STEPS[67].atomic)

    def test_an_upgrade_from_schema_66_changes_no_row_and_adds_the_two_empty_ledgers(self) -> None:
        before = self.everything_else()
        Database(self.path).migrate()
        after = self.everything_else()
        self.assertEqual(before, {name: rows for name, rows in after.items() if name in before})
        self.assertTrue(all(not rows for name, rows in after.items() if name not in before), "later migrations add only empty ledgers")
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual([0, 0], [connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in TABLES])

    def test_the_pre_upgrade_backup_is_written_first_and_has_neither_table(self) -> None:
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v66-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(66, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual({}, self.objects(backup))

    def test_an_upgrade_equals_a_fresh_install(self) -> None:
        Database(self.path).migrate()
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        upgraded, new = self.objects(), self.objects(fresh)
        self.assertEqual(set(upgraded), set(new))
        for name in new:
            self.assertEqual(_normalize_sql(new[name]), _normalize_sql(upgraded[name]), name)

    def test_an_older_build_refuses_schema_67(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 66]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 66):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(STEP_INSERT, STEP)
            connection.execute(EVENT_INSERT, EVENT)
            connection.commit()
        current_rows = self.everything_else()
        newer_tables = {"runtime_questions", "request_cloud_events", "plan_cloud_origins", "job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries", "machine_skills_flags", *SCHEMA71_72_TABLES}
        self.assertTrue(all(not rows for name, rows in current_rows.items() if name in newer_tables), "newer fixture ledgers start empty")
        kept = {name: rows for name, rows in current_rows.items() if name not in newer_tables}
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema67_objects(connection)
            connection.execute("PRAGMA user_version=66")
            connection.commit()
        self.assertEqual({}, self.objects())
        self.assertEqual(kept, self.everything_else())
        Database(self.path).migrate()
        self.assertEqual(OBJECTS, set(self.objects()))

    def test_migrating_again_changes_nothing(self) -> None:
        Database(self.path).migrate()
        before = (self.objects(), self.everything_else())
        Database(self.path).migrate()
        self.assertEqual(before, (self.objects(), self.everything_else()))


class LedgerTests(Schema66File):
    def setUp(self) -> None:
        super().setUp()
        Database(self.path).migrate()

    def connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def test_a_step_and_an_event_can_be_appended_and_read_back(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute(STEP_INSERT, STEP)
            connection.execute(EVENT_INSERT, EVENT)
            connection.commit()
            self.assertEqual(STEP, tuple(connection.execute("SELECT task_id,plan_id,position,connection_id,profile,target_id FROM task_assessment_steps").fetchone()))
            self.assertEqual(EVENT, tuple(connection.execute(f"SELECT {COLUMNS} FROM assessment_run_events").fetchone()))

    def test_both_ledgers_are_immutable(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute(STEP_INSERT, STEP)
            connection.execute(EVENT_INSERT, EVENT)
            connection.commit()
            for sql in ("UPDATE task_assessment_steps SET profile='x'", "DELETE FROM task_assessment_steps", "UPDATE assessment_run_events SET event='ERROR'", "DELETE FROM assessment_run_events"):
                with self.subTest(sql), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(sql)
            self.assertEqual([1, 1], [connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in TABLES])

    def test_a_step_position_is_used_once_for_a_task(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute(STEP_INSERT, STEP)
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(STEP_INSERT, STEP)

    def test_the_step_checks_hold(self) -> None:
        bad = {"a fourth position": ("position", 3), "a negative position": ("position", -1), "an empty connection": ("connection_id", ""), "a long connection": ("connection_id", "c" * 49),
               "an empty profile": ("profile", ""), "a long profile": ("profile", "p" * 81), "an empty target": ("target_id", ""), "a long target": ("target_id", "t" * 65)}
        names = ["task_id", "plan_id", "position", "connection_id", "profile", "target_id"]
        for label, (column, value) in bad.items():
            row = list(STEP)
            row[names.index(column)] = value
            with self.subTest(label), self.assertRaises(sqlite3.IntegrityError), closing(self.connect()) as connection:
                connection.execute(STEP_INSERT, row)

    def test_the_event_checks_hold(self) -> None:
        names = COLUMNS.split(",")
        bad = {"an unknown event": ("event", "MAYBE"), "a lower-case event": ("event", "completed"), "a short commit": ("candidate_sha", "ab" * 10), "a long commit": ("candidate_sha", "ab" * 33),
               "an upper-case commit": ("candidate_sha", "AB" * 20), "a fourth position": ("position", 3), "an empty connection": ("connection_id", ""), "an empty key": ("idempotency_key", ""),
               "a key over 255": ("idempotency_key", "k" * 256), "an empty run id": ("ts_run_id", ""), "a run id over 64": ("ts_run_id", "r" * 65), "a long outcome": ("outcome_code", "o" * 41),
               "summary text that is not JSON": ("summary_json", "not json"), "a summary that is not an object": ("summary_json", "[]"), "a summary over 16 KiB": ("summary_json", json.dumps({"x": "y" * 16384})),
               "a short report digest": ("report_sha256", "ab"), "an upper-case report digest": ("report_sha256", "AB" * 32), "an empty evidence reference": ("evidence_ref", ""),
               "a short time": ("created_at", "now"), "a COMPLETED event with no report": ("report_sha256", None), "a COMPLETED event with no file": ("evidence_ref", None),
               "a COMPLETED event with no run id": ("ts_run_id", None)}
        for label, (column, value) in bad.items():
            row = list(EVENT)
            row[names.index(column)] = value
            with self.subTest(label), self.assertRaises(sqlite3.IntegrityError), closing(self.connect()) as connection:
                connection.execute(EVENT_INSERT, row)

    def test_an_event_needs_a_run_id_from_SUBMITTED_on_and_none_before(self) -> None:  # noqa: N802 - the test name quotes a state or file name exactly as it is written
        names = COLUMNS.split(",")
        with closing(self.connect()) as connection:
            for event, run, ok in (("SUBMITTING", None, True), ("SUBMITTING", "run-1", True), ("SUBMITTED", None, False), ("SUBMITTED", "run-1", True), ("POLLED", None, False), ("POLLED", "run-1", True),
                                   ("FAILED", None, True), ("ERROR", None, True), ("WAIVED", None, True)):
                row = list(EVENT)
                row[names.index("event")], row[names.index("ts_run_id")] = event, run
                row[names.index("report_sha256")] = row[names.index("evidence_ref")] = None
                with self.subTest(event=event, run=run):
                    if ok:
                        connection.execute(EVENT_INSERT, row)
                    else:
                        with self.assertRaises(sqlite3.IntegrityError):
                            connection.execute(EVENT_INSERT, row)

    def test_the_foreign_keys_hold(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            for sql, row in ((STEP_INSERT, STEP), (EVENT_INSERT, EVENT)):
                with self.subTest(sql[:30]), self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                    connection.execute(sql, row)

    def test_the_steps_of_an_attempt_are_served_by_the_index(self) -> None:
        with closing(self.connect()) as connection:
            plan = " ".join(str(item) for item in connection.execute(
                "EXPLAIN QUERY PLAN SELECT event FROM assessment_run_events WHERE task_id='t' AND attempt_id='a' AND position=0 ORDER BY event_id DESC LIMIT 1"))
            by_run = " ".join(str(item) for item in connection.execute("EXPLAIN QUERY PLAN SELECT event FROM assessment_run_events WHERE ts_run_id='r'"))
        self.assertIn("assessment_run_events_step_idx", plan)
        self.assertIn("assessment_run_events_run_idx", by_run)


class VerifierTests(Schema66File):
    def test_a_missing_table_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema67_objects(connection)
        with self.assertRaisesRegex(ConfigurationError, "assessment steps shape is incomplete"):
            Database(self.path).migrate()

    def test_a_missing_column_is_refused(self) -> None:
        Database(self.path).migrate()
        for table in TABLES:
            with self.subTest(table), closing(sqlite3.connect(self.path)) as connection:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN extra TEXT")
            with self.subTest(table), self.assertRaises(ConfigurationError):
                Database(self.path).migrate()
            with closing(sqlite3.connect(self.path)) as connection:
                connection.execute(f"ALTER TABLE {table} DROP COLUMN extra")

    def test_a_lost_check_is_refused(self) -> None:
        Database(self.path).migrate()
        sql = self.objects()["assessment_run_events"].replace("CHECK(event IN ('SUBMITTING','SUBMITTED','POLLED','COMPLETED','FAILED','ERROR','WAIVED'))", "")
        self.assertNotEqual(self.objects()["assessment_run_events"], sql)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executescript("DROP TABLE assessment_run_events;")
            connection.executescript(sql + ";")
        with self.assertRaisesRegex(ConfigurationError, "assessment steps checks"):
            Database(self.path).migrate()

    def test_a_lost_table_level_check_is_refused(self) -> None:
        Database(self.path).migrate()
        sql = self.objects()["assessment_run_events"].replace("CHECK(event <> 'COMPLETED' OR (report_sha256 IS NOT NULL AND evidence_ref IS NOT NULL))", "CHECK(1)")
        self.assertNotEqual(self.objects()["assessment_run_events"], sql)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executescript("DROP TABLE assessment_run_events;")
            connection.executescript(sql + ";")
        with self.assertRaisesRegex(ConfigurationError, "assessment steps checks"):
            Database(self.path).migrate()

    def test_a_missing_or_weakened_trigger_is_refused(self) -> None:
        Database(self.path).migrate()
        for table in TABLES:
            with closing(sqlite3.connect(self.path)) as connection:
                connection.execute(f"DROP TRIGGER {table}_immutable_update")
            with self.subTest(table=table, kind="missing"), self.assertRaises(ConfigurationError):
                Database(self.path).migrate()
            with closing(sqlite3.connect(self.path)) as connection:
                connection.execute(f"CREATE TRIGGER {table}_immutable_update BEFORE UPDATE ON {table} BEGIN SELECT 1; END")
            with self.subTest(table=table, kind="weakened"), self.assertRaisesRegex(ConfigurationError, "immutable"):
                Database(self.path).migrate()
            with closing(sqlite3.connect(self.path)) as connection:
                connection.execute(f"DROP TRIGGER {table}_immutable_update")
                connection.execute(f"CREATE TRIGGER {table}_immutable_update BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")

    def test_a_trigger_that_no_longer_aborts_is_refused(self) -> None:
        Database(self.path).migrate()
        for table in TABLES:
            with closing(sqlite3.connect(self.path)) as connection:
                connection.execute(f"DROP TRIGGER {table}_immutable_delete")
                connection.execute(f"CREATE TRIGGER {table}_immutable_delete BEFORE DELETE ON {table} BEGIN SELECT 'immutable ledger row'; END")      # (the words are there; it no longer raises)
            with self.subTest(table), self.assertRaisesRegex(ConfigurationError, "immutable trigger body is not exact"):
                Database(self.path).migrate()
            with closing(sqlite3.connect(self.path)) as connection:
                connection.execute(f"DROP TRIGGER {table}_immutable_delete")
                connection.execute(f"CREATE TRIGGER {table}_immutable_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")

    def test_a_missing_index_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("DROP INDEX assessment_run_events_run_idx")
        with self.assertRaisesRegex(ConfigurationError, "indexes are incomplete"):
            Database(self.path).migrate()


class BackupTests(Schema66File):
    def test_a_backup_holds_the_tables_and_a_restore_returns_them(self) -> None:
        Database(self.path).migrate()
        backup = Database(self.path).backup(Path(self.temp.name) / "backup.sqlite3")
        with closing(sqlite3.connect(backup)) as connection:
            self.assertEqual(OBJECTS, {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE tbl_name IN ('task_assessment_steps','assessment_run_events')")})
        restored = Path(self.temp.name) / "restored.sqlite3"
        shutil.copy(backup, restored)
        Database(restored).migrate()
        self.assertEqual(OBJECTS, set(self.objects(restored)))

    def test_a_backup_of_a_database_with_rows_keeps_them(self) -> None:
        """The rows are real ones, made by the controller's own code (see ``test_assessment_runs``): a backup is verified for foreign keys, so a step must name a real task, plan and attempt."""
        from tests.assessment_world import AssessmentWorld

        class World(AssessmentWorld, unittest.TestCase):
            def runTest(self) -> None:  # noqa: D401, N802 - a world with no test of its own (runTest is unittest's own hook name)
                return None
        world = World()
        world.setUp = lambda: world.build_world()      # type: ignore[method-assign]
        world.setUp()
        try:
            world.verified(world.submit([world.STEP]))
            world.run_to_end()
            backup = world.db.backup(Path(self.temp.name) / "rows.sqlite3")
            with closing(sqlite3.connect(backup)) as connection:
                self.assertEqual([1, 4], [connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in TABLES])
                self.assertEqual("COMPLETED", connection.execute("SELECT event FROM assessment_run_events ORDER BY event_id DESC LIMIT 1").fetchone()[0])
                self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
        finally:
            world.doCleanups()


if __name__ == "__main__":
    unittest.main()
