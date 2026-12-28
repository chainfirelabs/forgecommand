"""POSTM2-P12-04 part 2: migration 091 (schema 90 to 91) rebuilds ``decisions`` with the new source ``instruction_refused``, keeping every row and every trigger.

The step is pinned and atomic; an upgrade from schema 90 with rows keeps every decision and event unchanged and in order, every trigger (including the directory-grant one that names decisions) and the
purge guards; a fresh install equals an upgrade; the downgrade helper removes exactly the wider list; the verifier refuses a missing trigger or a weakened list.
"""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA92_CHANGED_KEYS, drop_schema91_objects
from tests.test_schema_upgrade_equivalence import _snapshot
from tests.test_work_project_migration import historical, project as insert_project

SCRIPT = Path(database_module.__file__).parent / "migrations" / "091_instruction_refused_decision.sql"
NOW = "2026-11-19T12:00:00+00:00"
WP = "pj-" + "a" * 16
SOURCES = ("plan_confirmation", "clarification", "agent_question", "rejection", "policy", "directory_access", "cloud_analysis")
TRIGGERS = "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN ('decisions','decision_events','project_path_grants')"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def add(connection: sqlite3.Connection, number: int, source: str) -> str:
    identifier = f"dc-{number:016x}"
    connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (identifier, WP, source, f"ref-{number}", '["T1"]', f"prompt {number}", '{"label":"a","action":"b"}', None, number % 2, NOW))
    connection.execute("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES(?,?,?,?)", (identifier, "PENDING", "controller", NOW))
    return identifier


class InstructionRefusedMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "controller.sqlite3"

    def test_the_step_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[91])
        self.assertTrue(MIGRATION_STEPS[91].atomic)
        self.assertEqual(("_verify_instruction_refused_shape",), MIGRATION_STEPS[91].verifiers)
        self.assertEqual(("_snapshot_decisions_91",), MIGRATION_STEPS[91].pre_hooks)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 91;"))

    def test_the_upgrade_from_90_with_data_keeps_every_row_and_every_trigger_and_takes_the_new_source(self) -> None:
        historical(self.path, 90)
        with closing(sqlite3.connect(self.path)) as connection:
            insert_project(connection, WP)
            for number, source in enumerate(SOURCES):
                add(connection, number, source)
            connection.commit()
            before = list(connection.execute("SELECT * FROM decisions ORDER BY rowid"))
            events = list(connection.execute("SELECT * FROM decision_events ORDER BY event_id"))
            triggers = {name for (name,) in connection.execute(TRIGGERS)}
            with self.assertRaises(sqlite3.IntegrityError):
                add(connection, 99, "instruction_refused")      # (schema 90 does not know the source)
            connection.rollback()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(before, list(connection.execute("SELECT * FROM decisions ORDER BY rowid")), "every row, in order, with every value")
            self.assertEqual(events, list(connection.execute("SELECT * FROM decision_events ORDER BY event_id")))
            self.assertEqual(triggers, {name for (name,) in connection.execute(TRIGGERS)}, "every trigger, including project_path_grants_decision_matches")
            self.assertIn("project_path_grants_decision_matches", triggers)
            for name in ("decisions_no_delete", "decision_events_no_delete"):
                self.assertIn("work_project_purges", connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0], f"{name} keeps its purge guard")
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            connection.execute("PRAGMA foreign_keys=ON")
            add(connection, 99, "instruction_refused")
            with self.assertRaises(sqlite3.IntegrityError):
                add(connection, 98, "something_else")
            connection.rollback()
            for statement in ("UPDATE decisions SET prompt='changed'", "DELETE FROM decisions", "DELETE FROM decision_events"):
                with self.assertRaises(sqlite3.IntegrityError, msg=statement):
                    connection.execute(statement)
        backup, = self.root.glob("controller.sqlite3.pre-v90-*.sqlite")
        with closing(sqlite3.connect(backup)) as old:
            self.assertEqual(before, list(old.execute("SELECT * FROM decisions ORDER BY rowid")))

    def test_an_upgrade_equals_a_fresh_install_and_the_downgrade_helper_removes_exactly_the_wider_list(self) -> None:
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema91_objects(connection)
            connection.execute("PRAGMA user_version=90")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual({("table", "decisions")} | SCHEMA92_CHANGED_KEYS, {key for key in fresh if fresh[key] != gone.get(key)} | {key for key in gone if key not in fresh})
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertNotIn("instruction_refused", connection.execute("SELECT sql FROM sqlite_master WHERE name='decisions'").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

    def test_the_verifier_refuses_a_missing_trigger_a_missing_index_or_a_weakened_list(self) -> None:
        Database(self.path).migrate()
        for statement in ("DROP TRIGGER project_path_grants_decision_matches", "DROP TRIGGER decision_events_no_delete", "DROP TRIGGER decisions_no_update", "DROP INDEX decisions_project_idx"):
            path = self.root / (hashlib.sha256(statement.encode()).hexdigest()[:12] + ".sqlite3")
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(statement)
                connection.commit()
            with self.assertRaises(ConfigurationError, msg=statement):
                Database(path).connect()
        weak = self.root / "weak.sqlite3"
        Database(weak).migrate()
        with closing(sqlite3.connect(weak)) as connection:
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute("UPDATE sqlite_master SET sql=replace(sql, ',''instruction_refused''', '') WHERE name='decisions'")
            connection.commit()
        with self.assertRaises(ConfigurationError):
            Database(weak).connect()


if __name__ == "__main__":
    unittest.main()
