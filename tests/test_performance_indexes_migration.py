"""Schema 41: lookup indexes for hot paths and one attempt per benchmark trial (FR-03/FR-39)."""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database, reset_verification_cache
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import drop_schema41_objects

INDEXES = ("audit_events_event_type_task_idx", "audit_events_presentation_dedupe_idx", "environment_publication_intents_task_idx",
           "result_transfers_task_idx", "benchmark_trials_attempt_unique_idx")
HEX = "a" * 64


def insert_trial(connection: sqlite3.Connection, number: int, attempt_id: str | None) -> None:
    connection.execute(
        "INSERT INTO benchmark_trials(trial_id,payload_sha256,payload_json,subject_id,subject_digest,task_set_id,task_set_record_digest,task_digest,run_id,"
        "source,attempt_id,outcome,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (f"trial-{number}", f"{number:064x}", "{}", "s", HEX, "ts", HEX, HEX, f"run-{number}",
         "FIXTURE" if attempt_id is None else "ATTEMPT", attempt_id, "SUCCESS", "now", "tester", "fixture"),
    )


class SchemaFortyOneMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_verification_cache()
        self.addCleanup(reset_verification_cache)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('probe','kept','now')")
            drop_schema41_objects(connection)
            connection.execute("PRAGMA user_version=40")

    def backups(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.pre-v40-*.sqlite"))

    def names(self) -> set[str]:
        with sqlite3.connect(self.path) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")}

    def test_upgrade_adds_exactly_the_indexes_keeps_data_and_makes_a_verified_backup(self) -> None:
        self.assertFalse(set(INDEXES) & self.names())
        Database(self.path).migrate()
        self.assertTrue(set(INDEXES) <= self.names())
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("kept", connection.execute("SELECT value FROM controller_metadata WHERE key='probe'").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(40, connection.execute("PRAGMA user_version").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(1, len(self.backups()))
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 41)

    def test_failing_step_leaves_v40_unchanged_and_a_verified_backup(self) -> None:
        with patch.object(Database, "_verify_performance_indexes_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-41 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(40, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertFalse(set(INDEXES) & self.names())
        self.assertEqual(1, len(self.backups()))
        Database(self.path).migrate()
        self.assertTrue(set(INDEXES) <= self.names())

    def test_duplicate_attempt_trials_fail_closed_with_a_plain_message_and_change_nothing(self) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            insert_trial(connection, 1, "attempt-dup")
            insert_trial(connection, 2, "attempt-dup")
            insert_trial(connection, 3, None)
            insert_trial(connection, 4, None)  # fixture trials have no attempt and never conflict
        with self.assertRaisesRegex(ConfigurationError, r"schema-41 immutable ledger migration failed.*same attempt more than once \(attempt-dup\).*nothing was changed"):
            Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(40, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(4, connection.execute("SELECT COUNT(*) FROM benchmark_trials").fetchone()[0])
        self.assertFalse(set(INDEXES) & self.names())

    def test_attempt_unique_index_rejects_a_second_trial_but_allows_many_fixtures(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            insert_trial(connection, 1, "attempt-one")
            insert_trial(connection, 2, None)
            insert_trial(connection, 3, None)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                insert_trial(connection, 4, "attempt-one")

    def test_open_verifier_detects_a_dropped_or_weakened_index(self) -> None:
        Database(self.path).migrate()
        for name in INDEXES:
            with self.subTest(name):
                with sqlite3.connect(self.path) as connection:
                    sql = connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0]
                    connection.execute(f"DROP INDEX {name}")
                with self.assertRaisesRegex(ConfigurationError, "schema-41"):
                    Database(self.path).connect()
                with self.assertRaisesRegex(ConfigurationError, "schema-41"):
                    Database(self.path).migrate()
                with sqlite3.connect(self.path) as connection:
                    connection.execute(sql)
                Database(self.path).connect().close()
        with sqlite3.connect(self.path) as connection:  # a non-unique replacement is not the guarantee
            connection.execute("DROP INDEX benchmark_trials_attempt_unique_idx")
            connection.execute("CREATE INDEX benchmark_trials_attempt_unique_idx ON benchmark_trials(attempt_id) WHERE attempt_id IS NOT NULL")
        with self.assertRaisesRegex(ConfigurationError, "schema-41"):
            Database(self.path).connect()

    def test_hot_queries_use_the_new_indexes(self) -> None:
        Database(self.path).migrate()
        plans = {
            "presentation dedupe": ("SELECT 1 FROM audit_events WHERE event_type='OPERATOR_PRESENTATION_EVENT' AND details_json=? LIMIT 1", ("{}",), "audit_events_presentation_dedupe_idx"),
            "event type lookup": ("SELECT details_json FROM audit_events WHERE event_type='CONTRACT_LEDGER_APPENDED'", (), "audit_events_event_type_task_idx"),
            "event type and task": ("SELECT details_json FROM audit_events WHERE event_type='ENVIRONMENT_LOCAL_PUBLICATION_APPROVED' AND task_id=?", ("t",), "audit_events_event_type_task_idx"),
            "publication intents by task": ("SELECT intent_id FROM environment_publication_intents WHERE task_id=?", ("t",), "environment_publication_intents_task_idx"),
            "result transfers by task": ("SELECT transfer_id FROM result_transfers WHERE task_id=?", ("t",), "result_transfers_task_idx"),
        }
        with sqlite3.connect(self.path) as connection:
            for label, (sql, args, index) in plans.items():
                with self.subTest(label):
                    detail = " ".join(str(row[3]) for row in connection.execute("EXPLAIN QUERY PLAN " + sql, args))
                    self.assertIn(index, detail)
                    self.assertNotIn("SCAN audit_events", detail)

    def test_presentation_dedupe_check_in_the_controller_uses_the_partial_index(self) -> None:
        from forgecommand.controller import _PRESENTATION_DEDUPE_SQL
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            detail = " ".join(str(row[3]) for row in connection.execute("EXPLAIN QUERY PLAN " + _PRESENTATION_DEDUPE_SQL, ("{}",)))
        self.assertIn("audit_events_presentation_dedupe_idx", detail)

    def test_script_is_pinned_and_only_adds_indexes(self) -> None:
        script = Path(database_module.__file__).parent / "migrations" / "041_performance_indexes.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), MIGRATION_DIGESTS[41])
        statements = [line for line in script.read_text(encoding="utf-8").splitlines() if line and not line.startswith("--")]
        self.assertTrue(all(line.startswith(("CREATE INDEX", "CREATE UNIQUE INDEX", "PRAGMA user_version=41")) for line in statements), statements)
        self.assertTrue(MIGRATION_STEPS[41].atomic and MIGRATION_STEPS[41].verifiers)

    def test_edited_041_script_is_refused_before_anything_changes(self) -> None:
        scripts = Path(self.temp.name) / "scripts"
        shutil.copytree(Path(database_module.__file__).parent / "migrations", scripts)
        with (scripts / "041_performance_indexes.sql").open("a", encoding="utf-8") as handle:
            handle.write("\n-- tampered\n")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "041 does not match its pinned digest"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(40, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual([], self.backups())


if __name__ == "__main__":
    unittest.main()
