"""FC-23.3: migration 066 adds ``skill_fixture_runs``, the append-only evidence of behavioural fixture checks of skills.

* An upgrade from a genuine schema-65 file leaves every existing row alone, ends with the one table, its index and its two triggers exactly as a fresh install, and writes the verified
  pre-upgrade backup first.
* The ledger is immutable (UPDATE and DELETE are refused), keeps its checks (the result, the digests, the sizes, the unique run id) and holds its row after a backup and a restore.
* The schema-shape verifier refuses a missing table, a missing column, a lost check and a missing or altered trigger; a build that does not know schema 66 refuses the file.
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
from tests.schema_downgrade import drop_schema66_objects, SCHEMA71_72_TABLES
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql

SCRIPT = Path(database_module.__file__).parent / "migrations" / "066_skill_fixture_runs.sql"
OBJECTS = {"skill_fixture_runs", "sqlite_autoindex_skill_fixture_runs_1", "skill_fixture_runs_skill_idx", "skill_fixture_runs_immutable_update", "skill_fixture_runs_immutable_delete"}      # (the autoindex is the one the unique run id makes)
HEX = "ab" * 32
COLUMNS = ("run_id,skill_id,package_digest,subject_digest,adapter_kind,adapter_id,adapter_version,adapter_identity,fixture_name,fixture_digest,suite_version,result,outcome_digest,outcome_json,"
           "evidence_ref,evidence_sha256,created_at,created_by")
INSERT = f"INSERT INTO skill_fixture_runs({COLUMNS}) VALUES({','.join('?' * 18)})"
ROW = ("skfx-20261021t120000z-abc123", "example-skill", HEX, HEX, "example-kind", "identity", 1, HEX, "first-fixture", HEX, 1, "PASS", HEX, json.dumps({"result": "PASS"}),
       "local:skill-fixtures/skfx-20261021t120000z-abc123/evidence.json", HEX, "2026-10-21T12:00:00+00:00", "local-uid-1000")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _migrate_to(path: Path, version: int) -> None:
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


class Schema65File(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 65)

    def objects(self, path: Path | None = None) -> dict[str, str | None]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {name: sql for name, sql in connection.execute("SELECT name,sql FROM sqlite_master WHERE tbl_name='skill_fixture_runs'")}

    def everything_else(self, path: Path | None = None) -> dict[str, list[tuple]]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('skill_fixture_runs','task_assessment_steps','assessment_run_events') ORDER BY name")]
            return {table: list(connection.execute(f"SELECT * FROM {table}")) for table in tables}


class UpgradeTests(Schema65File):
    def test_the_script_is_pinned_and_the_step_has_a_verifier(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[66])
        self.assertEqual(("_verify_skill_fixture_runs_shape",), MIGRATION_STEPS[66].verifiers)
        self.assertTrue(MIGRATION_STEPS[66].atomic)

    def test_an_upgrade_from_schema_65_changes_no_row_and_adds_the_one_empty_ledger(self) -> None:
        before = self.everything_else()
        Database(self.path).migrate()
        after = self.everything_else()
        self.assertEqual(before, {name: rows for name, rows in after.items() if name in before})
        self.assertTrue(all(not rows for name, rows in after.items() if name not in before), "later migrations add only empty ledgers")
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM skill_fixture_runs").fetchone()[0])

    def test_the_pre_upgrade_backup_is_written_first_and_has_no_table(self) -> None:
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v65-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(65, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual({}, self.objects(backup))

    def test_an_upgrade_equals_a_fresh_install(self) -> None:
        Database(self.path).migrate()
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        upgraded, new = self.objects(), self.objects(fresh)
        self.assertEqual(set(upgraded), set(new))
        for name in new:
            self.assertEqual(_normalize_sql(new[name]), _normalize_sql(upgraded[name]), name)

    def test_an_older_build_refuses_schema_66(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 65]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 65):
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
            drop_schema66_objects(connection)
            connection.execute("PRAGMA user_version=65")
            connection.commit()
        self.assertEqual({}, self.objects())
        self.assertEqual(kept, self.everything_else())
        Database(self.path).migrate()
        self.assertEqual(OBJECTS, set(self.objects()))


class LedgerTests(Schema65File):
    def setUp(self) -> None:
        super().setUp()
        Database(self.path).migrate()

    def connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def test_a_run_can_be_appended_and_read_back(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute(INSERT, ROW)
            connection.commit()
            self.assertEqual(ROW, tuple(connection.execute(f"SELECT {COLUMNS} FROM skill_fixture_runs").fetchone()))

    def test_the_ledger_is_immutable(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute(INSERT, ROW)
            connection.commit()
            for sql in ("UPDATE skill_fixture_runs SET result='FAIL'", "DELETE FROM skill_fixture_runs"):
                with self.subTest(sql), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(sql)
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM skill_fixture_runs").fetchone()[0])

    def test_a_run_id_is_used_once(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute(INSERT, ROW)
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(INSERT, ROW)

    def test_the_checks_hold(self) -> None:
        names = COLUMNS.split(",")
        bad = {"an unknown result": ("result", "MAYBE"), "a short run id": ("run_id", "x"), "an empty skill id": ("skill_id", ""), "a long skill id": ("skill_id", "s" * 49),
               "a short digest": ("package_digest", "ab"), "an upper-case digest": ("subject_digest", "AB" * 32), "a non-hex identity": ("adapter_identity", "zz" * 32),
               "an empty kind": ("adapter_kind", ""), "a zero adapter version": ("adapter_version", 0), "an empty fixture name": ("fixture_name", ""), "a zero suite version": ("suite_version", 0),
               "outcome text that is not JSON": ("outcome_json", "not json"), "an outcome that is not an object": ("outcome_json", "[]"), "an outcome over 16 KiB": ("outcome_json", json.dumps({"x": "y" * 16384})),
               "an empty evidence reference": ("evidence_ref", ""), "a short evidence digest": ("evidence_sha256", "ab"), "a short time": ("created_at", "now"), "an empty author": ("created_by", ""),
               "a long author": ("created_by", "a" * 129)}
        for label, (column, value) in bad.items():
            row = list(ROW)
            row[names.index(column)] = value
            with self.subTest(label), self.assertRaises(sqlite3.IntegrityError), closing(self.connect()) as connection:
                connection.execute(INSERT, row)

    def test_the_newest_run_for_a_fixture_is_served_by_the_index(self) -> None:
        with closing(self.connect()) as connection:
            plan = " ".join(str(item) for item in connection.execute(
                "EXPLAIN QUERY PLAN SELECT result FROM skill_fixture_runs WHERE skill_id='a' AND fixture_name='b' AND adapter_kind='c' ORDER BY sequence_id DESC LIMIT 1"))
        self.assertIn("skill_fixture_runs_skill_idx", plan)


class VerifierTests(Schema65File):
    def test_a_missing_table_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema66_objects(connection)
        with self.assertRaisesRegex(ConfigurationError, "skill fixture runs shape is incomplete"):
            Database(self.path).migrate()

    def test_a_missing_column_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("ALTER TABLE skill_fixture_runs ADD COLUMN extra TEXT")
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()

    def test_a_lost_check_is_refused(self) -> None:
        Database(self.path).migrate()
        sql = self.objects()["skill_fixture_runs"].replace("CHECK(result IN ('PASS','FAIL','ERROR'))", "")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executescript("DROP TABLE skill_fixture_runs;")
            connection.executescript(sql + ";")
        with self.assertRaisesRegex(ConfigurationError, "skill fixture runs checks"):
            Database(self.path).migrate()

    def test_a_missing_or_weakened_trigger_is_refused(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("DROP TRIGGER skill_fixture_runs_immutable_update")
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("CREATE TRIGGER skill_fixture_runs_immutable_update BEFORE UPDATE ON skill_fixture_runs BEGIN SELECT 1; END")
        with self.assertRaisesRegex(ConfigurationError, "immutable"):
            Database(self.path).migrate()


class BackupTests(Schema65File):
    def test_a_backup_holds_the_table_and_its_rows_and_a_restore_returns_them(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(INSERT, ROW)
            connection.commit()
        backup = Database(self.path).backup(Path(self.temp.name) / "backup.sqlite3")
        with closing(sqlite3.connect(backup)) as connection:
            self.assertEqual(OBJECTS, {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE tbl_name='skill_fixture_runs'")})
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM skill_fixture_runs").fetchone()[0])
        restored = Path(self.temp.name) / "restored.sqlite3"
        shutil.copy(backup, restored)
        Database(restored).migrate()
        with closing(sqlite3.connect(restored)) as connection:
            self.assertEqual(ROW, tuple(connection.execute(f"SELECT {COLUMNS} FROM skill_fixture_runs").fetchone()))


if __name__ == "__main__":
    unittest.main()
