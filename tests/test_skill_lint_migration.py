"""FC-20.5a: migration 060 adds ``skill_lint_verdicts``, the cached verdicts of the skill lint.

* The table is new and nothing else changes: an upgrade from schema 59 (and from every earlier schema) ends with exactly the objects a fresh install has, no stored row of any older table is
  touched, and the upgrade writes the verified pre-upgrade backup first.
* The rows are immutable evidence: no update, no delete; the key (skill, kind of agent tool, identity, version of the checks) is unique; the columns are checked in the database
  (digest shape, verdict, findings that are a JSON array of at most 16 KiB).
* The verifier refuses a table that is missing, has the wrong columns, lost a check, the key or a trigger; a build that does not know schema 60 refuses the file.
* The downgrade helper removes exactly what the schema added.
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
from tests.schema_downgrade import drop_schema60_objects, SCHEMA71_72_TABLES
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql

SCRIPT = Path(database_module.__file__).parent / "migrations" / "060_skill_lint_verdicts.sql"
HEX64 = "a" * 64
OTHER = "b" * 64
COLUMNS = "skill_digest,adapter_kind,adapter_identity,linter_version,verdict,findings_json,created_at,created_by"
INSERT = f"INSERT INTO skill_lint_verdicts({COLUMNS}) VALUES(?,?,?,?,?,?,?,?)"
ROW = (HEX64, "example-adapter", OTHER, 1, "PASS", "[]", "2026-10-19T09:00:00+00:00", "controller")
OBJECTS = {"skill_lint_verdicts", "skill_lint_verdicts_skill_idx", "skill_lint_verdicts_immutable_update", "skill_lint_verdicts_immutable_delete",
           "sqlite_autoindex_skill_lint_verdicts_1"}      # (the last is the index SQLite makes for the UNIQUE key)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _migrate_to(path: Path, version: int) -> None:
    """A genuine older file: the real runner over the first ``version`` scripts only (this module's scratch-database seeding is switched off for it, since it would restore the current template)."""
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


def findings_of_size(size: int) -> str:
    """A JSON array text of exactly ``size`` bytes."""
    filler = size - len('[""]')
    assert filler >= 0
    return '["' + "x" * filler + '"]'


class Schema59File(unittest.TestCase):
    """A genuine schema-59 file: this release's own migrator, given only the scripts 001 to 059."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 59)

    def objects(self, path: Path | None = None) -> dict[str, str | None]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {name: sql for name, sql in connection.execute("SELECT name,sql FROM sqlite_master WHERE tbl_name='skill_lint_verdicts'")}

    def everything_else(self, path: Path | None = None) -> dict[str, list[tuple]]:
        """Every row of every table other than the new one (and than the tables schemas 61, 62, 63, 64, 65 and 66 added after it)."""
        with closing(sqlite3.connect(path or self.path)) as connection:
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('skill_lint_verdicts','mcp_probe_results','plan_templates','plan_template_events','external_jobs','external_job_events','ui_layouts','task_hold_events','skill_fixture_runs','task_assessment_steps','assessment_run_events') ORDER BY name")]
            return {table: list(connection.execute(f"SELECT * FROM {table}")) for table in tables}

    def with_script(self, replace: dict[str, str]):
        """Run the migrator with migration 060 swapped for a wrong one (a test of the verifier, which must refuse it)."""
        real = database_module._migration_scripts()
        text = SCRIPT.read_text(encoding="utf-8")
        for old, new in replace.items():
            assert old in text, old
            text = text.replace(old, new, 1)
        patched = [(number, resource, text.encode("utf-8") if number == 60 else data) for number, resource, data in real]
        return unittest.mock.patch.object(database_module, "_migration_scripts", lambda: patched)


class RegistrationTests(Schema59File):
    def test_the_version_the_step_and_the_digest_are_registered(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[60])
        step = MIGRATION_STEPS[60]
        self.assertEqual(((), ("_verify_skill_lint_verdicts_shape",)), (step.pre_hooks, step.verifiers))
        self.assertTrue(step.atomic)

    def test_a_schema_59_file_has_no_table(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(59, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual({}, self.objects())


class UpgradeTests(Schema59File):
    def test_the_upgrade_adds_the_table_and_changes_no_stored_row(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:      # some settings history and an audit row, as a used controller has
            connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(1,'{}',?,0,'t','alex','first')", (HEX64,))
            connection.commit()
        before = self.everything_else()
        Database(self.path).migrate()
        self.assertEqual(before, {name: rows for name, rows in self.everything_else().items() if name in before})
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM skill_lint_verdicts").fetchone()[0])

    def test_the_pre_upgrade_backup_is_written_and_has_no_table(self) -> None:
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v59-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(59, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        self.assertEqual({}, self.objects(backup))                                  # restoring it is the rollback
        self.assertEqual(0o600, backup.stat().st_mode & 0o777)

    def test_an_upgrade_equals_a_fresh_install_for_these_objects(self) -> None:
        Database(self.path).migrate()
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        upgraded, new = self.objects(), self.objects(fresh)
        self.assertEqual(set(upgraded), set(new))
        for name in new:
            self.assertEqual(_normalize_sql(new[name]), _normalize_sql(upgraded[name]), name)

    def test_every_earlier_schema_upgrades_to_a_file_with_the_table(self) -> None:
        for start in (1, 27, 30, 48, 52, 58):
            with self.subTest(start=start), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "controller.sqlite3"
                _migrate_to(path, start)
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
                    self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
                self.assertEqual(OBJECTS, set(self.objects(path)))

    def test_an_older_build_refuses_schema_60(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 59]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 59):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).connect()

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added_and_the_upgrade_returns_it(self) -> None:
        Database(self.path).migrate()
        current_rows = self.everything_else()
        newer_tables = {"runtime_questions", "request_cloud_events", "plan_cloud_origins", "job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries", *SCHEMA71_72_TABLES}
        self.assertTrue(all(not rows for name, rows in current_rows.items() if name in newer_tables), "newer fixture ledgers start empty")
        kept = {name: rows for name, rows in current_rows.items() if name not in newer_tables}
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(INSERT, ROW)
            connection.commit()
            drop_schema60_objects(connection)
            connection.execute("PRAGMA user_version=59")
            connection.commit()
        self.assertEqual({}, self.objects())
        self.assertEqual(kept, self.everything_else())
        Database(self.path).migrate()
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM skill_lint_verdicts").fetchone()[0])      # (the rows went with the table)


class RowTests(Schema59File):
    def setUp(self) -> None:
        super().setUp()
        Database(self.path).migrate()

    def connection(self):
        return closing(sqlite3.connect(self.path, isolation_level=None))

    def test_a_row_is_kept_and_cannot_be_changed_or_removed(self) -> None:
        with self.connection() as connection:
            connection.execute(INSERT, ROW)
            for statement in ("UPDATE skill_lint_verdicts SET verdict='FAIL'", "DELETE FROM skill_lint_verdicts", "UPDATE skill_lint_verdicts SET findings_json='[]' WHERE sequence_id=1",
                              "DELETE FROM skill_lint_verdicts WHERE sequence_id=1"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            self.assertEqual([ROW], list(connection.execute(f"SELECT {COLUMNS} FROM skill_lint_verdicts")))

    def test_the_key_is_unique_and_any_part_of_it_makes_a_new_row(self) -> None:
        with self.connection() as connection:
            connection.execute(INSERT, ROW)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(INSERT, (*ROW[:4], "FAIL", '["x"]', *ROW[6:]))         # (same key, even with another verdict)
            for index, value in ((0, OTHER), (1, "other-adapter"), (2, HEX64), (3, 2)):
                row = list(ROW)
                row[index] = value
                with self.subTest(field=COLUMNS.split(",")[index]):
                    connection.execute(INSERT, tuple(row))
            self.assertEqual(5, connection.execute("SELECT COUNT(*) FROM skill_lint_verdicts").fetchone()[0])

    def test_the_columns_are_checked_in_the_database(self) -> None:
        bad = {
            "a skill digest of the wrong length": (0, "a" * 63), "an upper-case digest": (0, "A" * 64), "a digest that is not hexadecimal": (0, "g" * 64),
            "an empty kind": (1, ""), "a kind that is too long": (1, "k" * 49), "an identity of the wrong length": (2, "b" * 63), "an identity that is not hexadecimal": (2, "z" * 64),
            "version zero": (3, 0), "a negative version": (3, -1), "a verdict that is neither": (4, "MAYBE"), "a lower-case verdict": (4, "pass"),
            "findings that are not JSON": (5, "["), "findings that are not an array": (5, "{}"), "findings that are a string": (5, '"x"'),
            "findings over 16 KiB": (5, findings_of_size(16385)), "no actor": (7, ""), "an actor that is too long": (7, "a" * 129),
        }
        with self.connection() as connection:
            for label, (index, value) in bad.items():
                row = list(ROW)
                row[index] = value
                with self.subTest(label), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(INSERT, tuple(row))
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM skill_lint_verdicts").fetchone()[0])

    def test_the_limits_are_exact(self) -> None:
        with self.connection() as connection:
            for index, value in ((5, findings_of_size(16384)), (1, "k" * 48), (1, "k"), (7, "a" * 128), (3, 10 ** 6)):
                row = list(ROW)
                row[index] = value
                row[3] = row[3] if index == 3 else 7 + index
                connection.execute(INSERT, tuple(row))
            self.assertEqual(16384, connection.execute("SELECT length(CAST(findings_json AS BLOB)) FROM skill_lint_verdicts WHERE sequence_id=1").fetchone()[0])

    def test_a_row_without_a_required_value_is_refused(self) -> None:
        with self.connection() as connection:
            for index in range(len(ROW)):
                row = list(ROW)
                row[index] = None
                with self.subTest(column=COLUMNS.split(",")[index]), self.assertRaisesRegex(sqlite3.IntegrityError, "NOT NULL"):
                    connection.execute(INSERT, tuple(row))


class VerifierTests(Schema59File):
    def test_a_table_that_is_missing_is_refused(self) -> None:
        with self.with_script({"CREATE TABLE skill_lint_verdicts (": "CREATE TABLE skill_lint_verdicts_other ("}):
            with self.assertRaises(ConfigurationError):
                Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(59, connection.execute("PRAGMA user_version").fetchone()[0])      # the transaction rolled back

    def test_a_file_at_the_current_schema_without_the_table_is_refused_when_opened(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema60_objects(connection, keep_newer=True)          # (the schema-61, 62, 63, 64, 65 and 66 tables stay: the file says it is at the current schema)
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        with self.assertRaisesRegex(ConfigurationError, "skill lint verdicts shape is incomplete"):
            Database(self.path).migrate()

    def test_columns_that_are_not_exact_are_refused(self) -> None:
        with self.with_script({"    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),\n": "    created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 128),\n    extra TEXT,\n"}):
            with self.assertRaisesRegex(ConfigurationError, "columns are not exact"):
                Database(self.path).migrate()

    def test_a_lost_check_or_key_is_refused(self) -> None:
        for label, replace in (("digest length", {"length(skill_digest)=64 AND ": ""}), ("verdict", {"CHECK(verdict IN ('PASS','FAIL'))": ""}), ("array", {" AND json_type(findings_json)='array'": ""}),
                               ("size", {" AND length(CAST(findings_json AS BLOB)) <= 16384": ""}), ("version", {"CHECK(linter_version >= 1)": ""}),
                               ("identity length", {"length(adapter_identity)=64 AND ": ""}), ("key", {",\n    UNIQUE(skill_digest, adapter_kind, adapter_identity, linter_version)": ""})):
            with self.subTest(label), self.with_script(replace):
                with self.assertRaisesRegex(ConfigurationError, "checks or composite foreign keys are incomplete"):
                    Database(self.path).migrate()

    def test_a_missing_index_or_trigger_is_refused(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        index = next(line for line in text.splitlines() if line.startswith("CREATE INDEX skill_lint_verdicts_skill_idx"))
        with self.with_script({index: ""}):
            with self.assertRaisesRegex(ConfigurationError, "indexes are incomplete"):
                Database(self.path).migrate()
        for trigger in ("skill_lint_verdicts_immutable_update", "skill_lint_verdicts_immutable_delete"):
            line = next(line for line in text.splitlines() if line.startswith(f"CREATE TRIGGER {trigger} "))
            with self.subTest(trigger), self.with_script({line: ""}):
                with self.assertRaisesRegex(ConfigurationError, "immutable triggers are incomplete"):
                    Database(self.path).migrate()

    def test_a_trigger_on_the_wrong_event_is_refused(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        line = next(line for line in text.splitlines() if line.startswith("CREATE TRIGGER skill_lint_verdicts_immutable_update "))
        with self.with_script({line: line.replace("BEFORE UPDATE", "BEFORE DELETE")}):
            with self.assertRaises(ConfigurationError):
                Database(self.path).migrate()


if __name__ == "__main__":
    unittest.main()
