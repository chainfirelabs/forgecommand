"""FC-20.5b: migration 061 adds ``mcp_probe_results``, the health rows of the controller-side tool-server probe.

* The table is new and nothing else changes: an upgrade from schema 60 (and from every earlier schema) ends with exactly the objects a fresh install has, no stored row of any older table is
  touched, and the upgrade writes the verified pre-upgrade backup first.
* The rows are immutable evidence: no update, no delete; a new probe is a new row; the columns are checked in the database (connection id and digest shape, outcome code, words, the tool count and
  names bounded at 500 names and 32 KiB, and a tools digest that exists exactly for a success).
* The verifier refuses a table that is missing, has the wrong columns, lost a check or a trigger; a build that does not know schema 61 refuses the file.
* The downgrade helper removes exactly what the schema added.
"""
from __future__ import annotations

import hashlib
import json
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
from tests.schema_downgrade import drop_schema61_objects, SCHEMA71_72_TABLES
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql

SCRIPT = Path(database_module.__file__).parent / "migrations" / "061_mcp_probe_results.sql"
HEX64 = "a" * 64
OTHER = "b" * 64
COLUMNS = "connection_id,url_digest,probed_at,probed_by,outcome,words,tool_count,tool_names_json,tools_digest"
INSERT = f"INSERT INTO mcp_probe_results({COLUMNS}) VALUES(?,?,?,?,?,?,?,?,?)"
ROW = ("tools-one", HEX64, "2026-10-19T09:00:00+00:00", "alex", "ok", "the tool server answered and listed 2 tools", 2, '["one","two"]', OTHER)
FAILED = ("tools-one", HEX64, "2026-10-19T09:00:00+00:00", "alex", "unreachable", "could not reach: the address did not answer", 0, "[]", None)
OBJECTS = {"mcp_probe_results", "mcp_probe_results_connection_idx", "mcp_probe_results_immutable_update", "mcp_probe_results_immutable_delete"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _migrate_to(path: Path, version: int) -> None:
    """A genuine older file: the real runner over the first ``version`` scripts only (this module's scratch-database seeding is switched off for it, since it would restore the current template)."""
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


def names_of_size(size: int) -> str:
    """A JSON array text of exactly ``size`` bytes."""
    filler = size - len('[""]')
    assert filler >= 0
    return '["' + "x" * filler + '"]'


class Schema60File(unittest.TestCase):
    """A genuine schema-60 file: this release's own migrator, given only the scripts 001 to 060."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 60)

    def objects(self, path: Path | None = None) -> dict[str, str | None]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {name: sql for name, sql in connection.execute("SELECT name,sql FROM sqlite_master WHERE tbl_name='mcp_probe_results'")}

    def everything_else(self, path: Path | None = None) -> dict[str, list[tuple]]:
        """Every row of every table other than the new one (and than the tables schemas 62, 63, 64, 65 and 66 added after it)."""
        with closing(sqlite3.connect(path or self.path)) as connection:
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('mcp_probe_results','plan_templates','plan_template_events','external_jobs','external_job_events','ui_layouts','task_hold_events','skill_fixture_runs','task_assessment_steps','assessment_run_events') ORDER BY name")]
            return {table: list(connection.execute(f"SELECT * FROM {table}")) for table in tables}

    def with_script(self, replace: dict[str, str]):
        """Run the migrator with migration 061 swapped for a wrong one (a test of the verifier, which must refuse it)."""
        real = database_module._migration_scripts()
        text = SCRIPT.read_text(encoding="utf-8")
        for old, new in replace.items():
            assert old in text, old
            text = text.replace(old, new, 1)
        patched = [(number, resource, text.encode("utf-8") if number == 61 else data) for number, resource, data in real]
        return unittest.mock.patch.object(database_module, "_migration_scripts", lambda: patched)


class RegistrationTests(Schema60File):
    def test_the_version_the_step_and_the_digest_are_registered(self) -> None:
        self.assertEqual(99, CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[61])
        step = MIGRATION_STEPS[61]
        self.assertEqual(((), ("_verify_mcp_probe_results_shape",)), (step.pre_hooks, step.verifiers))
        self.assertTrue(step.atomic)

    def test_a_schema_60_file_has_no_table(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(60, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual({}, self.objects())


class UpgradeTests(Schema60File):
    def test_the_upgrade_adds_the_table_and_changes_no_stored_row(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:      # some settings history and a verdict, as a used controller has
            connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(1,'{}',?,0,'t','alex','first')", (HEX64,))
            connection.execute("INSERT INTO skill_lint_verdicts(skill_digest,adapter_kind,adapter_identity,linter_version,verdict,findings_json,created_at,created_by) "
                               "VALUES(?,'example-adapter',?,1,'PASS','[]','t','controller')", (HEX64, OTHER))
            connection.commit()
        before = self.everything_else()
        Database(self.path).migrate()
        self.assertEqual(before, {name: rows for name, rows in self.everything_else().items() if name in before})
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM mcp_probe_results").fetchone()[0])

    def test_the_pre_upgrade_backup_is_written_and_has_no_table(self) -> None:
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v60-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(60, connection.execute("PRAGMA user_version").fetchone()[0])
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
        for start in (1, 27, 30, 48, 52, 58, 59):
            with self.subTest(start=start), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "controller.sqlite3"
                _migrate_to(path, start)
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
                    self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
                self.assertEqual(OBJECTS, set(self.objects(path)))

    def test_an_older_build_refuses_schema_61(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 60]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 60):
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
            drop_schema61_objects(connection)
            connection.execute("PRAGMA user_version=60")
            connection.commit()
        self.assertEqual({}, self.objects())
        self.assertEqual(kept, self.everything_else())
        Database(self.path).migrate()
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM mcp_probe_results").fetchone()[0])      # (the rows went with the table)


class RowTests(Schema60File):
    def setUp(self) -> None:
        super().setUp()
        Database(self.path).migrate()

    def connection(self):
        return closing(sqlite3.connect(self.path, isolation_level=None))

    def test_a_row_is_kept_and_cannot_be_changed_or_removed(self) -> None:
        with self.connection() as connection:
            connection.execute(INSERT, ROW)
            for statement in ("UPDATE mcp_probe_results SET outcome='unreachable'", "DELETE FROM mcp_probe_results", "UPDATE mcp_probe_results SET words='x' WHERE sequence_id=1",
                              "DELETE FROM mcp_probe_results WHERE sequence_id=1"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            self.assertEqual([ROW], list(connection.execute(f"SELECT {COLUMNS} FROM mcp_probe_results")))

    def test_every_probe_is_a_new_row_even_with_the_same_answer(self) -> None:
        with self.connection() as connection:
            for _ in range(3):
                connection.execute(INSERT, ROW)
            connection.execute(INSERT, FAILED)
            self.assertEqual([1, 2, 3, 4], [row[0] for row in connection.execute("SELECT sequence_id FROM mcp_probe_results ORDER BY sequence_id")])

    def test_the_columns_are_checked_in_the_database(self) -> None:
        bad = {
            "an empty connection id": (0, ""), "a connection id that is too long": (0, "c" * 49), "an upper-case connection id": (0, "Tools"), "a connection id with a space": (0, "tools one"),
            "a digest of the wrong length": (1, "a" * 63), "an upper-case digest": (1, "A" * 64), "a digest that is not hexadecimal": (1, "g" * 64),
            "no actor": (3, ""), "an actor that is too long": (3, "a" * 129),
            "an empty outcome": (4, ""), "an outcome with a capital": (4, "Ok"), "an outcome with a space": (4, "not ok"), "an outcome that is too long": (4, "o" * 33),
            "empty words": (5, ""), "words over 600 characters": (5, "w" * 601),
            "a negative count": (6, -1), "a count over 500": (6, 501),
            "names that are not JSON": (7, "["), "names that are not an array": (7, "{}"), "names that are a string": (7, '"x"'), "names over 32 KiB": (7, names_of_size(32769)),
            "more names than the count": (7, '["one","two","three"]'),
            "a success with no digest": (8, None), "a digest of the wrong length on a success": (8, "b" * 63),
        }
        with self.connection() as connection:
            for label, (index, value) in bad.items():
                row = list(ROW)
                row[index] = value
                with self.subTest(label), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(INSERT, tuple(row))
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM mcp_probe_results").fetchone()[0])

    def test_a_digest_exists_for_a_success_and_only_for_a_success(self) -> None:
        with self.connection() as connection:
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(INSERT, (*FAILED[:8], OTHER))                       # (a failure with a digest)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(INSERT, (*ROW[:8], None))                           # (a success without one)
            connection.execute(INSERT, FAILED)
            connection.execute(INSERT, ROW)

    def test_the_limits_are_exact(self) -> None:
        names = json.dumps([f"n{index:03d}" for index in range(500)], separators=(",", ":"))
        with self.connection() as connection:
            cases = [{7: names_of_size(32768)}, {6: 500, 7: names}, {0: "c" * 48}, {0: "c"}, {3: "a" * 128}, {5: "w" * 600}, {6: 2, 7: '["one","two"]'},
                     {4: "o" * 32, 6: 0, 7: "[]", 8: None}, {4: "a_b_c", 6: 0, 7: "[]", 8: None}]
            for changes in cases:
                row = list(ROW)
                for index, value in changes.items():
                    row[index] = value
                with self.subTest(changes=sorted(changes)):
                    connection.execute(INSERT, tuple(row))
            self.assertEqual(len(cases), connection.execute("SELECT COUNT(*) FROM mcp_probe_results").fetchone()[0])

    def test_a_row_without_a_required_value_is_refused(self) -> None:
        with self.connection() as connection:
            for index in range(len(ROW) - 1):          # (the digest may be missing on a failure, not on a success)
                row = list(ROW)
                row[index] = None
                with self.subTest(column=COLUMNS.split(",")[index]), self.assertRaisesRegex(sqlite3.IntegrityError, "NOT NULL"):
                    connection.execute(INSERT, tuple(row))


class VerifierTests(Schema60File):
    def test_a_table_that_is_missing_is_refused(self) -> None:
        with self.with_script({"CREATE TABLE mcp_probe_results (": "CREATE TABLE mcp_probe_results_other ("}):
            with self.assertRaises(ConfigurationError):
                Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(60, connection.execute("PRAGMA user_version").fetchone()[0])      # the transaction rolled back

    def test_a_file_at_schema_61_without_the_table_is_refused_when_opened(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema61_objects(connection)
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        with self.assertRaisesRegex(ConfigurationError, "tool-server probe results shape is incomplete"):
            Database(self.path).migrate()

    def test_columns_that_are_not_exact_are_refused(self) -> None:
        with self.with_script({"    tools_digest TEXT CHECK(": "    extra TEXT,\n    tools_digest TEXT CHECK("}):
            with self.assertRaisesRegex(ConfigurationError, "columns are not exact"):
                Database(self.path).migrate()

    def test_a_lost_check_is_refused(self) -> None:
        for label, replace in (("connection id length", {"length(connection_id) BETWEEN 1 AND 48 AND ": ""}), ("connection id shape", {" AND connection_id NOT GLOB '*[^a-z0-9-]*'": ""}),
                               ("digest length", {"length(url_digest)=64 AND ": ""}), ("actor", {"CHECK(length(probed_by) BETWEEN 1 AND 128)": ""}),
                               ("outcome", {"CHECK(length(outcome) BETWEEN 1 AND 32 AND outcome NOT GLOB '*[^a-z_]*')": ""}), ("words", {"CHECK(length(words) BETWEEN 1 AND 600)": ""}),
                               ("count", {"CHECK(tool_count BETWEEN 0 AND 500)": ""}), ("array", {" AND json_type(tool_names_json)='array'": ""}),
                               ("size", {" AND length(CAST(tool_names_json AS BLOB)) <= 32768": ""}), ("names against count", {" AND json_array_length(tool_names_json) <= tool_count": ""}),
                               ("tools digest", {"tools_digest TEXT CHECK(tools_digest IS NULL OR (length(tools_digest)=64 AND tools_digest NOT GLOB '*[^0-9a-f]*')),": "tools_digest TEXT,"}),
                               ("success and digest", {",\n    CHECK((outcome='ok') = (tools_digest IS NOT NULL))": ""})):
            with self.subTest(label), self.with_script(replace):
                with self.assertRaisesRegex(ConfigurationError, "checks or composite foreign keys are incomplete"):
                    Database(self.path).migrate()

    def test_a_missing_index_or_trigger_is_refused(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        index = next(line for line in text.splitlines() if line.startswith("CREATE INDEX mcp_probe_results_connection_idx"))
        with self.with_script({index: ""}):
            with self.assertRaisesRegex(ConfigurationError, "indexes are incomplete"):
                Database(self.path).migrate()
        for trigger in ("mcp_probe_results_immutable_update", "mcp_probe_results_immutable_delete"):
            line = next(line for line in text.splitlines() if line.startswith(f"CREATE TRIGGER {trigger} "))
            with self.subTest(trigger), self.with_script({line: ""}):
                with self.assertRaisesRegex(ConfigurationError, "immutable triggers are incomplete"):
                    Database(self.path).migrate()

    def test_a_trigger_on_the_wrong_event_is_refused(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        line = next(line for line in text.splitlines() if line.startswith("CREATE TRIGGER mcp_probe_results_immutable_update "))
        with self.with_script({line: line.replace("BEFORE UPDATE", "BEFORE DELETE")}):
            with self.assertRaises(ConfigurationError):
                Database(self.path).migrate()


if __name__ == "__main__":
    unittest.main()
