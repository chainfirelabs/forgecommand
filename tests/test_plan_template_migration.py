"""FC-21.1: migration 062 adds ``plan_templates`` and ``plan_template_events``, the append-only ledger of pre-approved plan templates.

* The tables are new and nothing else changes: an upgrade from schema 61 (and from every earlier schema) ends with exactly the objects a fresh install has, no stored row of any older table is
  touched, and the upgrade writes the verified pre-upgrade backup first (rolling back means restoring it).
* The rows are immutable: no update, no delete; the columns are checked in the database (the template id and digest shapes, the version, the target kind, bounded JSON, and a revocation that
  names a version that exists).
* The verifier refuses a table that is missing, has the wrong columns, lost a check, a key or a trigger; a build that does not know schema 62 refuses the file.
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
from tests.schema_downgrade import drop_schema62_objects, SCHEMA71_72_TABLES
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql

SCRIPT = Path(database_module.__file__).parent / "migrations" / "062_plan_templates.sql"
HEX64 = "a" * 64
COLUMNS = "template_id,version,principal_id,target_kind,target_id,member_ids_json,spec_json,spec_sha256,expires_at,confirmed_at,confirmed_by,confirmed_by_account,intent_id"
INSERT = f"INSERT INTO plan_templates({COLUMNS}) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"
ROW = ("pt-0123456789abcdef", 1, "example-automation", "repository", "example-project", '["example-project"]', '{"risk_ceiling":"LOW"}', HEX64, "2026-12-01T00:00:00+00:00",
       "2026-10-19T09:00:00+00:00", "alex-phone", "ac-0123456789abcdef", "intent-1")
EVENT_COLUMNS = "template_id,version,event_type,occurred_at,actor,reason,intent_id"
EVENT_INSERT = f"INSERT INTO plan_template_events({EVENT_COLUMNS}) VALUES(?,?,?,?,?,?,?)"
EVENT = ("pt-0123456789abcdef", 1, "REVOKED", "2026-10-20T09:00:00+00:00", "alex-phone", "no longer needed", "intent-2")
OBJECTS = {"plan_templates", "plan_templates_principal_idx", "plan_templates_immutable_update", "plan_templates_immutable_delete",
           "plan_template_events", "plan_template_events_immutable_update", "plan_template_events_immutable_delete",
           "sqlite_autoindex_plan_templates_1", "sqlite_autoindex_plan_template_events_1"}      # (the two composite keys)
TABLES = ("plan_templates", "plan_template_events")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _migrate_to(path: Path, version: int) -> None:
    """A genuine older file: the real runner over the first ``version`` scripts only (this module's scratch-database seeding is switched off for it)."""
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


class Schema61File(unittest.TestCase):
    """A genuine schema-61 file: this release's own migrator, given only the scripts 001 to 061."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 61)

    def objects(self, path: Path | None = None) -> dict[str, str | None]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {name: sql for name, sql in connection.execute("SELECT name,sql FROM sqlite_master WHERE tbl_name IN ('plan_templates','plan_template_events')")}

    def everything_else(self, path: Path | None = None) -> dict[str, list[tuple]]:
        """Every row of every table other than the new ones (and than the tables schemas 63, 64, 65 and 66 added after them)."""
        with closing(sqlite3.connect(path or self.path)) as connection:
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT IN ('plan_templates','plan_template_events','external_jobs','external_job_events','ui_layouts','task_hold_events','skill_fixture_runs','task_assessment_steps','assessment_run_events') ORDER BY name")]
            return {table: list(connection.execute(f"SELECT * FROM {table}")) for table in tables}

    def with_script(self, replace: dict[str, str]):
        """Run the migrator with migration 062 swapped for a wrong one (a test of the verifier, which must refuse it)."""
        real = database_module._migration_scripts()
        text = SCRIPT.read_text(encoding="utf-8")
        for old, new in replace.items():
            assert old in text, old
            text = text.replace(old, new, 1)
        patched = [(number, resource, text.encode("utf-8") if number == 62 else data) for number, resource, data in real]
        return unittest.mock.patch.object(database_module, "_migration_scripts", lambda: patched)


class RegistrationTests(Schema61File):
    def test_the_version_the_step_and_the_digest_are_registered(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[62])
        step = MIGRATION_STEPS[62]
        self.assertEqual(((), ("_verify_plan_templates_shape",)), (step.pre_hooks, step.verifiers))
        self.assertTrue(step.atomic)

    def test_a_schema_61_file_has_no_tables(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(61, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual({}, self.objects())


class UpgradeTests(Schema61File):
    def test_the_upgrade_adds_the_tables_and_changes_no_stored_row(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:      # a used controller: a principal, a token, an audit trail
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('example-automation','automation','t','alex')")
            connection.commit()
        before = self.everything_else()
        Database(self.path).migrate()
        self.assertEqual(before, {name: rows for name, rows in self.everything_else().items() if name in before})
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            for table in TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

    def test_the_pre_upgrade_backup_is_written_and_has_no_tables(self) -> None:
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v61-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(61, connection.execute("PRAGMA user_version").fetchone()[0])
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

    def test_every_earlier_schema_upgrades_to_a_file_with_the_tables(self) -> None:
        for start in (1, 27, 30, 39, 48, 52, 58, 59, 60):
            with self.subTest(start=start), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "controller.sqlite3"
                _migrate_to(path, start)
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
                    self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
                self.assertEqual(OBJECTS, set(self.objects(path)))

    def test_an_older_build_refuses_schema_62(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 61]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 61):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).connect()

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added_and_the_upgrade_returns_it(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('example-automation','automation','t','alex')")
            connection.execute(INSERT, ROW)
            connection.execute(EVENT_INSERT, EVENT)
            connection.commit()
        current_rows = self.everything_else()
        newer_tables = {"runtime_questions", "request_cloud_events", "plan_cloud_origins", "job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries", *SCHEMA71_72_TABLES}
        self.assertTrue(all(not rows for name, rows in current_rows.items() if name in newer_tables), "newer fixture ledgers start empty")
        kept = {name: rows for name, rows in current_rows.items() if name not in newer_tables}
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema62_objects(connection)
            connection.execute("PRAGMA user_version=61")
            connection.commit()
        self.assertEqual({}, self.objects())
        self.assertEqual(kept, self.everything_else())
        Database(self.path).migrate()
        self.assertEqual(OBJECTS, set(self.objects()))
        with closing(sqlite3.connect(self.path)) as connection:
            for table in TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])      # (the rows went with the tables)


class RowTests(Schema61File):
    def setUp(self) -> None:
        super().setUp()
        Database(self.path).migrate()
        with self.connection() as connection:
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('example-automation','automation','t','alex')")

    def connection(self):
        return closing(sqlite3.connect(self.path, isolation_level=None))

    def test_rows_are_kept_and_cannot_be_changed_or_removed(self) -> None:
        with self.connection() as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute(INSERT, ROW)
            connection.execute(EVENT_INSERT, EVENT)
            for statement in ("UPDATE plan_templates SET target_id='x'", "DELETE FROM plan_templates", "UPDATE plan_templates SET version=2 WHERE template_id='pt-0123456789abcdef'",
                              "UPDATE plan_template_events SET reason='x'", "DELETE FROM plan_template_events", "UPDATE plan_template_events SET actor='x' WHERE version=1"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            self.assertEqual([ROW], list(connection.execute(f"SELECT {COLUMNS} FROM plan_templates")))
            self.assertEqual([EVENT], list(connection.execute(f"SELECT {EVENT_COLUMNS} FROM plan_template_events")))

    def test_the_key_is_the_template_and_the_version(self) -> None:
        with self.connection() as connection:
            connection.execute(INSERT, ROW)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(INSERT, ROW)                                                       # the same version twice
            connection.execute(INSERT, (ROW[0], 2, *ROW[2:]))
            connection.execute(INSERT, ("pt-fedcba9876543210", *ROW[1:]))
            self.assertEqual(3, connection.execute("SELECT COUNT(*) FROM plan_templates").fetchone()[0])

    def test_the_columns_are_checked_in_the_database(self) -> None:
        bad = {
            "a template id with no prefix": (0, "xx-0123456789abcdef"), "a template id that is too short": (0, "pt-0123"), "an upper-case template id": (0, "pt-0123456789ABCDEF"),
            "a version of zero": (1, 0), "a negative version": (1, -1),
            "a target kind that is not known": (3, "organisation"), "an empty target": (4, ""), "a target that is too long": (4, "t" * 201),
            "members that are not JSON": (5, "["), "members that are not an array": (5, "{}"), "no members": (5, "[]"), "too many members": (5, "[" + ",".join(['"m"'] * 201) + "]"),
            "a specification that is not JSON": (6, "{"), "a specification that is not an object": (6, "[]"), "a specification over 16 KiB": (6, '{"x":"' + "y" * 16384 + '"}'),
            "a digest of the wrong length": (7, "a" * 63), "an upper-case digest": (7, "A" * 64), "a digest that is not hexadecimal": (7, "g" * 64),
            "an expiry that is too short": (8, "soon"), "a confirmation time that is too short": (9, "now"), "no confirmer": (10, ""), "a confirmer that is too long": (10, "c" * 129),
            "an account id with no prefix": (11, "xx-0123456789abcdef"), "an account id of the wrong length": (11, "ac-0123"), "no intent": (12, ""), "an intent id that is too long": (12, "i" * 81),
        }
        with self.connection() as connection:
            for label, (index, value) in bad.items():
                row = list(ROW)
                row[index] = value
                with self.subTest(label), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(INSERT, tuple(row))
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM plan_templates").fetchone()[0])

    def test_the_limits_are_exact_and_a_local_confirmer_has_no_account(self) -> None:
        with self.connection() as connection:
            cases = [{0: "pt-" + "f" * 16}, {1: 2 ** 40}, {3: "group"}, {4: "t" * 200}, {5: "[" + ",".join(['"m"'] * 200) + "]"}, {10: "c" * 128}, {11: None, 10: "local:uid:1000"}, {12: "i" * 80},
                     {6: '{"x":"' + "y" * (16384 - len('{"x":""}')) + '"}'}]
            for position, changes in enumerate(cases):
                row = list(ROW)
                row[1] = position + 1
                for index, value in changes.items():
                    row[index] = value
                with self.subTest(changes=sorted(changes)):
                    connection.execute(INSERT, tuple(row))
            self.assertEqual(len(cases), connection.execute("SELECT COUNT(*) FROM plan_templates").fetchone()[0])

    def test_a_row_without_a_required_value_is_refused(self) -> None:
        with self.connection() as connection:
            for index in range(len(ROW)):
                if index == 11:
                    continue                                                                          # (the account may be missing: the workstation has none)
                row = list(ROW)
                row[index] = None
                with self.subTest(column=COLUMNS.split(",")[index]), self.assertRaisesRegex(sqlite3.IntegrityError, "NOT NULL"):
                    connection.execute(INSERT, tuple(row))

    def test_a_template_names_a_principal_that_exists(self) -> None:
        with self.connection() as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                connection.execute(INSERT, (ROW[0], 1, "no-such-principal", *ROW[3:]))

    def test_an_event_names_a_version_that_exists_and_only_revoked_is_an_event_and_once(self) -> None:
        with self.connection() as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                connection.execute(EVENT_INSERT, EVENT)                                               # no such version yet
            connection.execute(INSERT, ROW)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                connection.execute(EVENT_INSERT, (EVENT[0], 2, *EVENT[2:]))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(EVENT_INSERT, (*EVENT[:2], "DELETED", *EVENT[3:]))
            for index, value in ((3, "t"), (4, ""), (4, "a" * 129), (5, ""), (5, "r" * 501), (6, ""), (6, "i" * 81)):
                row = list(EVENT)
                row[index] = value
                with self.subTest(index=index, value=value[:5]), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(EVENT_INSERT, tuple(row))
            connection.execute(EVENT_INSERT, EVENT)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(EVENT_INSERT, EVENT)                                               # a version is revoked once


class VerifierTests(Schema61File):
    def test_a_table_that_is_missing_is_refused(self) -> None:
        for old, new in (("CREATE TABLE plan_templates (", "CREATE TABLE plan_templates_other ("), ("CREATE TABLE plan_template_events (", "CREATE TABLE plan_template_events_other (")):
            with self.subTest(old=old), self.with_script({old: new}):
                with self.assertRaises(ConfigurationError):
                    Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(61, connection.execute("PRAGMA user_version").fetchone()[0])      # the transaction rolled back

    def test_a_file_at_schema_62_without_the_tables_is_refused_when_opened(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema62_objects(connection)
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        with self.assertRaisesRegex(ConfigurationError, "plan templates shape is incomplete"):
            Database(self.path).migrate()

    def test_columns_that_are_not_exact_are_refused(self) -> None:
        for old in ("    intent_id TEXT NOT NULL CHECK(length(intent_id) BETWEEN 1 AND 80),\n    PRIMARY KEY (template_id, version)", "    intent_id TEXT NOT NULL CHECK(length(intent_id) BETWEEN 1 AND 80),\n    PRIMARY KEY (template_id, version, event_type)"):
            with self.subTest(old=old[-40:]), self.with_script({old: "    extra TEXT,\n" + old}):
                with self.assertRaisesRegex(ConfigurationError, "columns are not exact"):
                    Database(self.path).migrate()

    def test_a_lost_check_or_key_is_refused(self) -> None:
        cases = {
            "template id shape": {"length(template_id)=19 AND substr(template_id,1,3)='pt-' AND substr(template_id,4) NOT GLOB '*[^0-9a-f]*'": "length(template_id)>0"},
            "version": {"CHECK(version >= 1)": ""}, "principal": {" REFERENCES operator_principals(principal_id)": ""},
            "target kind": {"CHECK(target_kind IN ('repository','group'))": ""}, "target length": {"CHECK(length(target_id) BETWEEN 1 AND 200)": ""},
            "members array": {" AND json_type(member_ids_json)='array'": ""}, "members count": {" AND json_array_length(member_ids_json) BETWEEN 1 AND 200": ""},
            "members size": {" AND length(CAST(member_ids_json AS BLOB)) <= 65536": ""},
            "specification object": {" AND json_type(spec_json)='object'": ""}, "specification size": {" AND length(CAST(spec_json AS BLOB)) <= 16384": ""},
            "digest length": {"length(spec_sha256)=64 AND ": ""}, "digest shape": {" AND spec_sha256 NOT GLOB '*[^0-9a-f]*'": ""},
            "expiry": {"CHECK(length(expires_at) BETWEEN 10 AND 40)": ""}, "confirmer": {"CHECK(length(confirmed_by) BETWEEN 1 AND 128)": ""},
            "account": {"CHECK(confirmed_by_account IS NULL OR (length(confirmed_by_account)=19 AND substr(confirmed_by_account,1,3)='ac-' AND substr(confirmed_by_account,4) NOT GLOB '*[^0-9a-f]*'))": ""},
            "template key": {",\n    PRIMARY KEY (template_id, version)\n);\nCREATE INDEX": "\n);\nCREATE INDEX"},
            "event type": {"CHECK(event_type IN ('REVOKED'))": ""}, "event reason": {"CHECK(length(reason) BETWEEN 1 AND 500)": ""}, "event actor": {"CHECK(length(actor) BETWEEN 1 AND 128)": ""},
            "event key": {"PRIMARY KEY (template_id, version, event_type),\n    FOREIGN KEY": "FOREIGN KEY"},
            "event version": {",\n    FOREIGN KEY (template_id, version) REFERENCES plan_templates(template_id, version)": ""},
        }
        for label, replace in cases.items():
            with self.subTest(label), self.with_script(replace):
                with self.assertRaisesRegex(ConfigurationError, "checks or composite foreign keys are incomplete|columns are not exact"):
                    Database(self.path).migrate()

    def test_a_missing_index_or_trigger_is_refused(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        index = next(line for line in text.splitlines() if line.startswith("CREATE INDEX plan_templates_principal_idx"))
        with self.with_script({index: ""}):
            with self.assertRaisesRegex(ConfigurationError, "indexes are incomplete"):
                Database(self.path).migrate()
        for trigger in ("plan_templates_immutable_update", "plan_templates_immutable_delete", "plan_template_events_immutable_update", "plan_template_events_immutable_delete"):
            line = next(line for line in text.splitlines() if line.startswith(f"CREATE TRIGGER {trigger} "))
            with self.subTest(trigger), self.with_script({line: ""}):
                with self.assertRaisesRegex(ConfigurationError, "immutable triggers are incomplete"):
                    Database(self.path).migrate()

    def test_a_trigger_on_the_wrong_event_is_refused(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        for trigger in ("plan_templates_immutable_update", "plan_template_events_immutable_delete"):
            line = next(line for line in text.splitlines() if line.startswith(f"CREATE TRIGGER {trigger} "))
            wrong = line.replace("BEFORE UPDATE", "BEFORE INSERT") if "update" in trigger else line.replace("BEFORE DELETE", "BEFORE INSERT")
            with self.subTest(trigger), self.with_script({line: wrong}):
                with self.assertRaises(ConfigurationError):
                    Database(self.path).migrate()


if __name__ == "__main__":
    unittest.main()
