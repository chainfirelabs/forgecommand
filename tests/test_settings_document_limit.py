"""FC-20.3a (D-053): the stored settings document may hold 262,144 characters (256 KiB), so the count limits bind before the size limit does.

* Migration 059 rebuilds ``controller_settings_versions`` with the larger length check and nothing else: every row, version, digest, ``based_on``, actor, reason and time is copied exactly, the
  immutable-row triggers are recreated, and the verifier refuses a rebuild that lost, changed or re-ordered anything, left the old limit, or left a trigger out.
* The upgrade writes the verified pre-upgrade backup first; a build that does not know schema 59 refuses the file.
* A document of exactly 262,144 characters is stored; one character more is refused in plain words before anything is stored, and the database check holds as well.
* 200 skills, 200 tool-server connections and 400 assignments of a typical size fit together (the measured sizes are pinned here, and the documentation states them).
* An intent's facts and result stay inside their bound even when the stored document is at its limit.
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

from forgecommand import cli as cli_module
from forgecommand import database as database_module
from forgecommand import intents as intents_module
from forgecommand import settings_store as settings_module
from forgecommand import skill_assignments as assignments_module
from forgecommand import skill_store as skill_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError
from forgecommand.settings_store import (
    CONNECTIONS, DEFAULTS, MCP_CONNECTIONS, SKILL_ASSIGNMENTS, SKILLS_REGISTRY, SettingsError, SettingsStore, digest_of_values,
)
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests.schema_downgrade import drop_schema59_objects
from tests.test_cloud_intents import CloudWorld
from tests.test_settings_cli import SettingsCliWorld
from tests.test_schema_upgrade_equivalence import _migrate_to as _migrate_scripts_to
from tests.test_schema_upgrade_equivalence import _normalize_sql

OLD_LIMIT = 32_768
NEW_LIMIT = 262_144
OWNER = "ac-0123456789abcdef"
HEX64 = "a" * 64
COLUMNS = "version,document_json,document_digest,based_on,changed_at,changed_by,reason"
INSERT = f"INSERT INTO controller_settings_versions({COLUMNS}) VALUES(?,?,?,?,?,?,?)"
SCRIPT = Path(database_module.__file__).parent / "migrations" / "059_settings_document_limit.sql"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _migrate_to(path: Path, version: int) -> None:
    """A genuine older file: the real runner over the first ``version`` scripts only (this module's scratch-database seeding is switched off for it, since it would restore the current template)."""
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _migrate_scripts_to(path, version)


def encoded(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def document_of_length(length: int) -> str:
    """A JSON text of exactly ``length`` characters (the stored column holds characters)."""
    filler = length - len('{"x":""}')
    assert filler >= 0
    return '{"x":"' + "y" * filler + '"}'


# ====================================================================================================== typical entries (neutral values, built by the real canonicalisers)
def typical_skill(index: int, package: str) -> dict:
    return {"id": f"example-skill-{index:03d}", "name": f"Example skill number {index}", "version": "1.4.2", "digest": package, "format": "instruction-package",
            "adapter_kinds": ["example-adapter", "other-adapter"], "declared_tools": ["read-file", "write-file", "search-text", "list-folder"], "declared_executables": ["git", "make"],
            "owner": OWNER, "scope": "project:acme/application-service" if index % 2 else "deployment",
            "provenance": {"kind": "imported-file", "ref": f"skills/example-skill-{index:03d}/SKILL.md"}, "status": "enabled"}


def typical_connection(index: int, *, padding: int = 0) -> dict:
    return {"id": f"example-tools-{index:03d}", "name": f"Example tool server number {index}", "owner": OWNER, "scope": "project:acme/application-service" if index % 2 else "deployment",
            "kind": "external-http", "command": None, "url": f"https://tools-{index:03d}.example.test/mcp/v1" + "/pad" * (padding // 4) + "x" * (padding % 4),
            "auth_key": f"example-key-{index:03d}", "declared_tools": [], "health": None, "status": "enabled"}


def typical_assignment(index: int) -> dict:
    subject = f"skill:example-skill-{index % 200:03d}" if index % 2 == 0 else f"mcp:example-tools-{index % 200:03d}"
    return {"subject": subject, "target": f"role:example-role-{index:03d}", "effect": "allow" if index % 3 else "deny"}


def typical_lists(package: str, *, padding: int = 0) -> dict:
    """The three lists at their count limits: 200 skills, 200 connections, 400 assignments (``padding`` lengthens the connection addresses to reach an exact document size)."""
    each, extra = divmod(padding, skill_module.MAX_ENTRIES)
    return {
        SKILLS_REGISTRY: skill_module.canonical_skills([typical_skill(index, package) for index in range(200)]),
        MCP_CONNECTIONS: skill_module.canonical_connections([typical_connection(index, padding=each + (1 if index < extra else 0)) for index in range(200)]),
        SKILL_ASSIGNMENTS: assignments_module.canonical_assignments([typical_assignment(index) for index in range(400)]),
    }


# ====================================================================================================== the migration
class Schema58File(unittest.TestCase):
    """A genuine schema-58 file: this release's own migrator, given only the scripts 001 to 058."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        _migrate_to(self.path, 58)

    def rows(self, path: Path | None = None) -> list[tuple]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return list(connection.execute("SELECT * FROM controller_settings_versions ORDER BY version"))

    def history(self) -> list[tuple]:
        """Versions that differ in every column: the first document is the defaults with its true digest, one is exactly as long as schema 58 allows, one has an odd digest and a long reason."""
        defaults = encoded(DEFAULTS)
        return [
            (1, defaults, digest_of_values(DEFAULTS), 0, "2026-10-01T09:00:00+00:00", "alex", "first settings"),
            (2, document_of_length(OLD_LIMIT), HEX64, 1, "2026-10-02T10:30:00+00:00", "team-reviewer", "r" * 300),
            (3, '{"x":"unicode \\u00e9 kept"}', "0123456789abcdef" * 4, 2, "2026-10-03T11:45:00+00:00", "a" * 128, "x"),
            (4, "{}", "f" * 64, 3, "2026-10-04T12:00:00+00:00", "alex", "smallest"),
        ]

    def seed(self, rows: list[tuple] | None = None) -> list[tuple]:
        rows = rows if rows is not None else self.history()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executemany(INSERT, rows)
            connection.commit()
        return rows

    def table_sql(self, path: Path | None = None) -> dict[str, str]:
        with closing(sqlite3.connect(path or self.path)) as connection:
            return {name: sql for name, sql in connection.execute("SELECT name,sql FROM sqlite_master WHERE tbl_name='controller_settings_versions'")}

    def with_script(self, replace: dict[str, str] | None = None, script: str | None = None):
        """Run the migrator with migration 059 swapped for a wrong one (a test of the verifier, which must refuse it)."""
        real = database_module._migration_scripts()
        text = script if script is not None else SCRIPT.read_text(encoding="utf-8")
        for old, new in (replace or {}).items():
            assert old in text, old
            text = text.replace(old, new, 1)
        patched = [(number, resource, text.encode("utf-8") if number == 59 else data) for number, resource, data in real]
        return unittest.mock.patch.object(database_module, "_migration_scripts", lambda: patched)


class MigrationTests(Schema58File):
    def test_the_step_the_digest_and_the_version_are_registered(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[59])
        step = MIGRATION_STEPS[59]
        self.assertEqual(("_snapshot_settings_versions_59",), step.pre_hooks)
        self.assertEqual(("_verify_settings_document_limit_shape",), step.verifiers)
        self.assertTrue(step.atomic)

    def test_a_schema_58_file_has_the_old_limit(self) -> None:
        self.seed()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(58, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertIn("32768", self.table_sql()["controller_settings_versions"])
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(INSERT, (5, document_of_length(OLD_LIMIT + 1), HEX64, 4, "t", "a", "r"))

    def test_the_upgrade_keeps_every_version_exactly_and_raises_the_limit(self) -> None:
        self.seed()
        before = self.rows()
        self.assertEqual(4, len(before))
        Database(self.path).migrate()
        after = self.rows()
        self.assertEqual(before, after)                                          # every column of every row, in order
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual(OLD_LIMIT, connection.execute("SELECT length(document_json) FROM controller_settings_versions WHERE version=2").fetchone()[0])
            self.assertEqual([(1, 0), (2, 1), (3, 2), (4, 3)], list(connection.execute("SELECT version,based_on FROM controller_settings_versions ORDER BY version")))
            self.assertEqual("r" * 300, connection.execute("SELECT reason FROM controller_settings_versions WHERE version=2").fetchone()[0])
            self.assertEqual(HEX64, connection.execute("SELECT document_digest FROM controller_settings_versions WHERE version=2").fetchone()[0])

    def test_the_upgrade_of_a_real_history_reads_the_same_before_and_after(self) -> None:
        store = SettingsStore(Database(self.path))
        for index in range(1, 6):
            store.change({CONNECTIONS: "on" if index % 2 else "off"}, based_on=index - 1, actor=f"actor-{index}", reason=f"change {index}", may_remove_lock=False)
        before = self.rows()
        values = SettingsStore(Database(self.path)).current().values
        digest = SettingsStore(Database(self.path)).current().digest
        Database(self.path).migrate()
        self.assertEqual(before, self.rows())
        after = SettingsStore(Database(self.path)).current()
        self.assertEqual((5, True, digest, values), (after.version, after.readable, after.digest, after.values))

    def test_only_the_length_check_differs_and_every_other_object_is_the_same(self) -> None:
        old = self.table_sql()
        Database(self.path).migrate()
        new = self.table_sql()
        self.assertEqual(set(old), set(new))                                      # the table and its two triggers; no other object refers to it
        self.assertEqual({"controller_settings_versions", "controller_settings_versions_immutable_update", "controller_settings_versions_immutable_delete"}, set(new))
        for name in old:
            self.assertEqual(_normalize_sql(old[name]).replace("2 and 32768", "2 and 262144"), _normalize_sql(new[name]), name)      # only the one number differs
        self.assertIn("2 and 262144", _normalize_sql(new["controller_settings_versions"]))
        self.assertNotIn("32768", new["controller_settings_versions"])

    def test_the_rows_stay_immutable_and_the_new_limit_is_exact_in_the_database(self) -> None:
        self.seed()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            for statement in ("UPDATE controller_settings_versions SET reason='x'", "DELETE FROM controller_settings_versions", "DELETE FROM controller_settings_versions WHERE version=1",
                              "UPDATE controller_settings_versions SET document_json='{}' WHERE version=2"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(INSERT, (5, document_of_length(NEW_LIMIT + 1), HEX64, 4, "t", "a", "r"))
            connection.execute(INSERT, (5, document_of_length(NEW_LIMIT), HEX64, 4, "t", "a", "r"))
            self.assertEqual(NEW_LIMIT, connection.execute("SELECT length(document_json) FROM controller_settings_versions WHERE version=5").fetchone()[0])
            for version, document in ((6, "{"), (6, "")):                         # (still at least two characters)
                with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(INSERT, (version, document, HEX64, 5, "t", "a", "r"))
            for bad in (("g" * 64,), ("a" * 63,), ("A" * 64,)):                   # (the digest check is kept)
                with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(INSERT, (6, "{}", bad[0], 5, "t", "a", "r"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):          # (based_on must be earlier)
                connection.execute(INSERT, (6, "{}", HEX64, 6, "t", "a", "r"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(INSERT, (6, "{}", HEX64, 5, "t", "a" * 129, "r"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(INSERT, (6, "{}", HEX64, 5, "t", "a", "r" * 301))

    def test_an_empty_history_upgrades(self) -> None:
        self.assertEqual([], self.rows())
        Database(self.path).migrate()
        self.assertEqual([], self.rows())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_the_pre_upgrade_backup_is_written_and_holds_the_old_history(self) -> None:
        rows = self.seed()
        Database(self.path).migrate()
        (backup,) = sorted(self.path.parent.glob(f"{self.path.name}.pre-v58-*.sqlite"))
        with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(58, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        self.assertEqual(rows, self.rows(backup))
        self.assertIn("32768", self.table_sql(backup)["controller_settings_versions"])      # restoring it is the rollback
        self.assertEqual(0o600, backup.stat().st_mode & 0o777)

    def test_an_older_build_refuses_schema_59(self) -> None:
        self.seed()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])      # (a build that stops at 58 refuses a file at 59 or later)
        before = self.rows()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 58]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 58):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).connect()
        self.assertEqual(before, self.rows())

    def test_a_rebuild_that_lost_a_version_is_refused_and_nothing_changes(self) -> None:
        self.seed()
        before = self.rows()
        with self.with_script({"SELECT version,document_json,document_digest,based_on,changed_at,changed_by,reason FROM controller_settings_versions ORDER BY version":
                               "SELECT version,document_json,document_digest,based_on,changed_at,changed_by,reason FROM controller_settings_versions WHERE version<>2 ORDER BY version"}):
            with self.assertRaisesRegex(ConfigurationError, "schema-59 settings rebuild did not preserve every version"):
                Database(self.path).migrate()
        self.assertEqual(before, self.rows())                                     # the transaction rolled back
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(58, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertIn("32768", self.table_sql()["controller_settings_versions"])
        self.assertEqual(1, len(sorted(self.path.parent.glob(f"{self.path.name}.pre-v58-*.sqlite"))))

    def test_a_rebuild_that_changed_a_column_is_refused(self) -> None:
        select = "SELECT version,document_json,document_digest,based_on,changed_at,changed_by,reason FROM controller_settings_versions ORDER BY version"
        for column, replacement in (("reason", "upper(reason)"), ("changed_by", "lower(changed_by)"), ("changed_at", "substr(changed_at,1,19)"), ("based_on", "CASE WHEN version=4 THEN 0 ELSE based_on END"),
                                    ("document_json", "replace(document_json,'y','z')"), ("document_digest", "CASE WHEN version=2 THEN '" + "b" * 64 + "' ELSE document_digest END")):
            with self.subTest(column), tempfile.TemporaryDirectory() as directory:
                self.path = Path(directory) / "controller.sqlite3"                  # (a fresh schema-58 file for each, since a rebuild that is accepted would upgrade it)
                _migrate_to(self.path, 58)
                self.seed([(index, document, digest, based, at, by.capitalize(), reason) for index, document, digest, based, at, by, reason in self.history()])
                before = self.rows()
                changed = select.replace(f",{column}", f",{replacement}", 1) if column != "reason" else select.replace(",reason FROM", f",{replacement} FROM", 1)
                with self.with_script({select: changed}):
                    with self.assertRaisesRegex(ConfigurationError, "did not preserve every version|changed a digest"):
                        Database(self.path).migrate()
                self.assertEqual(before, self.rows())
                with closing(sqlite3.connect(self.path)) as connection:
                    self.assertEqual(58, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_a_history_with_a_gap_is_refused(self) -> None:
        self.seed([self.history()[0], (3, "{}", HEX64, 1, "t", "a", "r")])
        before = self.rows()
        with self.assertRaisesRegex(ConfigurationError, "settings history has a gap"):
            Database(self.path).migrate()
        self.assertEqual(before, self.rows())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(58, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_a_history_that_does_not_start_at_one_is_refused(self) -> None:
        self.seed([(2, "{}", HEX64, 1, "t", "a", "r")])
        with self.assertRaisesRegex(ConfigurationError, "settings history has a gap"):
            Database(self.path).migrate()

    def test_a_rebuild_that_kept_the_old_limit_or_a_missing_trigger_is_refused(self) -> None:
        self.seed()
        before = self.rows()
        with self.with_script({"BETWEEN 2 AND 262144": "BETWEEN 2 AND 32768"}):
            with self.assertRaisesRegex(ConfigurationError, "limit was not raised"):
                Database(self.path).migrate()
        self.assertEqual(before, self.rows())
        with self.with_script({"BETWEEN 2 AND 262144": "BETWEEN 2 AND 262143"}):
            with self.assertRaisesRegex(ConfigurationError, "checks or composite foreign keys are incomplete"):
                Database(self.path).migrate()
        for trigger in ("controller_settings_versions_immutable_update", "controller_settings_versions_immutable_delete"):
            text = SCRIPT.read_text(encoding="utf-8")
            line = next(line for line in text.splitlines() if line.startswith(f"CREATE TRIGGER {trigger} "))
            with self.subTest(trigger), self.with_script({line: ""}):
                with self.assertRaisesRegex(ConfigurationError, "immutable triggers are incomplete"):
                    Database(self.path).migrate()
            self.assertEqual(before, self.rows())
        weak = next(line for line in SCRIPT.read_text(encoding="utf-8").splitlines() if line.startswith("CREATE TRIGGER controller_settings_versions_immutable_update "))
        with self.with_script({weak: "CREATE TRIGGER controller_settings_versions_immutable_update BEFORE UPDATE ON controller_settings_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;"
                                     .replace("BEFORE UPDATE", "BEFORE DELETE")}):
            with self.assertRaises(ConfigurationError):
                Database(self.path).migrate()

    def test_a_rebuild_that_changed_a_column_definition_is_refused(self) -> None:
        with self.with_script({"changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 128),": "changed_by TEXT NOT NULL CHECK(length(changed_by) BETWEEN 1 AND 64),"}):
            with self.assertRaisesRegex(ConfigurationError, "checks or composite foreign keys are incomplete"):
                Database(self.path).migrate()
        with self.with_script({"    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 300)\n": "    reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 300),\n    extra TEXT\n"}):
            with self.assertRaisesRegex(ConfigurationError, "columns are not exact"):
                Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(58, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_a_file_at_schema_59_with_the_old_limit_is_refused_when_opened(self) -> None:
        self.seed()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema59_objects(connection, keep_newer=True)                    # the old table in a file that says it is at the current schema
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        with self.assertRaisesRegex(ConfigurationError, "checks or composite foreign keys are incomplete"):      # (the schema-52 verifier, which every open runs, checks the limit of the schema the file is at)
            Database(self.path).migrate()

    def test_a_file_at_schema_58_with_the_new_limit_is_refused_when_opened(self) -> None:
        self.seed()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA user_version=58")
            connection.commit()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 58]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 58):
            with self.assertRaisesRegex(ConfigurationError, "checks or composite foreign keys are incomplete"):
                Database(self.path).migrate()

    def test_the_downgrade_helper_is_exact_and_the_history_round_trips(self) -> None:
        self.seed()
        Database(self.path).migrate()
        migrated = self.rows()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema59_objects(connection)
            connection.execute("PRAGMA user_version=58")
            connection.commit()
        self.assertEqual(migrated, self.rows())
        self.assertIn("32768", self.table_sql()["controller_settings_versions"])
        Database(self.path).migrate()
        self.assertEqual(migrated, self.rows())
        self.assertIn("262144", self.table_sql()["controller_settings_versions"])
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(INSERT, (5, document_of_length(NEW_LIMIT), HEX64, 4, "t", "a", "r"))
            connection.commit()
            with self.assertRaises(AssertionError):
                drop_schema59_objects(connection)                                 # a larger document cannot go back to the old table

    def test_every_earlier_schema_upgrades_to_a_table_with_the_new_limit(self) -> None:
        for start in (30, 48, 51, 52, 57):
            with self.subTest(start=start), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "controller.sqlite3"
                _migrate_to(path, start)
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
                    sql = connection.execute("SELECT sql FROM sqlite_master WHERE name='controller_settings_versions'").fetchone()
                    self.assertTrue(sql is not None and "262144" in sql[0] and "32768" not in sql[0], sql)


# ====================================================================================================== the limit in the settings store
class StoreWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        self.skills = SkillStore(Path(self.temp.name) / "runtime")
        self.store = SettingsStore(self.db, skills=self.skills)
        self.package = self.skills.add_package({"SKILL.md": "# Notes helper\n\nWhen asked for notes, write them as a short list.\n"})
        self.add_keys()

    def add_keys(self) -> None:
        """The stored keys the typical connections name (a connection names a key; it never holds one)."""
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executemany("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                                   "VALUES(?,'encrypted','{}','[\"tools.example.test\"]','e1','t','admin','t','admin','api')", [(f"example-key-{index:03d}",) for index in range(200)])
            connection.commit()

    def change(self, updates: dict) -> dict:
        return self.store.change(updates, based_on=self.store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def stored_lengths(self) -> list[tuple[int, int]]:
        return [(row[0], row[1]) for row in self.db.query("SELECT version,length(document_json) FROM controller_settings_versions ORDER BY version")]

    def exact_lists(self, target: int) -> dict:
        """The three lists at their count limits, with the connection addresses lengthened so the whole stored document is exactly ``target`` characters."""
        base = len(encoded({**DEFAULTS, **typical_lists(self.package)}))
        lists = typical_lists(self.package, padding=target - base)
        self.assertEqual(target, len(encoded({**DEFAULTS, **lists})))
        return lists


class LimitTests(StoreWorld):
    def test_the_limits_are_the_documented_numbers(self) -> None:
        self.assertEqual(262_144, settings_module.MAX_DOCUMENT_BYTES)
        self.assertEqual(131_072, skill_module.MAX_ENCODED_BYTES)
        self.assertEqual(NEW_LIMIT, 2 * skill_module.MAX_ENCODED_BYTES)
        self.assertEqual((200, 200, 400), (skill_module.MAX_ENTRIES, skill_module.MAX_ENTRIES, assignments_module.MAX_ASSIGNMENTS))

    def test_a_document_of_exactly_the_limit_is_stored(self) -> None:
        lists = self.exact_lists(NEW_LIMIT)
        done = self.change(lists)
        self.assertEqual(1, done["version"])
        self.assertEqual([(1, NEW_LIMIT)], self.stored_lengths())
        record = self.store.current()
        self.assertTrue(record.readable, record.problem)
        self.assertEqual(lists[SKILLS_REGISTRY], record.skills)
        self.assertEqual(digest_of_values(record.values), record.digest)
        with closing(sqlite3.connect(self.path)) as connection:                  # the database says the same: exactly NEW_LIMIT characters are held
            self.assertEqual(NEW_LIMIT, connection.execute("SELECT length(document_json) FROM controller_settings_versions").fetchone()[0])

    def test_one_character_over_is_refused_in_plain_words_before_anything_is_stored(self) -> None:
        self.change(self.exact_lists(NEW_LIMIT - 1))                            # one version, one character below the limit
        over = self.exact_lists(NEW_LIMIT + 1)
        plan = self.store.plan(over)
        self.assertIsNotNone(plan.blocked)
        self.assertIn("These settings are too large to keep", plan.blocked)
        self.assertIn("at most 256 KiB", plan.blocked)
        self.assertIn("Nothing was changed", plan.blocked)
        with self.assertRaisesRegex(SettingsError, "too large to keep: all of them together may hold at most 256 KiB") as caught:
            self.change(over)
        self.assertIn("Nothing was changed", str(caught.exception))
        self.assertEqual([(1, NEW_LIMIT - 1)], self.stored_lengths())            # nothing new was stored
        self.assertEqual(1, self.store.current().version)
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED'")))

    def test_the_database_check_holds_even_when_the_store_is_bypassed(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute(INSERT, (1, document_of_length(NEW_LIMIT), HEX64, 0, "t", "a", "r"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(INSERT, (2, document_of_length(NEW_LIMIT + 1), HEX64, 1, "t", "a", "r"))

    def test_each_list_may_hold_half_the_document_and_no_more(self) -> None:
        # One list is judged by its own encoded size, so a list that could never fit one document (more than half) is refused before the whole is added up.
        entries = [typical_connection(index) for index in range(200)]
        with unittest.mock.patch.object(skill_module, "MAX_ENCODED_BYTES", 131_072):
            skill_module.canonical_connections(entries)
        too_long = [typical_connection(index, padding=400) for index in range(200)]
        self.assertGreater(len(encoded(too_long)), skill_module.MAX_ENCODED_BYTES)
        with self.assertRaisesRegex(skill_module.SkillEntryInvalid, "too large to keep"):
            skill_module.canonical_connections(too_long)
        many = [{"subject": f"skill:example-skill-{index % 200:03d}", "target": f"role:r{index:03d}" + "x" * 40, "effect": "allow"} for index in range(400)]
        self.assertEqual(400, len(assignments_module.canonical_assignments(many)))        # (the 400 long entries that did not fit 32 KiB are one list now)

    def test_two_hundred_skills_two_hundred_connections_and_four_hundred_assignments_fit_together(self) -> None:
        lists = typical_lists(self.package)
        sizes = {name: len(encoded(value)) for name, value in lists.items()}
        base = len(encoded(DEFAULTS))
        total = len(encoded({**DEFAULTS, **lists}))
        # The measured sizes (neutral entries from the real canonicalisers); the documentation states them.
        self.assertEqual({SKILLS_REGISTRY: 101_691, MCP_CONNECTIONS: 58_891, SKILL_ASSIGNMENTS: 34_667}, sizes)
        self.assertEqual((717, 195_960), (base, total))      # (PX-11 W3 added one setting, 46 characters; FC-QUAL-FAST QF-6c added one setting, 41 characters; FC-34.1 added three settings, 126 characters; FC-22.4 added one setting, 42 characters, to the defaults; FC-23.1 added one, 30 characters; FC-24 added one, 21 characters; FC-27.1 added one, 37 characters; FC-28 added one, 33 characters)
        self.assertLess(total, settings_module.MAX_DOCUMENT_BYTES)
        for size in sizes.values():
            self.assertLess(size, skill_module.MAX_ENCODED_BYTES)
        self.assertEqual((200, 200, 400), tuple(len(lists[name]) for name in (SKILLS_REGISTRY, MCP_CONNECTIONS, SKILL_ASSIGNMENTS)))
        done = self.change(lists)
        self.assertEqual([SKILLS_REGISTRY, MCP_CONNECTIONS, SKILL_ASSIGNMENTS], sorted(done["changed"], key=lambda name: (name != SKILLS_REGISTRY, name != MCP_CONNECTIONS)))
        self.assertEqual([(1, total)], self.stored_lengths())
        record = self.store.current()
        self.assertEqual((200, 200, 400), (len(record.skills), len(record.mcp_connections), len(record.skill_assignments)))
        with self.assertRaisesRegex(skill_module.SkillEntryInvalid, "at most 200 entries"):                  # the count limits still bind
            skill_module.canonical_skills([*lists[SKILLS_REGISTRY], typical_skill(200, self.package)])
        with self.assertRaisesRegex(skill_module.SkillEntryInvalid, "at most 400 assignments"):
            assignments_module.canonical_assignments([*lists[SKILL_ASSIGNMENTS], typical_assignment(400)])

    def test_every_version_is_kept_so_the_history_grows_by_about_the_document(self) -> None:
        self.change(self.exact_lists(NEW_LIMIT - 10))
        self.change({CONNECTIONS: "on"})
        self.change({CONNECTIONS: "off"})
        lengths = self.stored_lengths()
        self.assertEqual([1, 2, 3], [version for version, _ in lengths])
        for _version, length in lengths:
            self.assertGreaterEqual(length, NEW_LIMIT - 10 - 1)
            self.assertLessEqual(length, NEW_LIMIT)
        rows = self.db.query("SELECT version,based_on FROM controller_settings_versions ORDER BY version")
        self.assertEqual([(1, 0), (2, 1), (3, 2)], [(row[0], row[1]) for row in rows])
        versions = [json.loads(row[0])["version"] for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY audit_id")]
        self.assertEqual([1, 2, 3], versions)

    def test_the_audit_row_of_a_near_limit_change_stays_small(self) -> None:
        self.change(self.exact_lists(NEW_LIMIT))
        rows = self.db.query("SELECT details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED'")
        self.assertEqual(1, len(rows))
        self.assertLess(len(rows[0][0]), 60_000)
        details = json.loads(rows[0][0])
        for name in (SKILLS_REGISTRY, MCP_CONNECTIONS):
            self.assertEqual(skill_module.MAX_AUDIT_ENTRIES, len(details["changes"][name]["now"]["entries"]))
        self.assertEqual(skill_module.MAX_AUDIT_ENTRIES, len(details["changes"][SKILL_ASSIGNMENTS]["now"]["entries"]))

    def test_a_preview_of_a_near_limit_change_is_bounded(self) -> None:
        plan = self.store.plan(self.exact_lists(NEW_LIMIT))
        self.assertIsNone(plan.blocked)
        self.assertLessEqual(len(plan.lines), 3 * (skill_module.MAX_LINES + 1) + 3)
        self.assertLess(len(json.dumps({"lines": list(plan.lines), "notes": list(plan.notes)})), intents_module.MAX_RESULT_BYTES)


# ====================================================================================================== intents and results with a near-limit document
class IntentBoundTests(CloudWorld):
    def near_limit_version(self, state: str = "off") -> None:
        """Store (directly, as an older release could have) a version whose document is exactly the limit; this world has no skill store, so the document is read, never changed through it."""
        package = "e" * 64
        base = len(encoded({**DEFAULTS, **typical_lists(package), CONNECTIONS: state}))
        document = {**DEFAULTS, **typical_lists(package, padding=NEW_LIMIT - base), CONNECTIONS: state}
        text = encoded(document)
        self.assertEqual(NEW_LIMIT, len(text))
        self._raw_insert(text, digest_of_values(document))

    def _raw_insert(self, text: str, digest: str) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions VALUES(1,?,?,0,'t','setup','near the limit')", (text, digest))
            connection.commit()

    def test_the_facts_and_the_result_of_a_cloud_change_stay_bounded_with_a_document_at_the_limit(self) -> None:
        self.near_limit_version("off")
        record = self.store.current()
        self.assertTrue(record.readable, record.problem)
        self.assertEqual(NEW_LIMIT, self.db.query("SELECT length(document_json) FROM controller_settings_versions WHERE version=1")[0][0])
        params = {"value": "on", "based_on": 1}
        query = "/api/v1/intents/precondition?type=admin.cloud.set_connections&target=cloud"
        status, _headers, reading = self.get(query, self.people["alex-phone"])
        self.assertEqual(200, status, reading)
        self.assertLess(len(json.dumps(reading)), intents_module.MAX_RESULT_BYTES)
        self.assertEqual(["off"], [reading["facts"]["settings"][CONNECTIONS]])
        self.assertNotIn(SKILLS_REGISTRY, reading["facts"]["settings"])
        status, shown = self.preview("alex-phone", "admin.cloud.set_connections", "cloud", params)
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertLess(len(json.dumps(shown)), intents_module.MAX_RESULT_BYTES)
        body = self.must("alex-phone", "admin.cloud.set_connections", "cloud", params)
        self.assertNotIn("truncated", body["result"])                             # the result is the change's result, not the stand-in for one that was too large
        self.assertEqual((2, 1, ["cloud.connections"]), (body["result"]["version"], body["result"]["was_version"], body["result"]["changed"]))
        self.assertEqual({"cloud.connections", "cloud.air_gapped_lock", "cloud.new_projects_default"}, set(body["result"]["settings"]))
        self.assertLess(len(json.dumps(body)), intents_module.MAX_RESULT_BYTES)
        self.assertEqual("on", self.store.current().values[CONNECTIONS])
        details = [json.loads(row["details_json"]) for row in self.audit("CLOUD_SETTINGS_CHANGED")]
        self.assertEqual({"cloud.connections": {"was": "off", "now": "on"}}, details[-1]["changes"])
        self.assertLess(len(json.dumps(details[-1])), 60_000)

    def test_a_change_that_would_pass_the_limit_is_blocked_in_the_preview(self) -> None:
        self.near_limit_version("on")                                             # ("off" is one character longer than "on")
        status, shown = self.preview("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "off", "based_on": 1})
        self.assertEqual(200, status, shown)
        self.assertIn("too large to keep", shown["preview"]["blocked"])
        self.assertIn("at most 256 KiB", shown["preview"]["blocked"])
        self.assertEqual("on", self.store.current().values[CONNECTIONS])


# ====================================================================================================== the workstation commands with a near-limit document
class NearLimitCliTests(SettingsCliWorld):
    PACKAGE = "e" * 64

    def insert_version(self, version: int, state: str) -> dict:
        """Store (directly, as an older release could have) a version whose document is the three lists at their count limits, padded so that it holds exactly the limit when ``state`` is off."""
        base = len(encoded({**DEFAULTS, **typical_lists(self.PACKAGE), CONNECTIONS: "off"}))
        document = {**DEFAULTS, **typical_lists(self.PACKAGE, padding=NEW_LIMIT - base), CONNECTIONS: state}
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute(INSERT, (version, encoded(document), digest_of_values(document), version - 1, f"2026-10-{version % 28 + 1:02d}T10:00:00+00:00", "alex", f"change number {version}"))
            connection.commit()
        return document

    def add_keys(self) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.executemany("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                                   "VALUES(?,'encrypted','{}','[\"tools.example.test\"]','e1','t','admin','t','admin','api')", [(f"example-key-{index:03d}",) for index in range(200)])
            connection.commit()

    def test_the_import_limit_is_a_named_constant_with_room_for_the_largest_export(self) -> None:
        document = self.insert_version(1, "off")
        code, out, err = self.cli("settings", "export", str(Path(self.temp.name) / "measure.json"))
        self.assertEqual(0, code, out + err)
        size = (Path(self.temp.name) / "measure.json").stat().st_size
        self.assertEqual(NEW_LIMIT, len(encoded(document)))
        self.assertGreater(size, 65_536)                                         # (the old cap would have refused this very file)
        self.assertLess(size, 400_000)                                           # measured about 361,000 bytes for the 200/200/400 document at the limit
        self.assertEqual(1024 * 1024, cli_module.SETTINGS_IMPORT_MAX_BYTES)
        self.assertGreater(cli_module.SETTINGS_IMPORT_MAX_BYTES, 2.5 * size)     # a clear margin for the indentation of any shape of document

    def test_an_export_at_the_document_limit_imports_exactly(self) -> None:
        self.add_keys()
        document = self.insert_version(1, "off")
        target = Path(self.temp.name) / "settings.json"
        code, out, err = self.cli("settings", "export", str(target))
        self.assertEqual(0, code, out + err)
        exported = json.loads(target.read_text())
        self.assertEqual((1, document), (exported["version"], exported["settings"]))
        exported["settings"][CONNECTIONS] = "on"                                 # edit the file, as an operator would
        target.write_text(json.dumps(exported, indent=2, sort_keys=True) + "\n")
        code, out, err = self.cli("settings", "import", str(target), "--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual(("CHANGED", 2), (json.loads(out)["status"], json.loads(out)["version"]))
        stored = self.store().current()
        self.assertTrue(stored.readable, stored.problem)
        self.assertEqual({**document, CONNECTIONS: "on"}, stored.values)         # every list comes back exactly
        self.assertEqual("imported from settings.json", stored.reason)
        after = Path(self.temp.name) / "after.json"
        self.assertEqual(0, self.cli("settings", "export", str(after))[0])
        again = json.loads(after.read_text())
        self.assertEqual((2, exported["settings"]), (again["version"], again["settings"]))

    def test_a_file_over_the_limit_is_refused_in_plain_words_and_nothing_changes(self) -> None:
        self.insert_version(1, "off")
        target = Path(self.temp.name) / "settings.json"
        self.assertEqual(0, self.cli("settings", "export", str(target))[0])
        text = target.read_text()
        target.write_text(text + " " * (cli_module.SETTINGS_IMPORT_MAX_BYTES + 1 - len(text.encode("utf-8"))))
        self.assertEqual(cli_module.SETTINGS_IMPORT_MAX_BYTES + 1, target.stat().st_size)
        code, out, _err = self.cli("settings", "import", str(target), "--yes")
        self.assertEqual(1, code)
        self.assertIn("could not be read", out)
        self.assertIn("at most 1024 KiB", out)
        self.assertIn("Nothing was changed", out)
        self.assertEqual(1, self.store().current().version)
        target.write_text(text + " " * (cli_module.SETTINGS_IMPORT_MAX_BYTES - len(text.encode("utf-8"))))     # exactly at the limit is still read
        self.assertEqual(cli_module.SETTINGS_IMPORT_MAX_BYTES, target.stat().st_size)
        code, out, _err = self.cli("settings", "import", str(target), "--yes")
        self.assertEqual((0, "UNCHANGED"), (code, json.loads(out)["status"]))

    def test_history_of_fifty_near_limit_versions_lists_metadata_never_the_documents(self) -> None:
        for version in range(1, 51):
            self.insert_version(version, "off" if version % 2 else "on")
        self.assertEqual(NEW_LIMIT, self.db.query("SELECT length(document_json) FROM controller_settings_versions WHERE version=1")[0][0])
        # The ceilings: measured, 50 versions come to about 18 KB as indented JSON and 5.7 KB in plain text (about 360 and 110 bytes each), so 64 KiB and 32 KiB leave a margin of more than three times
        # while the full documents would be 13 MB.
        code, out, err = self.cli("settings", "history", "--limit", "50")
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertLess(len(out.encode("utf-8")), 64 * 1024)
        self.assertEqual(list(range(50, 0, -1)), [item["version"] for item in result["versions"]])
        for item in result["versions"]:
            self.assertEqual({"version", "changed_at", "changed_by", "reason", "readable", "problem", "state", "based_on", "changes", "digest"}, set(item))
            self.assertEqual(12, len(item["digest"]))
            self.assertNotIn("settings", item)
        self.assertEqual(["cloud.connections: off → on"], result["versions"][0]["changes"])           # (the one-line summary stays; it names five entries at most)
        self.assertNotIn("settings", result["current"])
        self.assertIn("forgecommand settings export", result["full_document"])
        self.assertNotIn("SKILL.md", out)                                            # (a marker only the full documents hold)
        plain_code, plain, err = self.cli("settings", "history", "--limit", "50", json_output=False)
        self.assertEqual(0, plain_code, plain + err)
        self.assertLess(len(plain.encode("utf-8")), 32 * 1024)
        self.assertIn("Version 50", plain)
        self.assertNotIn("SKILL.md", plain)
        logs = sorted((Settings.from_root(self.root).runtime_dir / "logs" / "cli").glob("cli-*.jsonl"))
        history_lines = [line for path in logs for line in path.read_text().splitlines() if '"history"' in line]
        self.assertEqual(2, len(history_lines))                                  # (the JSON run and the plain run each logged one line)
        for line in history_lines:
            self.assertLess(len(line.encode("utf-8")), 64 * 1024)
            self.assertNotIn("SKILL.md", line)


if __name__ == "__main__":
    unittest.main()
