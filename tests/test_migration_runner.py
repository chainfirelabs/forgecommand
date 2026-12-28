import os
import shutil
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import (
    CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database, MigrationStep,
)
from forgecommand.errors import ConfigurationError

REAL_MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
NEXT_SCHEMA_VERSION = CURRENT_SCHEMA_VERSION + 1
SCRIPT_NEXT = f"CREATE TABLE migration_probe_next(x INTEGER);\nPRAGMA user_version={NEXT_SCHEMA_VERSION};\n"


def _backups(path: Path) -> list[Path]:
    return sorted(path.parent.glob(f"{path.name}.pre-v*.sqlite"))


def _version(path: Path) -> int:
    with sqlite3.connect(path) as connection:
        return int(connection.execute("PRAGMA user_version").fetchone()[0])


class MigrationRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "controller.sqlite3"

    def _database_at(self, version: int, path: Path | None = None) -> Path:
        target = path or self.path
        with sqlite3.connect(target) as connection:
            for script in sorted(REAL_MIGRATIONS.glob("*.sql")):
                if int(script.name.split("_", 1)[0]) <= version:
                    connection.executescript(script.read_text(encoding="utf-8"))
        return target

    def _script_dir(self, name: str = "scripts") -> Path:
        target = self.root / name
        shutil.copytree(REAL_MIGRATIONS, target)
        return target

    def _next_version_patches(self, scripts: Path, verifier):
        (scripts / f"{NEXT_SCHEMA_VERSION:03d}_probe.sql").write_text(SCRIPT_NEXT, encoding="utf-8")
        import hashlib
        digest = hashlib.sha256((scripts / f"{NEXT_SCHEMA_VERSION:03d}_probe.sql").read_bytes()).hexdigest()
        return (
            patch.object(database_module, "CURRENT_SCHEMA_VERSION", NEXT_SCHEMA_VERSION),
            patch.object(database_module, "_migration_directory", lambda: scripts),
            patch.dict(MIGRATION_DIGESTS, {NEXT_SCHEMA_VERSION: digest}),
            patch.dict(MIGRATION_STEPS, {NEXT_SCHEMA_VERSION: MigrationStep(verifiers=("_verify_probe_next",), atomic=True)}),
            patch.object(Database, "_verify_probe_next", staticmethod(verifier), create=True),
        )

    def test_plan_and_digest_tables_cover_every_version_exactly(self) -> None:
        expected = set(range(1, CURRENT_SCHEMA_VERSION + 1))
        self.assertEqual(expected, set(MIGRATION_STEPS))
        self.assertEqual(expected, set(MIGRATION_DIGESTS))
        for version in range(18, CURRENT_SCHEMA_VERSION + 1):
            self.assertTrue(MIGRATION_STEPS[version].atomic)
            self.assertTrue(MIGRATION_STEPS[version].verifiers)
            for name in MIGRATION_STEPS[version].verifiers + (MIGRATION_STEPS[version].open_verifiers or ()):
                self.assertTrue(callable(getattr(Database, name)), name)

    def test_fresh_database_needs_no_backup_and_reaches_current(self) -> None:
        Database(self.path).migrate()
        self.assertEqual(CURRENT_SCHEMA_VERSION, _version(self.path))
        self.assertEqual([], _backups(self.path))

    def test_current_database_opens_without_backup_or_rewrite(self) -> None:
        Database(self.path).migrate()
        before = {item.name for item in self.root.iterdir()}
        Database(self.path).migrate()
        Database(self.path).migrate()
        self.assertEqual(before, {item.name for item in self.root.iterdir()})
        self.assertEqual([], _backups(self.path))

    def test_upgrade_writes_verified_private_backup_first(self) -> None:
        self._database_at(29)
        Database(self.path).migrate()
        self.assertEqual(CURRENT_SCHEMA_VERSION, _version(self.path))
        backups = _backups(self.path)
        self.assertEqual(1, len(backups))
        self.assertRegex(backups[0].name, r"^controller\.sqlite3\.pre-v29-\d{8}T\d{12}Z\.sqlite$")
        self.assertEqual(0o600, stat.S_IMODE(backups[0].stat().st_mode))
        with sqlite3.connect(f"{backups[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual(29, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_failing_next_migration_leaves_prior_version_and_verified_backup(self) -> None:
        Database(self.path).migrate()
        scripts = self._script_dir()

        def failing(connection):
            raise ConfigurationError("probe verifier rejects the next schema")

        patches = self._next_version_patches(scripts, failing)
        for item in patches:
            item.start()
        try:
            with self.assertRaisesRegex(ConfigurationError, rf"schema-{NEXT_SCHEMA_VERSION} immutable ledger migration failed.*pre-upgrade backup"):
                Database(self.path).migrate()
        finally:
            for item in reversed(patches):
                item.stop()
        self.assertEqual(CURRENT_SCHEMA_VERSION, _version(self.path))
        with sqlite3.connect(self.path) as connection:
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='migration_probe_next'").fetchone())
        backups = _backups(self.path)
        self.assertEqual(1, len(backups))
        self.assertIn(f"pre-v{CURRENT_SCHEMA_VERSION}-", backups[0].name)
        with sqlite3.connect(f"{backups[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_next_migration_with_verifier_entry_applies(self) -> None:
        Database(self.path).migrate()
        scripts = self._script_dir()
        patches = self._next_version_patches(scripts, lambda connection: None)
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        Database(self.path).migrate()
        self.assertEqual(NEXT_SCHEMA_VERSION, _version(self.path))
        self.assertEqual(1, len(_backups(self.path)))

    def test_edited_historical_script_is_refused_before_any_change(self) -> None:
        scripts = self._script_dir()
        with (scripts / "005_retry_decisions.sql").open("a", encoding="utf-8") as handle:
            handle.write("\n-- tampered\n")
        self._database_at(29)
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "005 does not match its pinned digest"):
                Database(self.path).migrate()
        self.assertEqual(29, _version(self.path))
        self.assertEqual([], _backups(self.path))

    def test_edited_script_refused_for_fresh_database_without_creating_it(self) -> None:
        scripts = self._script_dir()
        (scripts / "031_machine_registry.sql").write_text("-- empty\n", encoding="utf-8")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "pinned digest"):
                Database(self.path).migrate()
        self.assertFalse(self.path.exists())

    def test_missing_gapped_extra_and_duplicate_script_sets_are_refused(self) -> None:
        cases = {}
        missing = self._script_dir("missing"); (missing / "017_run_intents.sql").unlink(); cases["gap"] = missing
        tail = self._script_dir("tail"); (tail / "031_machine_registry.sql").unlink(); cases["missing-last"] = tail
        extra = self._script_dir("extra"); (extra / f"{NEXT_SCHEMA_VERSION:03d}_extra.sql").write_text(SCRIPT_NEXT, encoding="utf-8"); cases["extra"] = extra
        duplicate = self._script_dir("duplicate"); (duplicate / "017_other.sql").write_text("select 1;\n", encoding="utf-8"); cases["duplicate"] = duplicate
        misnamed = self._script_dir("misnamed"); (misnamed / "x_bad.sql").write_text("select 1;\n", encoding="utf-8"); cases["misnamed"] = misnamed
        for label, scripts in cases.items():
            with self.subTest(label), patch.object(database_module, "_migration_directory", lambda scripts=scripts: scripts):
                path = self.root / f"{label}.sqlite3"
                with self.assertRaises(ConfigurationError):
                    Database(path).migrate()
                self.assertFalse(path.exists())

    def test_version_without_plan_entry_or_digest_fails_closed(self) -> None:
        reduced = {key: value for key, value in MIGRATION_STEPS.items() if key != 25}
        with patch.object(database_module, "MIGRATION_STEPS", reduced):
            with self.assertRaisesRegex(ConfigurationError, "does not cover every schema version"):
                Database(self.path).migrate()
        self.assertFalse(self.path.exists())
        scripts = self._script_dir()
        (scripts / f"{NEXT_SCHEMA_VERSION:03d}_probe.sql").write_text(SCRIPT_NEXT, encoding="utf-8")
        with patch.object(database_module, "CURRENT_SCHEMA_VERSION", NEXT_SCHEMA_VERSION), patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "does not cover every schema version"):
                Database(self.path).migrate()
        self.assertFalse(self.path.exists())

    def test_atomic_range_version_without_verifier_is_refused(self) -> None:
        weakened = dict(MIGRATION_STEPS)
        weakened[22] = MigrationStep()
        with patch.object(database_module, "MIGRATION_STEPS", weakened):
            with self.assertRaisesRegex(ConfigurationError, "schema 22 has no atomic verified migration plan"):
                Database(self.path).migrate()

    def test_opening_a_database_with_an_unplanned_version_fails_closed(self) -> None:
        Database(self.path).migrate()
        reduced = {key: value for key, value in MIGRATION_STEPS.items() if key != 24}
        with patch.object(database_module, "MIGRATION_STEPS", reduced):
            with self.assertRaisesRegex(ConfigurationError, "schema 24 has no verifier"):
                Database(self.path).connect()

    def test_future_database_is_refused_without_backup_or_write(self) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute(f"PRAGMA user_version={CURRENT_SCHEMA_VERSION + 1}")
        with self.assertRaisesRegex(ConfigurationError, "newer than this controller"):
            Database(self.path).migrate()
        self.assertEqual([], _backups(self.path))
        self.assertEqual(CURRENT_SCHEMA_VERSION + 1, _version(self.path))

    @unittest.skipIf(os.geteuid() == 0, "directory permissions are not enforced for root")
    def test_unwritable_backup_location_aborts_without_migrating(self) -> None:
        directory = self.root / "locked"
        directory.mkdir()
        target = self._database_at(29, directory / "controller.sqlite3")
        directory.chmod(0o500)
        self.addCleanup(directory.chmod, 0o700)
        with self.assertRaisesRegex(ConfigurationError, "database was not changed"):
            Database(target).migrate()
        self.assertEqual(29, _version(target))

    def test_post_migration_foreign_key_violation_fails_closed_with_backup(self) -> None:
        self._database_at(29)
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,"
                "controller_version,policy_version,task_template_version,status) VALUES('a','missing-task',1,'d',?,'/x','{}','v','p','1','VERIFIED')",
                ("b" * 40,),
            )
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()
        self.assertEqual(1, len(_backups(self.path)))

    def test_whole_database_verification_rejects_integrity_and_foreign_key_problems(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,"
                "controller_version,policy_version,task_template_version,status) VALUES('a','missing-task',1,'d',?,'/x','{}','v','p','1','VERIFIED')",
                ("b" * 40,),
            )
            with self.assertRaisesRegex(ConfigurationError, "foreign-key violations"):
                Database._verify_whole_database(connection, None)
        class Fake:
            def execute(self, sql):
                class Row:
                    def fetchone(self): return ("*** in database main ***",)
                return Row()
        with self.assertRaisesRegex(ConfigurationError, "integrity check"):
            Database._verify_whole_database(Fake(), Path("/backup"))


if __name__ == "__main__":
    unittest.main()
