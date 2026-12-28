"""P6-06: a failed migration says where the database is and how to go back; a retry reuses its backup."""
from __future__ import annotations

import contextlib
import io
import os
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

from forgecommand import migrate_init
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError
from tests.zone_pin import pin_zone

REAL_MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
FAILING_VERSION = 33


class MigrationFailureWordingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.path = self.root / "controller.sqlite3"
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA journal_mode=WAL")   # the way an installed controller database is kept
            for script in sorted(REAL_MIGRATIONS.glob("*.sql")):
                if int(script.name.split("_", 1)[0]) < FAILING_VERSION:
                    connection.executescript(script.read_text(encoding="utf-8"))
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.old_schema = FAILING_VERSION - 1

    def backups(self) -> list[Path]:
        return sorted(self.root.glob("controller.sqlite3.pre-v*.sqlite"))

    def failing(self):
        return patch.object(Database, "_verify_capacity_pools_shape", side_effect=ConfigurationError("injected verifier failure"))

    def fail_once(self) -> str:
        with self.failing(), self.assertRaises(ConfigurationError) as caught:
            Database(self.path).migrate()
        return str(caught.exception)

    def test_atomic_failure_names_schema_backup_and_the_way_back(self) -> None:
        message = self.fail_once()
        backup = self.backups()[0]
        self.assertIn(f"schema-{FAILING_VERSION} immutable ledger migration failed", message)
        self.assertIn(f"The pre-upgrade backup is {backup}.", message)
        self.assertIn(f"is now at schema {self.old_schema}; this release needs schema {CURRENT_SCHEMA_VERSION}", message)
        self.assertIn("run the upgrade again: it continues from that schema", message)
        self.assertIn("stop ForgeCommand; move", message)
        self.assertIn(f"{self.path}-wal and {self.path}-shm", message)
        self.assertIn(f"copy the backup {backup} (schema {self.old_schema}", message)
        self.assertIn("start the earlier release", message)
        self.assertIn("`forgecommand restore` does not take this file", message)

    def test_nonatomic_failure_carries_the_same_guidance(self) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA user_version=1")
        with self.assertRaises(ConfigurationError) as caught:
            Database(self.path).migrate()       # version 2 re-adds a column that exists: the half-upgraded failure
        message = str(caught.exception)
        self.assertIn("migration stopped partway", message)
        self.assertIn("is now at schema 1;", message)
        self.assertIn(f"this release needs schema {CURRENT_SCHEMA_VERSION}", message)
        self.assertIn(str(self.backups()[0]), message)
        self.assertIn("stop ForgeCommand; move", message)

    def test_unreadable_schema_is_reported_as_unknown(self) -> None:
        class Broken:
            def execute(self, *_args):
                raise sqlite3.OperationalError("disk I/O error")
        text = Database(self.path)._failed_migration_guidance(Broken(), None)   # type: ignore[arg-type]
        self.assertIn("is now at schema unknown;", text)
        self.assertIn("forgecommand backup create", text)

    def test_retry_after_the_same_failure_writes_no_new_backup(self) -> None:
        self.fail_once()
        first = self.backups()
        self.assertEqual(1, len(first))
        message = self.fail_once()
        self.assertEqual(first, self.backups())
        self.assertIn(f"The pre-upgrade backup is {first[0]}.", message)
        Database(self.path).migrate()
        self.assertEqual(first, self.backups())
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_a_database_changed_after_the_backup_gets_a_new_backup(self) -> None:
        self.fail_once()
        with sqlite3.connect(self.path) as connection:       # the earlier release ran in between and wrote
            connection.execute("CREATE TABLE written_in_between(x)")
        later = os.stat(self.backups()[0]).st_mtime_ns + 5_000_000_000
        os.utime(self.path, ns=(later, later))
        self.fail_once()
        self.assertEqual(2, len(self.backups()))

    def test_uncheckpointed_commits_after_the_backup_block_reuse(self) -> None:
        self.fail_once()
        database = Database(self.path)
        self.assertIsNotNone(database._reusable_pre_migration_backup(self.old_schema))
        holder = sqlite3.connect(self.path)
        self.addCleanup(holder.close)
        holder.execute("PRAGMA wal_autocheckpoint=0")
        holder.execute("CREATE TABLE written_to_the_log(x)")
        holder.commit()
        self.assertGreater(os.stat(f"{self.path}-wal").st_size, 0)
        self.assertIsNone(database._reusable_pre_migration_backup(self.old_schema))

    def test_a_backup_that_fails_verification_is_not_reused(self) -> None:
        self.fail_once()
        original = self.backups()[0]
        original.write_bytes(b"not a database" * 100)
        os.chmod(original, 0o600)
        self.fail_once()
        self.assertEqual(2, len(self.backups()))

    def test_a_sibling_with_the_wrong_schema_or_mode_is_not_reused(self) -> None:
        self.fail_once()
        original = self.backups()[0]
        os.chmod(original, 0o644)
        self.fail_once()
        self.assertEqual(2, len(self.backups()))

    def test_a_symlinked_sibling_is_not_reused(self) -> None:
        self.fail_once()
        original = self.backups()[0]
        kept = self.root / "real-copy.sqlite"
        original.rename(kept)
        original.symlink_to(kept)
        self.fail_once()
        self.assertTrue(original.is_symlink())
        self.assertEqual(2, len(self.backups()))      # the link stays, a fresh regular file was written beside it
        self.assertEqual(1, sum(1 for item in self.backups() if not item.is_symlink()))

    def test_message_lists_at_most_three_siblings_lowest_schema_first(self) -> None:
        pin_zone(self)
        database = Database(self.path)
        for version in (29, 31, 30, 32):
            with sqlite3.connect(self.root / f"controller.sqlite3.pre-v{version}-20260101T000000000000Z.sqlite") as connection:
                connection.execute(f"PRAGMA user_version={version}")
        guidance = database._failed_migration_guidance(sqlite3.connect(self.path), self.root / "controller.sqlite3.pre-v32-20260101T000000000000Z.sqlite")
        self.assertIn("copy the backup", guidance)
        self.assertIn("(schema 29,", guidance)
        made = "made 2025-12-31 7:00 PM EST:"
        self.assertLess(guidance.index(f"schema 29, {made}"), guidance.index(f"schema 30, {made}"))
        self.assertIn(f"schema 31, {made}", guidance)
        self.assertNotIn(f"schema 32, {made}", guidance)
        self.assertIn("(1 more beside the database)", guidance)

    def test_several_backups_do_not_claim_the_lowest_is_the_one_before_this_upgrade(self) -> None:
        # A finished 29->31 upgrade followed by a failed 31->32 leaves the same files as two tries of one upgrade;
        # sending the person to schema 29 would lose the work done at 31, so the message names both cases.
        database = Database(self.path)
        for version in (29, 31):
            with sqlite3.connect(self.root / f"controller.sqlite3.pre-v{version}-20260101T000000000000Z.sqlite") as connection:
                connection.execute(f"PRAGMA user_version={version}")
        guidance = database._failed_migration_guidance(sqlite3.connect(self.path), self.root / "controller.sqlite3.pre-v31-20260101T000000000000Z.sqlite")
        self.assertNotIn("made before this upgrade began", guidance)
        self.assertIn("the schema the earlier release used", guidance)
        self.assertIn("if another upgrade finished in between, it is the newest backup at the schema of the release you were running", guidance)
        self.assertIn("loses the work done after it was made", guidance)

    def test_a_single_backup_is_named_as_the_one_before_this_upgrade(self) -> None:
        database = Database(self.path)
        single = self.root / "controller.sqlite3.pre-v31-20260101T000000000000Z.sqlite"
        with sqlite3.connect(single) as connection:
            connection.execute("PRAGMA user_version=31")
        guidance = database._failed_migration_guidance(sqlite3.connect(self.path), single)
        self.assertIn(f"copy the backup {single} (schema 31, made before this upgrade began)", guidance)

    def test_migrate_init_failure_does_not_claim_the_database_was_left_alone(self) -> None:
        root = self.root / "init-root"
        root.mkdir()
        settings = SimpleNamespace(database=str(self.path))
        with patch.object(migrate_init.Settings, "from_root", return_value=settings), patch.object(Database, "migrate", side_effect=ConfigurationError("schema-33 immutable ledger migration failed. The database X is now at schema 32.")):
            error = io.StringIO()
            with contextlib.redirect_stderr(error):
                self.assertEqual(1, migrate_init.main(["--root", str(root)]))
        text = error.getvalue()
        self.assertNotIn("was not replaced", text)
        self.assertIn("now at schema 32.", text)
        self.assertIn("may be partly upgraded", text)


if __name__ == "__main__":
    unittest.main()
