"""Schema 31 (machine registry): upgrade keeps rows on 'local'; failure leaves v30 plus a verified backup."""
from __future__ import annotations

import shutil
import sqlite3
import stat
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import SCHEMA31_INDEXES, SCHEMA31_TABLES, drop_schema31_objects
from tests.test_machine_dispatch import MachineFixture

MACHINE_TABLES = SCHEMA31_TABLES
MACHINE_INDEXES = SCHEMA31_INDEXES


def downgrade_to_v30(path: Path) -> None:
    """Remove exactly what migration 031 added, leaving a genuine schema-30 file."""
    with sqlite3.connect(path) as connection:
        drop_schema31_objects(connection)
        connection.execute("PRAGMA user_version=30")


from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.assume_qualified_dispatch()  # D-013: these tests are not about qualification


class SchemaThirtyOneMigrationTests(MachineFixture):
    def setUp(self) -> None:
        super().setUp()
        self.local_task = self.plan_task("pre-upgrade")
        self.controller.dispatch_task(self.local_task)
        with self.controller.db.transaction() as connection:
            attempt = connection.execute("SELECT * FROM attempts WHERE task_id=?", (self.local_task,)).fetchone()
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                "VALUES('attempt-acp',?,99,'dispatch-acp',?,'/x/result.json','{}','0.1.0','p','1.0','LEASED')", (self.local_task, attempt["base_sha"]),
            )
            connection.execute(
                "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,session_id) "
                "VALUES('runner-acp',?,'attempt-acp','dispatch-acp','omp-acp',1,?,'EXITED',?,'2026-01-01T00:00:00+00:00','session-legacy')", (self.local_task, "c" * 64, "d" * 64),
            )
        del self.controller
        self.path = Path(next(self.root.rglob("*.sqlite3")))
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        downgrade_to_v30(self.path)

    def _rows(self) -> dict[str, list[tuple]]:
        with sqlite3.connect(self.path) as connection:
            return {table: [tuple(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY 1")] for table in ("workers", "leases", "capability_claims", "runtime_runs", "worker_capabilities")}

    def _backups(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.pre-v30-*.sqlite"))

    def test_upgrade_keeps_every_existing_row_on_local_with_a_backup(self) -> None:
        before = self._rows()
        self.assertTrue(all(before[table] for table in ("workers", "leases", "capability_claims", "runtime_runs", "worker_capabilities")))
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            after = {table: [tuple(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY 1")] for table in before}
            for table in before:
                width = len(before[table][0])
                extra = 2 if table == "capability_claims" else 0  # schema 33 appended two claim columns after machine_id
                self.assertEqual(before[table], [row[:width] for row in after[table]], table)  # existing columns untouched
                self.assertEqual({"local"}, {row[width] for row in after[table]}, table)       # machine_id follows them, 'local'
                self.assertEqual(width + 1 + extra, len(after[table][0]), table)
            # Existing capability identifiers are unchanged.
            self.assertEqual(sorted(row[0] for row in before["worker_capabilities"]), sorted(row[0] for row in after["worker_capabilities"]))
        backups = self._backups()
        self.assertEqual(1, len(backups))
        self.assertEqual(0o600, stat.S_IMODE(backups[0].stat().st_mode))
        with sqlite3.connect(f"{backups[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(30, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        # A second open is a no-op: no new backup, no rewrite.
        Database(self.path).migrate()
        self.assertEqual(1, len(self._backups()))

    def test_failing_031_leaves_v30_intact_and_a_verified_backup(self) -> None:
        before = self._rows()
        with patch.object(Database, "_verify_machine_registry_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-31 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(30, connection.execute("PRAGMA user_version").fetchone()[0])
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
            self.assertFalse(names & set(MACHINE_TABLES) | names & set(MACHINE_INDEXES))
            self.assertFalse(any(row[1] == "machine_id" for row in connection.execute("PRAGMA table_info(leases)")))
        self.assertEqual(before, self._rows())
        backups = self._backups()
        self.assertEqual(1, len(backups))
        with sqlite3.connect(f"{backups[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(30, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        Database(self.path).migrate()  # the repaired runner succeeds afterwards
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def _clone_live_lease(self) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                "SELECT 'attempt-twin',task_id,98,'dispatch-twin',base_sha,'/x/twin.json',task_packet_json,controller_version,policy_version,task_template_version,status FROM attempts WHERE attempt_id='attempt-acp'"
            )
            connection.execute("INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,worker_id,state,created_at) "
                               "SELECT 'worktree-twin',repository_id,task_id,'attempt-twin',branch_name||'-twin',base_sha,worktree_path||'-twin',worker_id,state,created_at FROM worktrees LIMIT 1")
            connection.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) "
                               "SELECT 'lease-twin',worker_id,task_id,'attempt-twin','worktree-twin',lease_started,lease_expires,last_heartbeat,'SUSPENDED' FROM leases WHERE state='ACTIVE'")

    def test_existing_duplicate_live_leases_refuse_the_upgrade_with_a_plain_message(self) -> None:
        self._clone_live_lease()
        with self.assertRaisesRegex(ConfigurationError, r"more than one live lease exists for task .*pre-upgrade backup"):
            Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(30, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual(1, len(self._backups()))

    def test_existing_duplicate_runtime_sessions_refuse_the_upgrade(self) -> None:
        self._clone_live_lease()
        with sqlite3.connect(self.path) as connection:
            connection.execute("UPDATE leases SET state='RELEASED' WHERE lease_id='lease-twin'")
            connection.execute(
                "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,session_id) "
                "SELECT 'runner-twin',task_id,'attempt-twin','dispatch-twin',runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,session_id FROM runtime_runs WHERE runner_id='runner-acp'")
        with self.assertRaisesRegex(ConfigurationError, "runtime session identity is recorded more than once"):
            Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(30, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_edited_031_script_is_refused_before_anything_changes(self) -> None:
        scripts = self.root / "scripts"
        shutil.copytree(Path(database_module.__file__).parent / "migrations", scripts)
        with (scripts / "031_machine_registry.sql").open("a", encoding="utf-8") as handle:
            handle.write("\nDROP TABLE leases;\n")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "031 does not match its pinned digest"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(30, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual([], self._backups())


if __name__ == "__main__":
    unittest.main()
