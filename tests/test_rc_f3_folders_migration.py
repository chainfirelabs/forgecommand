"""RC-F3: migration 098 (schema 97 to 98) lets worker_job_inputs hold an input named folders.

A fresh database takes a folders row and still refuses an unknown name.  An upgrade from schema 97 keeps the rows it had, and the two immutable triggers still block update and delete.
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
from tests import fast_fixtures
from tests.test_work_project_migration import historical
from tests.test_worker_machines_migration import insert_code, insert_identity

SCRIPT = Path(database_module.__file__).parent / "migrations" / "098_worker_job_inputs_folders.sql"
DIGEST = "a" * 64
INSERT = "INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,?)"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FoldersInputMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def test_the_step_is_pinned_atomic_and_ends_at_98(self) -> None:
        self.assertEqual(99, database_module.CURRENT_SCHEMA_VERSION)      # (RC-F3d added step 99 after this one; the 098 script itself still ends at 98)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[98])
        self.assertTrue(MIGRATION_STEPS[98].atomic)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 98;"))

    def test_a_fresh_database_takes_folders_and_refuses_an_unknown_name(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            for name in ("packet", "bundle", "documents", "skills", "folders"):
                connection.execute(INSERT, ("job-" + name, name, DIGEST, 5, "[]"))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(INSERT, ("job-other", "scripts", DIGEST, 5, "[]"))
            connection.rollback()

    def test_an_upgrade_from_97_keeps_the_rows_and_the_triggers_still_block_update_and_delete(self) -> None:
        historical(self.path, 97)
        with closing(sqlite3.connect(self.path)) as connection:
            insert_code(connection)
            insert_identity(connection)
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES('job-1','MACHINE_TEST','example-machine','d-1','r-1','OFFERED','m',?,?,'t')",
                               ("b" * 40, DIGEST))
            connection.execute(INSERT, ("job-1", "packet", DIGEST, 5, "[]"))
            connection.execute(INSERT, ("job-1", "bundle", "b" * 64, 7, '["' + "c" * 40 + '"]'))
            connection.execute(INSERT, ("job-1", "skills", "d" * 64, 3, "[]"))
            connection.commit()
            before = list(connection.execute("SELECT * FROM worker_job_inputs ORDER BY job_id,name"))
            connection.execute(INSERT, ("job-1", "folders", DIGEST, 5, "[]"))      # (schema 97 as RC-S4b left it already takes folders; 098 rebuilds the table with the same check, ECO-D-468)
            connection.rollback()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99, connection.execute("PRAGMA user_version").fetchone()[0])      # (98 then RC-F3d's 99)
            self.assertEqual(before, list(connection.execute("SELECT * FROM worker_job_inputs ORDER BY job_id,name")))
            connection.execute(INSERT, ("job-1", "folders", DIGEST, 9, "[]"))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(INSERT, ("job-1", "scripts", DIGEST, 9, "[]"))
            connection.rollback()
            with self.assertRaises(sqlite3.DatabaseError):
                connection.execute("UPDATE worker_job_inputs SET bytes=8 WHERE job_id='job-1' AND name='packet'")
            with self.assertRaises(sqlite3.DatabaseError):
                connection.execute("DELETE FROM worker_job_inputs WHERE job_id='job-1' AND name='packet'")
            self.assertEqual(before, list(connection.execute("SELECT * FROM worker_job_inputs ORDER BY job_id,name")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
