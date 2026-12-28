"""Schema 56 (Stage 18a): enrolled machines, worker jobs, recovered work and the activity feed: forward migration from schema 55, constraints, immutability, shape verification."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import SCHEMA56_TABLES, drop_schema56_objects

HEX = "a" * 64
SHA = "b" * 40


def insert_code(connection: sqlite3.Connection, token: str = "abc123", machine: str = "example-machine", **overrides: object) -> None:
    row = {"token_id": token, "machine_id": machine, "secret_sha256": HEX, "ca_fingerprint": HEX, "state": "ACTIVE", "created_at": "t", "created_by": "admin", "expires_at": "u"}
    row.update(overrides)
    connection.execute(f"INSERT INTO enrollment_codes({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))


def insert_identity(connection: sqlite3.Connection, machine: str = "example-machine", token: str = "abc123", **overrides: object) -> None:
    row = {"machine_id": machine, "state": "QUARANTINED", "token_id": token, "enrolled_at": "t", "state_changed_at": "t"}
    row.update(overrides)
    connection.execute(f"INSERT INTO machine_identities({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))


class SchemaFiftySixMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            drop_schema56_objects(connection)
            connection.execute("PRAGMA user_version=55")

    def migrated(self) -> sqlite3.Connection:
        Database(self.path).migrate()
        connection = sqlite3.connect(self.path)
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def test_forward_migration_from_schema_55_adds_empty_tables_and_makes_a_backup(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        with sqlite3.connect(self.path) as before:
            kept = before.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
            names = {row[0] for row in before.execute("SELECT name FROM sqlite_master")}
        self.assertFalse(set(SCHEMA56_TABLES) & names, "the older file has none of the new tables")
        connection = self.migrated()
        self.addCleanup(connection.close)
        self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
        for table in SCHEMA56_TABLES:
            self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
        self.assertEqual(kept, connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0])
        self.assertEqual(1, len(sorted(self.path.parent.glob(f"{self.path.name}.pre-v55-*.sqlite"))))

    def test_a_code_changes_state_once_and_is_never_deleted(self) -> None:
        connection = self.migrated()
        self.addCleanup(connection.close)
        insert_code(connection)
        connection.execute("UPDATE enrollment_codes SET state='USED',used_at='now' WHERE token_id='abc123'")
        for statement in ("UPDATE enrollment_codes SET state='REVOKED',revoked_at='x'", "UPDATE enrollment_codes SET machine_id='other-machine'", "DELETE FROM enrollment_codes"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        insert_code(connection, token="def456", machine="other-machine")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE enrollment_codes SET state='USED' WHERE token_id='def456'")   # used needs a time
        with self.assertRaises(sqlite3.IntegrityError):
            insert_code(connection, token="ghi789", machine="local")                                # the controller's own machine id is reserved
        with self.assertRaises(sqlite3.IntegrityError):
            insert_code(connection, token="ABC12!", machine="third-machine")

    def test_machine_identity_states_are_one_way_and_approval_needs_a_passed_test(self) -> None:
        connection = self.migrated()
        self.addCleanup(connection.close)
        insert_code(connection)
        insert_identity(connection)
        with self.assertRaises(sqlite3.IntegrityError):   # APPROVED only with an approval record and a passed test
            connection.execute("UPDATE machine_identities SET state='APPROVED' WHERE machine_id='example-machine'")
        connection.execute("UPDATE machine_identities SET approval_json='{}',qualification='PENDING' WHERE machine_id='example-machine'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):   # a recorded approval is not rewritten while its test is pending
            connection.execute("UPDATE machine_identities SET approval_json='{\"x\":1}' WHERE machine_id='example-machine'")
        connection.execute("UPDATE machine_identities SET qualification='FAILED' WHERE machine_id='example-machine'")
        connection.execute("UPDATE machine_identities SET approval_json='{\"x\":2}',qualification='PENDING' WHERE machine_id='example-machine'")   # a failed test may be tried again
        connection.execute("UPDATE machine_identities SET state='APPROVED',qualification='PASSED' WHERE machine_id='example-machine'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE machine_identities SET state='QUARANTINED' WHERE machine_id='example-machine'")
        connection.execute("UPDATE machine_identities SET state='REVOKED' WHERE machine_id='example-machine'")
        for statement in ("UPDATE machine_identities SET state='APPROVED'", "UPDATE machine_identities SET state='QUARANTINED'", "DELETE FROM machine_identities"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        with self.assertRaises(sqlite3.IntegrityError):
            insert_identity(connection, machine="local", token="abc123")

    def test_certificates_change_only_their_state_and_a_revoked_one_stays_revoked(self) -> None:
        connection = self.migrated()
        self.addCleanup(connection.close)
        insert_code(connection)
        insert_identity(connection)
        connection.execute("INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by) VALUES('abcdef12345678','example-machine',?,?,'a','b','CURRENT','t','enrollment')", (HEX, "c" * 64))
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE machine_certificates SET not_after='later'")
        connection.execute("UPDATE machine_certificates SET state='REVOKED'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE machine_certificates SET state='CURRENT'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("DELETE FROM machine_certificates")
        with self.assertRaises(sqlite3.IntegrityError):   # the same certificate digest cannot belong to two rows
            connection.execute("INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by) VALUES('abcdef12345679','example-machine',?,?,'a','b','CURRENT','t','x')", (HEX, "c" * 64))

    def test_identity_events_inputs_and_artifacts_are_evidence(self) -> None:
        connection = self.migrated()
        self.addCleanup(connection.close)
        insert_code(connection)
        insert_identity(connection)
        connection.execute("INSERT INTO machine_identity_events(machine_id,event_type,actor,reason,details_json,occurred_at) VALUES('example-machine','ENROLLED','a','r','{}','t')")
        connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES('mt-1','MACHINE_TEST','example-machine','mt-1','runner-mt-1','OFFERED','local-model',?,?,'t')", (SHA, HEX))
        connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes) VALUES('mt-1','packet',?,5)", (HEX,))
        connection.execute("INSERT INTO worker_job_artifacts(job_id,name,sha256,bytes,received_at) VALUES('mt-1','packet',?,5,'t')", (HEX,))
        for table in ("machine_identity_events", "worker_job_inputs", "worker_job_artifacts"):
            for statement in (f"UPDATE {table} SET {'reason' if table == 'machine_identity_events' else 'bytes'}={repr('x') if table == 'machine_identity_events' else 9}", f"DELETE FROM {table}"):
                with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
        with self.assertRaises(sqlite3.IntegrityError):   # an input is one of three kinds
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes) VALUES('mt-1','other',?,5)", (HEX,))

    def test_a_job_keeps_its_identity_and_a_step_needs_its_task(self) -> None:
        connection = self.migrated()
        self.addCleanup(connection.close)
        insert_code(connection)
        insert_identity(connection)
        with self.assertRaises(sqlite3.IntegrityError):   # a step names its task, attempt and lease
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES('s-1','STEP','example-machine','s-1','r-1','OFFERED','m',?,?,'t')", (SHA, HEX))
        with self.assertRaises(sqlite3.IntegrityError):   # a finished job carries its manifest
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES('mt-2','MACHINE_TEST','example-machine','mt-2','r-2','FINISHED','m',?,?,'t')", (SHA, HEX))
        connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES('mt-3','MACHINE_TEST','example-machine','mt-3','r-3','OFFERED','m',?,?,'t')", (SHA, HEX))
        connection.execute("UPDATE worker_jobs SET state='GRANTED',granted_at='x' WHERE job_id='mt-3'")
        for statement in ("UPDATE worker_jobs SET machine_id='other'", "UPDATE worker_jobs SET dispatch_id='other'", "UPDATE worker_jobs SET packet_sha256='" + "c" * 64 + "'", "DELETE FROM worker_jobs"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        connection.execute("INSERT INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) VALUES('mt-3','cancel','t','a','r')")
        connection.execute("UPDATE worker_job_commands SET delivered_at='x',acknowledged_at='y'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE worker_job_commands SET acknowledged_at='z'")
        with self.assertRaises(sqlite3.IntegrityError):   # one command of each kind per job
            connection.execute("INSERT INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) VALUES('mt-3','cancel','t','a','r')")

    def test_activity_events_are_bounded_and_never_rewritten(self) -> None:
        connection = self.migrated()
        self.addCleanup(connection.close)
        with self.assertRaises(sqlite3.IntegrityError):   # an event belongs to an attempt that exists
            connection.execute("INSERT INTO activity_events(attempt_id,seq,event_type,recorded_at,body_json) VALUES('missing',1,'message','t','{}')")
        connection.close()
        connection = sqlite3.connect(self.path)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("INSERT INTO activity_events(attempt_id,seq,event_type,recorded_at,body_json) VALUES('a-1',1,'message','t','{}')")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE activity_events SET body_json='{\"text\":\"x\"}'")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO activity_events(attempt_id,seq,event_type,recorded_at,body_json) VALUES('a-1',2,'transcript','t','{}')")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO activity_events(attempt_id,seq,event_type,recorded_at,body_json) VALUES('a-1',3,'message','t',?)", ('{"text":"' + "x" * 2100 + '"}',))

    def test_a_job_moves_only_along_the_protocols_states(self) -> None:
        Database(self.path).migrate()
        connection = sqlite3.connect(self.path)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) "
                           "VALUES('mt-1','MACHINE_TEST','m','mt-1','runner-1','OFFERED','e',?,?,'t')", ("a" * 40, "b" * 64))
        for step in ("GRANTED", "ACCEPTED"):
            connection.execute("UPDATE worker_jobs SET state=?", (step,))
        connection.execute("UPDATE worker_jobs SET state='FINISHED',manifest_json='{}',manifest_digest=?,finished_at='t'", ("c" * 64,))
        for backwards in ("OFFERED", "GRANTED", "ACCEPTED", "STOPPED", "SILENT", "WITHDRAWN"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "does not move between those states", msg=backwards):
                connection.execute("UPDATE worker_jobs SET state=?", (backwards,))
        connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) "
                           "VALUES('mt-2','MACHINE_TEST','m','mt-2','runner-2','OFFERED','e',?,?,'t')", ("a" * 40, "b" * 64))
        connection.execute("UPDATE worker_jobs SET state='SILENT' WHERE job_id='mt-2'")
        connection.execute("UPDATE worker_jobs SET state='STOPPED' WHERE job_id='mt-2'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "does not move between those states"):
            connection.execute("UPDATE worker_jobs SET state='ACCEPTED' WHERE job_id='mt-2'")

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("DROP TRIGGER worker_jobs_identity_fixed")
        with self.assertRaisesRegex(ConfigurationError, "schema-56"):
            Database(self.path).verify_full()


if __name__ == "__main__":
    unittest.main()
