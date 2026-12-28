"""Schema 58 (Stage 18c): SSH machines and restartable model services.  Forward migration from a genuine schema-57 file that holds an approved listener worker, a cluster, jobs and a stored key
(every row is kept exactly), the new tables and their immutable-row guards, and the shape verifier."""
from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError

REAL_MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
HEX = "a" * 64
SHA = "b" * 40


def build_schema_57(path: Path) -> None:
    """A genuine schema-57 file: this release's own migrator, given only the scripts 001 to 057 (so the early steps' hooks run exactly as they did)."""
    scripts = path.parent / "scripts-57"
    scripts.mkdir()
    for script in REAL_MIGRATIONS.glob("*.sql"):
        if int(script.name.split("_", 1)[0]) <= 57:
            shutil.copy(script, scripts / script.name)
    steps = {version: step for version, step in database_module.MIGRATION_STEPS.items() if version <= 57}
    digests = {version: digest for version, digest in database_module.MIGRATION_DIGESTS.items() if version <= 57}
    with patch.object(database_module, "CURRENT_SCHEMA_VERSION", 57), patch.object(database_module, "_migration_directory", lambda: scripts), \
            patch.object(database_module, "MIGRATION_STEPS", steps), patch.object(database_module, "MIGRATION_DIGESTS", digests):
        Database(path).migrate()


def old_rows(connection: sqlite3.Connection) -> None:
    """An approved listener worker (with its certificate and a job), a quarantined worker, a cluster with a configuration, and a stored API key - all from before SSH."""
    connection.execute("PRAGMA foreign_keys=ON")
    for token, machine in (("abc123", "example-machine"), ("def456", "example-machine-2")):
        connection.execute("INSERT INTO enrollment_codes(token_id,machine_id,secret_sha256,ca_fingerprint,state,created_at,created_by,expires_at,used_at) VALUES(?,?,?,?,'USED','t','admin','u','t')",
                           (token, machine, HEX, HEX))
    connection.execute("INSERT INTO machine_identities(machine_id,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,qualification_json,last_contact_at) "
                       "VALUES('example-machine','APPROVED','PASSED','abc123','t1','t3','{\"trust_zone\":\"managed\",\"concurrency\":2}','{\"os\":\"linux\"}','{\"summary\":\"passed\"}','t9')")
    connection.execute("INSERT INTO machine_identities(machine_id,state,token_id,enrolled_at,state_changed_at) VALUES('example-machine-2','QUARANTINED','def456','t4','t5')")
    connection.execute("INSERT INTO machine_identities(machine_id,kind,state,enrolled_at,state_changed_at) VALUES('example-cluster','KUBERNETES','QUARANTINED','t6','t6')")
    connection.execute("INSERT INTO cluster_configs(cluster_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES('example-cluster',1,'{}',?,0,'t','admin','r')", (HEX,))
    connection.execute("INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by) VALUES('abcdef12345678','example-machine',?,?,'a','z','CURRENT','t','enrollment')",
                       (HEX, "c" * 64))
    connection.execute("INSERT INTO machine_identity_events(machine_id,event_type,actor,reason,details_json,occurred_at) VALUES('example-machine','APPROVED','controller','ok','{}','t')")
    connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES('mt-1','MACHINE_TEST','example-machine','mt-1','runner-mt-1','OFFERED','local-model',?,?,'t')",
                       (SHA, HEX))
    connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by) VALUES('provider-key','encrypted','{}','[\"api.example.test\"]','e1','t','admin','t','admin')")
    connection.commit()


def dump(connection: sqlite3.Connection) -> dict[str, list[tuple]]:
    tables = ("enrollment_codes", "machine_identity_events", "machine_certificates", "worker_jobs", "cluster_configs")
    result = {name: [tuple(row) for row in connection.execute(f"SELECT * FROM {name} ORDER BY rowid")] for name in tables}
    result["machine_identities"] = [tuple(row) for row in connection.execute(
        "SELECT machine_id,kind,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,self_test_json,endpoints_json,qualification_json,worker_version,last_contact_at,last_report_at "
        "FROM machine_identities ORDER BY machine_id")]
    result["api_keys"] = [tuple(row) for row in connection.execute("SELECT name,source,source_ref_json,hosts_json,expires_on,current_version,refused_version,refused_at,created_at,created_by,updated_at,updated_by FROM api_keys")]
    return result


NEW_TABLES = ("ssh_machine_configs", "ssh_checks", "ssh_sessions", "declared_services", "service_restarts", "machine_commands")


class Fifty8Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def migrated(self) -> sqlite3.Connection:
        Database(self.path).migrate()
        connection = sqlite3.connect(self.path)
        connection.execute("PRAGMA foreign_keys=ON")
        self.addCleanup(connection.close)
        return connection

    @staticmethod
    def add_ssh(connection: sqlite3.Connection, name: str = "example-ssh", **changes: object) -> None:
        row = {"machine_id": name, "kind": "SSH", "state": "QUARANTINED", "enrolled_at": "t", "state_changed_at": "t"}
        row.update(changes)
        connection.execute(f"INSERT INTO machine_identities({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))
        connection.execute("INSERT INTO ssh_machine_configs(machine_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES(?,1,'{}',?,0,'t','admin','r')", (name, HEX))

    @staticmethod
    def add_job(connection: sqlite3.Connection, machine: str, job: str = "mt-s1") -> None:
        connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES(?,'MACHINE_TEST',?,?,?,'OFFERED','m',?,?,'t')",
                           (job, machine, job, "runner-" + job, SHA, HEX))


class ForwardMigrationTests(Fifty8Base):
    def test_a_schema_57_file_with_a_worker_a_cluster_and_a_key_keeps_every_row_and_gains_empty_ssh_tables(self) -> None:
        build_schema_57(self.path)
        with sqlite3.connect(self.path) as connection:
            old_rows(connection)
            self.assertEqual(57, connection.execute("PRAGMA user_version").fetchone()[0])
            before = dump(connection)
        connection = self.migrated()
        self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
        after = dump(connection)
        for table, rows in before.items():
            self.assertEqual(rows, after[table], f"{table}: every row is kept exactly")
        self.assertEqual({("example-machine", "WORKER"), ("example-machine-2", "WORKER"), ("example-cluster", "KUBERNETES")}, {tuple(row) for row in connection.execute("SELECT machine_id,kind FROM machine_identities")})
        self.assertEqual({"[]"}, {row[0] for row in connection.execute("SELECT services_json FROM machine_identities")}, "no unit state is known for any machine yet")
        self.assertEqual("api", connection.execute("SELECT purpose FROM api_keys WHERE name='provider-key'").fetchone()[0], "a key stored before is an API key")
        for table in NEW_TABLES:
            self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
        self.assertEqual(1, len(list(self.path.parent.glob(f"{self.path.name}.pre-v57-*.sqlite"))), "a pre-upgrade backup was made")
        self.assertEqual("example-machine", connection.execute("SELECT machine_id FROM machine_certificates").fetchone()[0], "the certificate still points at its worker")
        self.assertEqual("example-cluster", connection.execute("SELECT cluster_id FROM cluster_configs").fetchone()[0])

    def test_the_rebuilt_table_keeps_its_guards_and_the_triggers_of_other_tables_still_find_it(self) -> None:
        build_schema_57(self.path)
        with sqlite3.connect(self.path) as connection:
            old_rows(connection)
        connection = self.migrated()
        for statement in ("DELETE FROM machine_identities", "UPDATE machine_identities SET state='APPROVED' WHERE machine_id='example-machine-2'", "UPDATE machine_identities SET state='QUARANTINED' WHERE machine_id='example-machine'",
                          "UPDATE machine_identities SET kind='SSH' WHERE machine_id='example-machine-2'", "UPDATE machine_identities SET token_id=NULL WHERE machine_id='example-machine-2'"):
            with self.assertRaises(sqlite3.DatabaseError, msg=statement):
                connection.execute(statement)
        # (the triggers of the cluster tables and of certificates, which name this table, were put back)
        with self.assertRaises(sqlite3.DatabaseError):
            connection.execute("INSERT INTO cluster_configs(cluster_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES('example-machine',1,'{}',?,0,'t','a','r')", (HEX,))
        with self.assertRaises(sqlite3.DatabaseError):
            connection.execute("INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by) VALUES('abcdef12345679','example-cluster',?,?,'a','z','CURRENT','t','x')", ("d" * 64, "e" * 64))

    def test_a_fresh_install_ends_with_the_same_empty_tables(self) -> None:
        connection = self.migrated()
        self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        for table in NEW_TABLES:
            self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM machine_identities WHERE kind='SSH'").fetchone()[0], "SSH is off until an administrator adds a machine")


class SshMachineTests(Fifty8Base):
    def test_only_an_ssh_machine_or_a_cluster_may_have_no_enrollment_code_and_an_ssh_machine_has_no_certificate(self) -> None:
        connection = self.migrated()
        self.add_ssh(connection)
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO machine_identities(machine_id,state,enrolled_at,state_changed_at) VALUES('example-worker','QUARANTINED','t','t')")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,enrolled_at,state_changed_at) VALUES('local','SSH','QUARANTINED','t','t')")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,enrolled_at,state_changed_at) VALUES('example-other','DIALUP','QUARANTINED','t','t')")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "an SSH machine has no certificate"):
            connection.execute("INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by) VALUES('abcdef12345678','example-ssh',?,?,'a','z','CURRENT','t','x')",
                               (HEX, "c" * 64))
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE machine_identities SET kind='WORKER' WHERE machine_id='example-ssh'")

    def test_only_an_ssh_machine_has_a_configuration_and_a_configuration_is_never_edited(self) -> None:
        connection = self.migrated()
        self.add_ssh(connection)
        connection.execute("INSERT INTO machine_identities(machine_id,kind,state,enrolled_at,state_changed_at) VALUES('example-cluster','KUBERNETES','QUARANTINED','t','t')")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "only an SSH machine has a configuration"):
            connection.execute("INSERT INTO ssh_machine_configs(machine_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES('example-cluster',1,'{}',?,0,'t','a','r')", (HEX,))
        for statement in ("UPDATE ssh_machine_configs SET reason='x'", "DELETE FROM ssh_machine_configs"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO ssh_machine_configs(machine_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES('example-ssh',2,'{}',?,2,'t','a','r')", (HEX,))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO ssh_machine_configs(machine_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES('example-ssh',2,'{}','xyz',1,'t','a','r')")

    def test_a_check_is_evidence_and_a_test_needs_its_job(self) -> None:
        connection = self.migrated()
        self.add_ssh(connection)
        self.add_job(connection, "example-ssh")
        connection.execute("INSERT INTO ssh_checks(machine_id,config_version,config_digest,kind,outcome,details_json,checked_at,checked_by) VALUES('example-ssh',1,?,'CHECK','PASSED','{}','t','a')", (HEX,))
        connection.execute("INSERT INTO ssh_checks(machine_id,config_version,config_digest,kind,outcome,job_id,details_json,checked_at,checked_by) VALUES('example-ssh',1,?,'TEST','PASSED','mt-s1','{}','t','a')", (HEX,))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO ssh_checks(machine_id,config_version,config_digest,kind,outcome,details_json,checked_at,checked_by) VALUES('example-ssh',1,?,'TEST','PASSED','{}','t','a')", (HEX,))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO ssh_checks(machine_id,config_version,config_digest,kind,outcome,details_json,checked_at,checked_by) VALUES('example-ssh',9,?,'CHECK','PASSED','{}','t','a')", (HEX,))
        for statement in ("UPDATE ssh_checks SET outcome='FAILED'", "DELETE FROM ssh_checks"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)

    def test_a_session_ends_once_and_a_failed_attempt_never_changes(self) -> None:
        connection = self.migrated()
        self.add_ssh(connection)
        connection.execute("INSERT INTO ssh_sessions(session_id,machine_id,config_version,state,started_at,last_contact_at) VALUES('s-00000001','example-ssh',1,'CONNECTED','t','t')")
        connection.execute("UPDATE ssh_sessions SET last_contact_at='u' WHERE session_id='s-00000001'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE ssh_sessions SET state='FAILED',ended_at='u',end_reason='x' WHERE session_id='s-00000001'")
        connection.execute("UPDATE ssh_sessions SET state='ENDED',ended_at='u',end_reason='the worker closed the session' WHERE session_id='s-00000001'")
        for statement in ("UPDATE ssh_sessions SET end_reason='other' WHERE session_id='s-00000001'", "UPDATE ssh_sessions SET state='CONNECTED',ended_at=NULL WHERE session_id='s-00000001'", "DELETE FROM ssh_sessions"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO ssh_sessions(session_id,machine_id,config_version,state,started_at) VALUES('s-00000002','example-ssh',1,'FAILED','t')")
        connection.execute("INSERT INTO ssh_sessions(session_id,machine_id,config_version,state,started_at,ended_at,end_reason) VALUES('s-00000003','example-ssh',1,'FAILED','t','t','host_key_changed: x')")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE ssh_sessions SET end_reason='y' WHERE session_id='s-00000003'")


class KeyPurposeTests(Fifty8Base):
    def test_a_key_is_an_api_key_or_an_ssh_key_for_good(self) -> None:
        connection = self.migrated()
        connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by) VALUES('plain-key','encrypted','{}','[\"api.example.test\"]','e1','t','a','t','a')")
        self.assertEqual("api", connection.execute("SELECT purpose FROM api_keys WHERE name='plain-key'").fetchone()[0], "the default is api")
        connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) VALUES('machine-key','encrypted','{}','[\"ssh.example.test\"]','e1','t','a','t','a','ssh')")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) VALUES('odd-key','encrypted','{}','[\"x.example.test\"]','e1','t','a','t','a','mail')")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "what a stored key is for never changes"):
            connection.execute("UPDATE api_keys SET purpose='api' WHERE name='machine-key'")
        connection.execute("UPDATE api_keys SET updated_by='b' WHERE name='machine-key'")


class ServiceTableTests(Fifty8Base):
    def test_declarations_are_append_only_and_a_cluster_declares_nothing(self) -> None:
        connection = self.migrated()
        self.add_ssh(connection)
        connection.execute("INSERT INTO machine_identities(machine_id,kind,state,enrolled_at,state_changed_at) VALUES('example-cluster','KUBERNETES','QUARANTINED','t','t')")
        connection.execute("INSERT INTO declared_services(machine_id,service_name,endpoint_name,action,declared_at,declared_by,reason) VALUES('example-ssh','model-a','local-model','DECLARED','t','admin','r')")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "no model service to declare"):
            connection.execute("INSERT INTO declared_services(machine_id,service_name,endpoint_name,action,declared_at,declared_by,reason) VALUES('example-cluster','model-a','local-model','DECLARED','t','admin','r')")
        for statement in ("UPDATE declared_services SET action='WITHDRAWN'", "DELETE FROM declared_services"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        for name in ("Model A", "a" * 49, "1abc", "x_y"):
            with self.assertRaises(sqlite3.IntegrityError, msg=name):
                connection.execute("INSERT INTO declared_services(machine_id,service_name,endpoint_name,action,declared_at,declared_by,reason) VALUES('example-ssh',?,'local-model','DECLARED','t','a','r')", (name,))

    def restart(self, connection: sqlite3.Connection, restart_id: str = "r-00000001") -> None:
        connection.execute("INSERT INTO service_restarts(restart_id,machine_id,service_name,endpoint_name,state,requested_by,requested_at,reason) VALUES(?,'example-ssh','model-a','local-model','WAITING','operator','t','r')",
                           (restart_id,))

    def test_a_restart_only_moves_forward_and_only_one_is_open_for_a_service(self) -> None:
        connection = self.migrated()
        self.add_ssh(connection)
        self.restart(connection)
        with self.assertRaises(sqlite3.IntegrityError):
            self.restart(connection, "r-00000002")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE service_restarts SET state='TESTING' WHERE restart_id='r-00000001'")          # (not straight from waiting to testing)
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE service_restarts SET requested_by='someone' WHERE restart_id='r-00000001'")
        for step in ("COMMANDED", "RESTARTED", "TESTING"):
            connection.execute("UPDATE service_restarts SET state=? WHERE restart_id='r-00000001'", (step,))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE service_restarts SET state='DONE' WHERE restart_id='r-00000001'")          # (finishing needs a finish time)
        connection.execute("UPDATE service_restarts SET state='DONE',finished_at='t' WHERE restart_id='r-00000001'")
        for statement in ("UPDATE service_restarts SET state='WAITING',finished_at=NULL WHERE restart_id='r-00000001'", "UPDATE service_restarts SET words='x' WHERE restart_id='r-00000001'", "DELETE FROM service_restarts"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        self.restart(connection, "r-00000003")                  # (once finished, another may be asked for)
        connection.execute("UPDATE service_restarts SET state='KEPT_HELD',finished_at='t',words='stays held' WHERE restart_id='r-00000003'")
        self.restart(connection, "r-00000004")
        connection.execute("UPDATE service_restarts SET state='CANCELED',finished_at='t' WHERE restart_id='r-00000004'")

    def test_a_command_gets_one_result_and_is_never_edited_otherwise(self) -> None:
        connection = self.migrated()
        self.add_ssh(connection)
        self.restart(connection)
        connection.execute("INSERT INTO machine_commands(machine_id,command,service_name,restart_id,issued_at,issued_by) VALUES('example-ssh','restart-service','model-a','r-00000001','t','operator')")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO machine_commands(machine_id,command,service_name,restart_id,issued_at,issued_by) VALUES('example-ssh','stop-service','model-a','r-00000001','t','operator')")
        connection.execute("UPDATE machine_commands SET delivered_at='u' WHERE command_id=1")
        connection.execute("UPDATE machine_commands SET result_at='v',result_json=? WHERE command_id=1", (json.dumps({"outcome": "restarted"}),))
        for statement in ("UPDATE machine_commands SET result_json='{}' WHERE command_id=1", "UPDATE machine_commands SET service_name='model-b' WHERE command_id=1", "UPDATE machine_commands SET delivered_at='w' WHERE command_id=1",
                          "DELETE FROM machine_commands"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)


class VerifierTests(Fifty8Base):
    def test_a_database_that_lost_a_guard_or_a_table_is_refused_on_opening(self) -> None:
        Database(self.path).migrate()
        for statement in ("DROP TRIGGER service_restarts_one_way", "DROP TRIGGER machine_certificates_not_for_ssh", "DROP INDEX service_restarts_one_open_idx", "DROP INDEX service_restarts_one_open_endpoint_idx", "DROP TRIGGER api_keys_purpose_fixed"):
            copy = Path(self.temp.name) / f"copy-{abs(hash(statement))}.sqlite3"
            shutil.copy(self.path, copy)
            with sqlite3.connect(copy) as connection:
                connection.execute(statement)
            with self.assertRaises(ConfigurationError, msg=statement):
                Database(copy).migrate()
        copy = Path(self.temp.name) / "copy-columns.sqlite3"
        shutil.copy(self.path, copy)
        with sqlite3.connect(copy) as connection:
            connection.execute("ALTER TABLE declared_services ADD COLUMN extra TEXT")
        with self.assertRaises(ConfigurationError):
            Database(copy).migrate()


if __name__ == "__main__":
    unittest.main()
