"""Schema 57 (Stage 18b): Kubernetes clusters as machines.  Forward migration from a genuine schema-56 file that holds machines, certificates and jobs (every row is kept exactly), the new
tables and their immutable-row guards, the job-scoped certificate, and the shape verifier."""
from __future__ import annotations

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


def build_schema_56(path: Path) -> None:
    """A genuine schema-56 file: this release's own migrator, given only the scripts 001 to 056 (so the early steps' hooks run exactly as they did)."""
    scripts = path.parent / "scripts-56"
    scripts.mkdir()
    for script in REAL_MIGRATIONS.glob("*.sql"):
        if int(script.name.split("_", 1)[0]) <= 56:
            shutil.copy(script, scripts / script.name)
    steps = {version: step for version, step in database_module.MIGRATION_STEPS.items() if version <= 56}
    digests = {version: digest for version, digest in database_module.MIGRATION_DIGESTS.items() if version <= 56}
    with patch.object(database_module, "CURRENT_SCHEMA_VERSION", 56), patch.object(database_module, "_migration_directory", lambda: scripts), \
            patch.object(database_module, "MIGRATION_STEPS", steps), patch.object(database_module, "MIGRATION_DIGESTS", digests):
        Database(path).migrate()


def old_rows(connection: sqlite3.Connection) -> None:
    """Machines in each state, their certificates, a job and a recovery of a worker that existed before clusters."""
    connection.execute("PRAGMA foreign_keys=ON")
    for token, machine in (("abc123", "example-machine"), ("def456", "example-machine-2"), ("ghi789", "example-machine-3")):
        connection.execute("INSERT INTO enrollment_codes(token_id,machine_id,secret_sha256,ca_fingerprint,state,created_at,created_by,expires_at,used_at) VALUES(?,?,?,?,'USED','t','admin','u','t')",
                           (token, machine, HEX, HEX))
    connection.execute("INSERT INTO machine_identities(machine_id,state,token_id,enrolled_at,state_changed_at,facts_json,last_contact_at) VALUES('example-machine','QUARANTINED','abc123','t1','t1','{\"os\":\"linux\"}','t9')")
    connection.execute("INSERT INTO machine_identities(machine_id,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,qualification_json) "
                       "VALUES('example-machine-2','APPROVED','PASSED','def456','t2','t3','{\"trust_zone\":\"managed\"}','{\"summary\":\"passed\"}')")
    connection.execute("INSERT INTO machine_identities(machine_id,state,token_id,enrolled_at,state_changed_at) VALUES('example-machine-3','REVOKED','ghi789','t4','t5')")
    connection.execute("INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by) VALUES('abcdef12345678','example-machine-2',?,?,'a','z','CURRENT','t','enrollment')",
                       (HEX, "c" * 64))
    connection.execute("INSERT INTO machine_identity_events(machine_id,event_type,actor,reason,details_json,occurred_at) VALUES('example-machine-2','APPROVED','controller','ok','{}','t')")
    connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES('mt-1','MACHINE_TEST','example-machine-2','mt-1','runner-mt-1','OFFERED','local-model',?,?,'t')",
                       (SHA, HEX))
    connection.commit()


def dump(connection: sqlite3.Connection) -> dict[str, list[tuple]]:
    tables = ("enrollment_codes", "machine_identity_events", "machine_certificates", "worker_jobs")
    result = {name: [tuple(row) for row in connection.execute(f"SELECT * FROM {name} ORDER BY rowid")] for name in tables}
    result["machine_identities"] = [tuple(row) for row in connection.execute(
        "SELECT machine_id,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,self_test_json,endpoints_json,qualification_json,worker_version,last_contact_at,last_report_at "
        "FROM machine_identities ORDER BY machine_id")]
    return result


class Fifty7Base(unittest.TestCase):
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
    def add_cluster(connection: sqlite3.Connection, name: str = "example-cluster", **changes: object) -> None:
        row = {"machine_id": name, "kind": "KUBERNETES", "state": "QUARANTINED", "enrolled_at": "t", "state_changed_at": "t"}
        row.update(changes)
        connection.execute(f"INSERT INTO machine_identities({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))
        connection.execute("INSERT INTO cluster_configs(cluster_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES(?,1,'{}',?,0,'t','admin','r')", (name, HEX))

    @staticmethod
    def add_job(connection: sqlite3.Connection, machine: str, job: str = "mt-c1") -> None:
        connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES(?,'MACHINE_TEST',?,?,?,'OFFERED','m',?,?,'t')",
                           (job, machine, job, "runner-" + job, SHA, HEX))


class ForwardMigrationTests(Fifty7Base):
    def test_a_schema_56_file_with_machines_certificates_and_jobs_keeps_every_row_and_gains_empty_cluster_tables(self) -> None:
        build_schema_56(self.path)
        with sqlite3.connect(self.path) as connection:
            old_rows(connection)
            self.assertEqual(56, connection.execute("PRAGMA user_version").fetchone()[0])
            before = dump(connection)
        connection = self.migrated()
        self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
        after = dump(connection)
        for table in ("enrollment_codes", "machine_identity_events", "machine_identities"):
            self.assertEqual(before[table], after[table], f"{table}: every row is kept exactly")
        self.assertEqual(before["machine_certificates"], [row[:-1] for row in after["machine_certificates"]], "a certificate keeps every value it had (its new job is empty)")
        self.assertEqual([None], [row[-1] for row in after["machine_certificates"]])
        self.assertEqual(before["worker_jobs"], [row[:-1] for row in after["worker_jobs"]], "a job keeps every value it had (the new isolation column is empty)")
        self.assertEqual({"WORKER"}, {row[0] for row in connection.execute("SELECT kind FROM machine_identities")}, "every machine that was there is a worker")
        for table in ("cluster_configs", "cluster_checks", "pod_job_tokens", "cluster_pods", "cluster_events"):
            self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
        self.assertIsNone(connection.execute("SELECT isolation FROM worker_jobs").fetchone()[0])
        self.assertEqual(1, len(list(self.path.parent.glob(f"{self.path.name}.pre-v56-*.sqlite"))), "a pre-upgrade backup was made")

    def test_the_rebuilt_table_keeps_its_guards(self) -> None:
        build_schema_56(self.path)
        with sqlite3.connect(self.path) as connection:
            old_rows(connection)
        connection = self.migrated()
        for statement in ("DELETE FROM machine_identities", "UPDATE machine_identities SET state='APPROVED' WHERE machine_id='example-machine-3'", "UPDATE machine_identities SET state='QUARANTINED' WHERE machine_id='example-machine-2'",
                          "UPDATE machine_identities SET kind='KUBERNETES' WHERE machine_id='example-machine'", "UPDATE machine_identities SET token_id=NULL WHERE machine_id='example-machine'"):
            with self.assertRaises(sqlite3.DatabaseError, msg=statement):
                connection.execute(statement)
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE machine_identities SET machine_id='other' WHERE machine_id='example-machine'")
        self.assertEqual("example-machine-2", connection.execute("SELECT machine_id FROM machine_certificates").fetchone()[0], "the certificate still points at its machine")

    def test_a_fresh_install_ends_with_the_same_empty_tables(self) -> None:
        connection = self.migrated()
        self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
        for table in ("cluster_configs", "cluster_checks", "pod_job_tokens", "cluster_pods", "cluster_events"):
            self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM machine_identities WHERE kind='KUBERNETES'").fetchone()[0], "Kubernetes is off until an administrator adds a cluster")


class MachineKindTests(Fifty7Base):
    def test_only_a_cluster_may_have_no_enrollment_code(self) -> None:
        connection = self.migrated()
        self.add_cluster(connection)
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO machine_identities(machine_id,state,enrolled_at,state_changed_at) VALUES('example-worker','QUARANTINED','t','t')")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,enrolled_at,state_changed_at) VALUES('local','KUBERNETES','QUARANTINED','t','t')")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,enrolled_at,state_changed_at) VALUES('example-other','MAINFRAME','QUARANTINED','t','t')")

    def test_the_kind_never_changes_and_a_cluster_follows_the_same_state_rules(self) -> None:
        connection = self.migrated()
        self.add_cluster(connection)
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE machine_identities SET kind='WORKER' WHERE machine_id='example-cluster'")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE machine_identities SET state='APPROVED' WHERE machine_id='example-cluster'")      # approval needs a record and a passed test
        connection.execute("UPDATE machine_identities SET approval_json='{}',qualification='PENDING' WHERE machine_id='example-cluster'")
        connection.execute("UPDATE machine_identities SET state='APPROVED',qualification='PASSED' WHERE machine_id='example-cluster'")
        connection.execute("UPDATE machine_identities SET state='REVOKED' WHERE machine_id='example-cluster'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE machine_identities SET state='APPROVED' WHERE machine_id='example-cluster'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("DELETE FROM machine_identities WHERE machine_id='example-cluster'")


class ClusterEvidenceTests(Fifty7Base):
    def test_a_configuration_belongs_to_a_cluster_and_is_never_edited(self) -> None:
        connection = self.migrated()
        connection.execute("INSERT INTO enrollment_codes(token_id,machine_id,secret_sha256,ca_fingerprint,state,created_at,created_by,expires_at) VALUES('abc123','example-machine',?,?,'ACTIVE','t','a','u')", (HEX, HEX))
        connection.execute("INSERT INTO machine_identities(machine_id,state,token_id,enrolled_at,state_changed_at) VALUES('example-machine','QUARANTINED','abc123','t','t')")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "only a cluster has a configuration"):
            connection.execute("INSERT INTO cluster_configs(cluster_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES('example-machine',1,'{}',?,0,'t','a','r')", (HEX,))
        self.add_cluster(connection)
        for statement in ("UPDATE cluster_configs SET reason='x'", "DELETE FROM cluster_configs"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        with self.assertRaises(sqlite3.IntegrityError):   # a version builds on an earlier one
            connection.execute("INSERT INTO cluster_configs(cluster_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES('example-cluster',2,'{}',?,2,'t','a','r')", (HEX,))
        with self.assertRaises(sqlite3.IntegrityError):   # versions are unique
            connection.execute("INSERT INTO cluster_configs(cluster_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES('example-cluster',1,'{}',?,0,'t','a','r')", (HEX,))
        with self.assertRaises(sqlite3.IntegrityError):   # a digest is sha256 in hex
            connection.execute("INSERT INTO cluster_configs(cluster_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES('example-cluster',2,'{}','xyz',1,'t','a','r')")

    def test_a_check_is_evidence_for_one_configuration_version(self) -> None:
        connection = self.migrated()
        self.add_cluster(connection)
        connection.execute("INSERT INTO cluster_checks(cluster_id,config_version,config_digest,kind,outcome,details_json,checked_at,checked_by) VALUES('example-cluster',1,?,'CHECK','PASSED','{}','t','admin')", (HEX,))
        for statement in ("UPDATE cluster_checks SET outcome='FAILED'", "DELETE FROM cluster_checks"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        with self.assertRaises(sqlite3.IntegrityError):    # a test names the job that ran it
            connection.execute("INSERT INTO cluster_checks(cluster_id,config_version,config_digest,kind,outcome,details_json,checked_at,checked_by) VALUES('example-cluster',1,?,'TEST','PASSED','{}','t','c')", (HEX,))
        with self.assertRaises(sqlite3.IntegrityError):    # a check of a version that does not exist
            connection.execute("INSERT INTO cluster_checks(cluster_id,config_version,config_digest,kind,outcome,details_json,checked_at,checked_by) VALUES('example-cluster',9,?,'CHECK','PASSED','{}','t','c')", (HEX,))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO cluster_checks(cluster_id,config_version,config_digest,kind,outcome,details_json,checked_at,checked_by) VALUES('example-cluster',1,?,'GUESS','PASSED','{}','t','c')", (HEX,))

    def test_pods_and_events_are_bounded_evidence(self) -> None:
        connection = self.migrated()
        self.add_cluster(connection)
        connection.execute("INSERT INTO cluster_pods(cluster_id,pod_uid,pod_name,phase,observed_at) VALUES('example-cluster','u1','fc-job-1-abcde','Running','t')")
        connection.execute("UPDATE cluster_pods SET phase='Succeeded',exit_code=0")        # evidence is updated as the cluster says more
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE cluster_pods SET log_tail=?", ("x" * 9000,))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE cluster_pods SET message=?", ("x" * 401,))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO cluster_pods(cluster_id,pod_uid,pod_name,phase,observed_at,role) VALUES('example-cluster','u2','p','Running','t','admin')")
        connection.execute("INSERT INTO cluster_events(cluster_id,event_uid,object_kind,object_name,observed_at) VALUES('example-cluster','e1','Pod','fc-job-1-abcde','t')")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE cluster_events SET message=?", ("x" * 401,))
        with self.assertRaises(sqlite3.IntegrityError):    # evidence about a cluster that does not exist
            connection.execute("INSERT INTO cluster_events(cluster_id,event_uid,object_kind,object_name,observed_at) VALUES('absent','e2','Pod','p','t')")


class TokenAndCertificateTests(Fifty7Base):
    def prepared(self) -> sqlite3.Connection:
        connection = self.migrated()
        self.add_cluster(connection)
        self.add_job(connection, "example-cluster")
        return connection

    @staticmethod
    def token(connection: sqlite3.Connection, digest: str = HEX, job: str = "mt-c1") -> None:
        connection.execute("INSERT INTO pod_job_tokens(token_sha256,job_id,cluster_id,config_version,config_digest,state,issued_at,expires_at,job_name) VALUES(?,?,'example-cluster',1,?,'ISSUED','t','u','fc-job-1')", (digest, job, HEX))

    def test_a_token_is_redeemed_once_and_a_voided_one_never_comes_back(self) -> None:
        connection = self.prepared()
        self.token(connection)
        with self.assertRaises(sqlite3.IntegrityError):    # a step has one token
            self.token(connection, digest="c" * 64)
        with self.assertRaises(sqlite3.IntegrityError):    # redeeming names the pod
            connection.execute("UPDATE pod_job_tokens SET state='REDEEMED',redeemed_at='t'")
        connection.execute("UPDATE pod_job_tokens SET state='REDEEMED',redeemed_at='t',pod_name='p',pod_uid='u'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE pod_job_tokens SET state='ISSUED'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE pod_job_tokens SET pod_uid='someone-else'")
        connection.execute("UPDATE pod_job_tokens SET state='VOID',voided_at='t',void_reason='used by someone else'")
        for statement in ("UPDATE pod_job_tokens SET state='REDEEMED'", "UPDATE pod_job_tokens SET void_reason='fine'", "DELETE FROM pod_job_tokens"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)

    def test_a_void_token_says_when_and_a_token_keeps_its_identity(self) -> None:
        connection = self.prepared()
        self.token(connection)
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE pod_job_tokens SET state='VOID'")
        for statement in ("UPDATE pod_job_tokens SET job_id='other'", "UPDATE pod_job_tokens SET expires_at='later'", "UPDATE pod_job_tokens SET token_sha256='" + "d" * 64 + "'",
                          "UPDATE pod_job_tokens SET config_digest='" + "d" * 64 + "'"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)
        connection.execute("UPDATE pod_job_tokens SET job_uid='job-uid-1'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE pod_job_tokens SET job_uid='job-uid-2'")
        connection.execute("UPDATE pod_job_tokens SET reported_at='t',report_json='{}',image_id='registry.example.test/x@sha256:" + HEX + "'")
        for statement in ("UPDATE pod_job_tokens SET report_json='{\"x\":1}'", "UPDATE pod_job_tokens SET image_id='another'"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute(statement)

    def test_a_job_certificate_belongs_to_one_job_of_a_cluster_and_to_nothing_else(self) -> None:
        connection = self.prepared()
        insert = "INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by,job_id) VALUES(?,?,?,?,'a','z','CURRENT','t','pod-redeem',?)"
        connection.execute(insert, ("abcdef12345678", "example-cluster", HEX, "c" * 64, "mt-c1"))
        # a worker machine cannot have a job certificate
        connection.execute("INSERT INTO enrollment_codes(token_id,machine_id,secret_sha256,ca_fingerprint,state,created_at,created_by,expires_at) VALUES('abc123','example-machine',?,?,'ACTIVE','t','a','u')", (HEX, HEX))
        connection.execute("INSERT INTO machine_identities(machine_id,state,token_id,enrolled_at,state_changed_at) VALUES('example-machine','QUARANTINED','abc123','t','t')")
        self.add_job(connection, "example-machine", "mt-w1")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "one job of a cluster"):
            connection.execute(insert, ("abcdef12345679", "example-machine", "d" * 64, "e" * 64, "mt-w1"))
        # a cluster's certificate for a job of another machine
        with self.assertRaisesRegex(sqlite3.DatabaseError, "one job of a cluster"):
            connection.execute(insert, ("abcdef1234567a", "example-cluster", "e" * 64, "f" * 64, "mt-w1"))
        # a cluster has no certificate of its own: every certificate of a cluster is one job's
        with self.assertRaisesRegex(sqlite3.DatabaseError, "only the certificates of its steps"):
            connection.execute("INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by) VALUES('abcdef1234567b','example-cluster',?,?,'a','z','CURRENT','t','x')",
                               ("a" * 64, "b" * 64))
        # a worker's own certificate (no job) is as it always was
        connection.execute("INSERT INTO machine_certificates(serial,machine_id,cert_sha256,public_key_sha256,not_before,not_after,state,issued_at,issued_by) VALUES('abcdef1234567c','example-machine',?,?,'a','z','CURRENT','t','x')",
                           ("9" * 64, "8" * 64))
        # the job of a certificate never changes, and a revoked certificate stays revoked
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE machine_certificates SET job_id=NULL WHERE serial='abcdef12345678'")
        connection.execute("UPDATE machine_certificates SET state='REVOKED' WHERE serial='abcdef12345678'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            connection.execute("UPDATE machine_certificates SET state='CURRENT' WHERE serial='abcdef12345678'")

    def test_the_isolation_a_pod_measured_is_set_once(self) -> None:
        connection = self.prepared()
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE worker_jobs SET isolation='none'")
        connection.execute("UPDATE worker_jobs SET isolation='pod-only'")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "set once"):
            connection.execute("UPDATE worker_jobs SET isolation='sandbox'")
        connection.execute("UPDATE worker_jobs SET state='GRANTED',granted_at='x'")      # other changes are unaffected


class ShapeVerifierTests(Fifty7Base):
    def test_a_database_that_lost_a_guard_is_refused(self) -> None:
        for trigger in ("pod_job_tokens_one_way", "cluster_configs_only_clusters", "machine_certificates_job_scope", "machine_certificates_cluster_job_only", "worker_jobs_isolation_once", "cluster_checks_immutable_update"):
            Database(self.path).migrate()
            with sqlite3.connect(self.path) as connection:
                connection.execute(f"DROP TRIGGER {trigger}")
            with self.assertRaisesRegex(ConfigurationError, "schema-57", msg=trigger):
                Database(self.path).verify_full()
            self.path.unlink()
            for sidecar in self.path.parent.glob(self.path.name + "*"):
                sidecar.unlink()

    def test_a_database_that_lost_the_kind_is_refused(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("DROP TRIGGER machine_identities_final_states")
        with self.assertRaisesRegex(ConfigurationError, "schema-"):
            Database(self.path).verify_full()

    def test_the_older_verifiers_still_accept_the_rebuilt_machine_table(self) -> None:
        build_schema_56(self.path)
        Database(self.path).migrate()
        Database(self.path).verify_full()


if __name__ == "__main__":
    unittest.main()
