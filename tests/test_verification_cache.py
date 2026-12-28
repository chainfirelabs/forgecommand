"""FR-03: per-open verification is cached per process and database identity, and stays a real tamper/integrity control."""
from __future__ import annotations

import os
import shutil
import sqlite3
import statistics
import tempfile
import time
import unittest
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand import __version__
from forgecommand.contract_ledger import ContractLedger
from forgecommand.database import Database, reset_verification_cache
from forgecommand.environment_contracts import EnvironmentSpec, FleetManifest, QualificationRecord, canonical_json_bytes, payload_sha256
from forgecommand.errors import ConfigurationError
from forgecommand.profiles import effective_policy_for
from tests.test_environment_contracts import environment_body, fleet_body, qualification_body
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

POLICIES = {"schema_version": "1.0", "version": "t", "profiles": {f"p{index}": {"controller_can_push": index % 2 == 0} for index in range(8)}}
TRIGGER = "effective_policies_immutable_update"


def add_policy(connection: sqlite3.Connection, name: str) -> str:
    effective = effective_policy_for(POLICIES, name)
    connection.execute(
        "INSERT INTO effective_policies(digest,schema_version,payload_json,repository_profile_id,repository_profile_digest,operating_profile_id,"
        "operating_profile_digest,security_floor_digest,recorded_at) VALUES(?,?,?,?,?,?,?,?,?)",
        (effective.digest, "1.0", effective.payload_json(), name, effective.repository_profile_digest, None, None, effective.security_floor_digest, "now"),
    )
    return effective.digest


class VerificationCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_verification_cache()
        self.addCleanup(reset_verification_cache)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        with self.edit(self.path) as connection:
            self.digests = [add_policy(connection, "p0"), add_policy(connection, "p1")]
        self.statements: list[str] = []
        original = Database._finish_connect
        statements = self.statements

        def traced(database: Database, connection: sqlite3.Connection, verify: bool) -> sqlite3.Connection:
            connection.set_trace_callback(statements.append)
            return original(database, connection, verify)

        patcher = patch.object(Database, "_finish_connect", traced)
        patcher.start()
        self.addCleanup(patcher.stop)

    def count(self, needle: str) -> int:
        return sum(1 for statement in self.statements if needle in statement.lower())

    def connect(self) -> None:
        Database(self.path).connect().close()

    @staticmethod
    @contextmanager
    def edit(path: Path):
        """A raw, short-lived connection (committed, checkpointed, and closed on exit), as an attacker's tool would be."""
        with closing(sqlite3.connect(path, isolation_level=None)) as connection:
            yield connection
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def tamper_connection(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, isolation_level=None)
        self.addCleanup(connection.close)
        return connection

    def flip_digest_in_place(self, digest: str) -> int:
        """Corrupt a stored digest byte-for-byte without touching the schema (same file, same size, same inode)."""
        with self.edit(self.path) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        inode = os.stat(self.path).st_ino
        data = bytearray(self.path.read_bytes())
        replacement = ("b" if digest[0] != "b" else "c") + digest[1:]
        self.assertGreaterEqual(bytes(data).count(digest.encode()), 1)
        data = bytearray(bytes(data).replace(digest.encode(), replacement.encode()))
        with open(self.path, "r+b") as handle:
            handle.write(data)
        self.assertEqual(inode, os.stat(self.path).st_ino)
        return inode

    # ----------------------------------------------------------- what is no longer repeated
    def test_a_cached_open_runs_no_whole_database_check(self) -> None:
        self.connect()
        before = len(self.statements)
        for _ in range(3):
            self.connect()
        later = self.statements[before:]
        self.assertTrue(later, "the connection trace must observe statements")
        self.assertFalse([item for item in later if "foreign_key_check" in item.lower() or "integrity_check" in item.lower() or "quick_check" in item.lower()])

    def test_the_first_open_of_a_process_runs_one_foreign_key_check_and_no_integrity_check(self) -> None:
        reset_verification_cache()
        self.connect()
        self.assertEqual(1, self.count("foreign_key_check"))
        self.assertEqual(0, self.count("integrity_check"))
        self.connect()
        self.assertEqual(1, self.count("foreign_key_check"))

    def test_startup_migrate_and_doctor_still_run_the_whole_database_checks(self) -> None:
        """integrity_check and the foreign-key check moved to startup (migrate), doctor/status (integrity_check), and upgrade/restore."""
        calls: list[bool] = []
        original = Database._verify_immutable_shapes.__func__

        def spy(cls, connection, *, version, progress=None, integrity=True):
            calls.append(integrity)
            return original(cls, connection, version=version, progress=progress, integrity=integrity)

        with patch.object(Database, "_verify_immutable_shapes", classmethod(spy)):
            Database(self.path).migrate()  # already current: the startup verification runs in full, integrity included
            self.assertEqual([True], calls)
            self.assertGreaterEqual(self.count("integrity_check"), 1)
            before = self.count("integrity_check")
            self.assertEqual("ok", Database(self.path).integrity_check())  # what doctor and status call
        self.assertEqual([True, False], calls)
        self.assertGreater(self.count("integrity_check"), before)

    def test_idle_open_replays_no_ledger_row_and_a_new_row_is_replayed_alone(self) -> None:
        self.connect()
        calls: list[int] = []
        real = database_module.payload_sha256
        with patch.object(database_module, "payload_sha256", lambda value: (calls.append(1), real(value))[1]):
            self.connect()
            self.assertEqual(0, len(calls))
            with self.edit(self.path) as connection:
                add_policy(connection, "p2")
            self.connect()
            self.assertEqual(1, len(calls))
            self.connect()
            self.assertEqual(1, len(calls))

    # ----------------------------------------------------------- what is still detected
    def test_a_dropped_trigger_after_the_first_open_is_refused(self) -> None:
        self.connect()
        self.tamper_connection().execute(f"DROP TRIGGER {TRIGGER}")
        with self.assertRaisesRegex(ConfigurationError, "schema-37"):
            self.connect()
        with self.assertRaisesRegex(ConfigurationError, "schema-37"):
            Database(self.path).connect()  # a refusal is never cached as success

    def test_a_weakened_check_after_the_first_open_is_refused(self) -> None:
        self.connect()
        connection = self.tamper_connection()
        connection.execute("PRAGMA writable_schema=ON")
        connection.execute("UPDATE sqlite_master SET sql=replace(sql,'CHECK(schema_version=''1.0'')','CHECK(1)') WHERE name='effective_policies'")
        self.assertEqual(1, connection.execute("SELECT count(*) FROM sqlite_master WHERE name='effective_policies' AND sql LIKE '%CHECK(1)%'").fetchone()[0])
        connection.execute("PRAGMA writable_schema=OFF")
        connection.close()
        with self.assertRaisesRegex(ConfigurationError, "schema-37"):
            self.connect()

    def test_a_dropped_and_recreated_trigger_with_an_edited_row_is_refused(self) -> None:
        """Dropping a trigger, editing an immutable row, and re-creating the trigger leaves the DDL text identical but bumps schema_version."""
        self.connect()
        connection = self.tamper_connection()
        sql = connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (TRIGGER,)).fetchone()[0]
        connection.execute(f"DROP TRIGGER {TRIGGER}")
        connection.execute("UPDATE effective_policies SET payload_json=replace(payload_json,'\"publish_permitted\":true','\"publish_permitted\":false')")
        connection.execute(sql)
        with self.assertRaisesRegex(ConfigurationError, "canonical replay failed"):
            self.connect()

    def test_a_tampered_existing_row_with_the_trigger_left_dropped_is_refused(self) -> None:
        self.connect()
        connection = self.tamper_connection()
        connection.execute(f"DROP TRIGGER {TRIGGER}")
        connection.execute("UPDATE effective_policies SET payload_json=replace(payload_json,'\"publish_permitted\":true','\"publish_permitted\":false')")
        with self.assertRaisesRegex(ConfigurationError, "schema-37"):
            self.connect()

    def test_a_swapped_file_with_a_dropped_trigger_is_refused(self) -> None:
        self.connect()
        other = self.path.with_name("other.sqlite3")
        shutil.copyfile(self.path, other)
        with self.edit(other) as connection:
            connection.execute(f"DROP TRIGGER {TRIGGER}")
        os.replace(other, self.path)
        with self.assertRaisesRegex(ConfigurationError, "schema-37"):
            self.connect()

    def test_a_swapped_file_with_identical_schema_and_a_tampered_row_is_refused(self) -> None:
        """A different file (new inode) is verified in full even when its schema fingerprint equals the cached one."""
        self.connect()
        other = self.path.with_name("other.sqlite3")
        shutil.copyfile(self.path, other)
        with self.edit(other) as connection:
            digest = self.digests[0]
            flipped = ("b" if digest[0] != "b" else "c") + digest[1:]
            connection.execute("PRAGMA ignore_check_constraints=ON")
            connection.execute("PRAGMA writable_schema=OFF")
            # The immutable trigger forbids UPDATE; a row inserted into the copy is the one path a swapped file can use.
            connection.execute(
                "INSERT INTO effective_policies SELECT ?,schema_version,payload_json,repository_profile_id,repository_profile_digest,operating_profile_id,"
                "operating_profile_digest,security_floor_digest,recorded_at FROM effective_policies WHERE digest=?", (flipped, digest))
        before = os.stat(self.path).st_ino
        os.replace(other, self.path)
        self.assertNotEqual(before, os.stat(self.path).st_ino)
        with self.assertRaisesRegex(ConfigurationError, "canonical replay failed"):
            self.connect()

    def test_a_replaced_file_that_keeps_the_inode_fails_the_ledger_sentinels(self) -> None:
        """Same inode and same schema fingerprint: the head/tail sentinels force a full replay of the ledger."""
        self.connect()
        other = self.path.with_name("other.sqlite3")
        Database(other).migrate()
        with self.edit(other) as connection:
            effective = effective_policy_for(POLICIES, "p7")
            connection.execute(
                "INSERT INTO effective_policies(digest,schema_version,payload_json,repository_profile_id,repository_profile_digest,operating_profile_id,"
                "operating_profile_digest,security_floor_digest,recorded_at) VALUES(?,?,?,?,?,?,?,?,?)",
                ("d" * 64, "1.0", effective.payload_json(), "p7", effective.repository_profile_digest, None, None, effective.security_floor_digest, "now"))
        for sidecar in ("-wal", "-shm"):
            Path(str(self.path) + sidecar).unlink(missing_ok=True)
        inode = os.stat(self.path).st_ino
        with open(other, "rb") as source, open(self.path, "r+b") as target:
            target.truncate(0)
            shutil.copyfileobj(source, target)
        self.assertEqual(inode, os.stat(self.path).st_ino)
        with self.assertRaisesRegex(ConfigurationError, "canonical replay failed"):
            self.connect()

    def test_a_bad_new_row_is_found_by_the_incremental_replay(self) -> None:
        self.connect()
        with self.edit(self.path) as connection:
            effective = effective_policy_for(POLICIES, "p3")
            connection.execute(
                "INSERT INTO effective_policies(digest,schema_version,payload_json,repository_profile_id,repository_profile_digest,operating_profile_id,"
                "operating_profile_digest,security_floor_digest,recorded_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (effective.digest, "1.0", effective.payload_json().replace('"publish_permitted":true', '"publish_permitted": true').replace('"publish_permitted":false', '"publish_permitted": false'),
                 "p3", effective.repository_profile_digest, None, None, effective.security_floor_digest, "now"))
        with self.assertRaisesRegex(ConfigurationError, "canonical replay failed"):
            self.connect()

    def test_a_dangling_policy_reference_is_found_by_the_full_verification(self) -> None:
        self.connect()
        reset_verification_cache()
        with self.edit(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES('p','1.0','t','{}','now')")
            connection.execute(
                "INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,credential_profile,policy_profile,created_at,updated_at) VALUES('r','1.0','github','o','u','origin','/c','main','private','c','p','now','now')")
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES('t','r','QUEUED','o','LOW','none','[]','[]','now','now')")
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,effective_policy_digest) VALUES('a','t',1,'d',?,'/x','{}','v','p','1','VERIFIED',?)", ("b" * 40, "c" * 64))
        with self.assertRaisesRegex(ConfigurationError, "names an effective policy that is not recorded"):
            self.connect()

    def test_a_foreign_key_violation_is_found_when_the_process_first_opens_the_database(self) -> None:
        self.connect()
        reset_verification_cache()
        with self.edit(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES('t','missing','QUEUED','o','LOW','none','[]','[]','now','now')")
        with self.assertRaisesRegex(ConfigurationError, r"foreign-key violations \(table tasks\)"):
            self.connect()

    # ----------------------------------------------------------- periodic and forced re-verification
    def test_a_byte_level_edit_is_caught_by_the_periodic_reverification(self) -> None:
        self.connect()
        self.flip_digest_in_place(self.digests[0])
        now = time.monotonic()
        with patch.object(database_module, "_monotonic", lambda: now + database_module.VERIFICATION_TTL_SECONDS + 1):
            with self.assertRaisesRegex(ConfigurationError, "canonical replay failed"):
                self.connect()

    def test_a_byte_level_edit_is_caught_by_a_new_process_and_by_verify_full(self) -> None:
        self.connect()
        self.flip_digest_in_place(self.digests[1])
        with self.assertRaisesRegex(ConfigurationError, "canonical replay failed"):
            Database(self.path).verify_full()
        reset_verification_cache()  # a new process starts with an empty cache
        with self.assertRaisesRegex(ConfigurationError, "canonical replay failed"):
            self.connect()

    def test_periodic_reverification_runs_the_full_pass_again(self) -> None:
        self.connect()
        before = self.count("foreign_key_check")
        now = time.monotonic()
        with patch.object(database_module, "_monotonic", lambda: now + database_module.VERIFICATION_TTL_SECONDS + 1):
            self.connect()
        self.assertEqual(before + 1, self.count("foreign_key_check"))
        self.connect()
        self.assertEqual(before + 1, self.count("foreign_key_check"))

    def test_the_verifier_set_is_still_checked_on_every_open(self) -> None:
        self.connect()
        reduced = {key: value for key, value in database_module.MIGRATION_STEPS.items() if key != 24}
        with patch.object(database_module, "MIGRATION_STEPS", reduced):
            with self.assertRaisesRegex(ConfigurationError, "schema 24 has no verifier"):
                self.connect()

    def test_a_failed_incremental_replay_does_not_leave_a_trusted_cache_entry(self) -> None:
        self.connect()
        with self.edit(self.path) as connection:
            connection.execute("INSERT INTO effective_policies SELECT ?,schema_version,payload_json,repository_profile_id,repository_profile_digest,operating_profile_id,operating_profile_digest,security_floor_digest,recorded_at FROM effective_policies WHERE digest=?", ("e" * 64, self.digests[0]))
        for _ in range(2):
            with self.assertRaisesRegex(ConfigurationError, "canonical replay failed"):
                self.connect()

    # ----------------------------------------------------------- sharing a connection
    def test_read_session_verifies_once_and_closes_its_connection(self) -> None:
        database = Database(self.path)
        opened: list[sqlite3.Connection] = []
        real = Database.connect

        def spy(self_: Database, *, verify: bool = True) -> sqlite3.Connection:
            connection = real(self_, verify=verify)
            opened.append(connection)
            return connection

        with patch.object(Database, "connect", spy):
            with database.read_session():
                with database.read_session():  # sessions nest without opening another connection
                    for _ in range(5):
                        self.assertEqual(2, len(database.query("SELECT digest FROM effective_policies")))
            self.assertEqual(1, len(opened))
            database.query("SELECT 1")
            self.assertEqual(2, len(opened))
        with self.assertRaises(sqlite3.ProgrammingError):
            opened[0].execute("SELECT 1")  # closed at block exit: no write-ahead log is left open for file-level code

    def test_a_read_only_transaction_inside_a_read_session_uses_the_session_connection(self) -> None:
        database = Database(self.path)
        opened: list[sqlite3.Connection] = []
        real = Database.connect

        def spy(self_: Database, *, verify: bool = True) -> sqlite3.Connection:
            connection = real(self_, verify=verify)
            opened.append(connection)
            return connection

        with patch.object(Database, "connect", spy):
            with database.read_session() as session:
                for _ in range(3):
                    with database.transaction(immediate=False) as connection:
                        self.assertIs(session, connection)
                        self.assertTrue(connection.in_transaction)
                        self.assertEqual(2, len(connection.execute("SELECT digest FROM effective_policies").fetchall()))
                    self.assertFalse(session.in_transaction)          # committed at block exit, as its own connection would be
                self.assertEqual(1, len(opened))
                with self.assertRaisesRegex(RuntimeError, "boom"):
                    with database.transaction(immediate=False):
                        raise RuntimeError("boom")
                self.assertFalse(session.in_transaction)              # rolled back; the session stays usable
                self.assertEqual(2, len(database.query("SELECT digest FROM effective_policies")))
                with database.transaction(immediate=False) as outer:
                    with database.transaction(immediate=False) as inner:   # a nested one opens its own connection
                        self.assertIsNot(outer, inner)
                with database.transaction() as writing:                # so does every immediate (writing) transaction
                    self.assertIsNot(session, writing)
                self.assertEqual(3, len(opened))
            with database.transaction(immediate=False):                # outside a session: its own connection, as before
                pass
            self.assertEqual(4, len(opened))

    def test_query_accepts_an_explicit_connection(self) -> None:
        database = Database(self.path)
        with database.connect() as connection, patch.object(Database, "connect", side_effect=AssertionError("must not open")):
            self.assertEqual(2, len(database.query("SELECT digest FROM effective_policies", connection=connection)))

    def test_contract_ledger_list_uses_one_connection_not_one_plus_n(self) -> None:
        database = Database(self.path)
        ledger = ContractLedger(database, audit=database.audit, controller_version=__version__, policy_version="test")
        ledger.append_environment(EnvironmentSpec.from_object(environment_body()), actor="tester", reason="append")
        ledger.append_fleet(FleetManifest.from_object(fleet_body()), actor="tester", reason="append")
        ledger.append_qualification(QualificationRecord.from_object(qualification_body()), actor="operator-one", reason="append")
        opened: list[int] = []
        real = Database.connect

        def spy(self_: Database, *, verify: bool = True) -> sqlite3.Connection:
            opened.append(1)
            return real(self_, verify=verify)

        with patch.object(Database, "connect", spy):
            self.assertEqual(1, len(ledger.list_environments(limit=128)))
            self.assertEqual(1, len(ledger.list_fleets(limit=128)))
            self.assertEqual(1, len(ledger.list_qualifications(limit=128)))
        self.assertEqual(3, len(opened))


class VerificationCostTests(unittest.TestCase):
    """A timing budget on a large fixture: 50k audit rows and 5k tasks, attempts, and claims."""

    def test_a_cached_open_of_a_large_database_is_cheap(self) -> None:
        reset_verification_cache()
        self.addCleanup(reset_verification_cache)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "controller.sqlite3"
        database = Database(path)
        database.migrate()
        now = "2026-10-06T00:00:00+00:00"
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("INSERT INTO policy_profiles VALUES('p','1.0','1','{}',?)", (now,))
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,credential_profile,policy_profile,created_at,updated_at) VALUES('repo','1.0','github','o','u','origin','/x','main','private','cp','p',?,?)", (now, now))
            connection.execute("INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,context_capacity,tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json) VALUES('cap','1.0','omp','m','[]','AVAILABLE',1,1,1,'{}','{}','LOW',0,0,?,?,'{}')", (now, now))
            connection.executemany("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,current_attempt,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                   [(f"T{i}", "repo", "ACCEPTED", "o", 100, "LOW", "none", "[]", "[]", 3, 1, now, now) for i in range(5000)])
            connection.executemany("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                                   [(f"A{i}", f"T{i}", 1, f"D{i}", "0" * 40, "/r", "{}", "1", "1", "1", "ACCEPTED") for i in range(5000)])
            connection.executemany("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,released_at) VALUES(?,?,?,?,?,?,?,?)",
                                   [(f"C{i}", "cap", f"T{i}", f"A{i}", 1, "RELEASED", now, now) for i in range(5000)])
            connection.executemany("INSERT INTO audit_events(occurred_at,actor,event_type,repository_id,task_id,attempt_id,reason,policy_version,controller_version,details_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                   [(now, "controller", "TASK_EVENT", "repo", f"T{i % 5000}", f"A{i % 5000}", "r", "1", "1", '{"pad":"' + "x" * 80 + '"}') for i in range(50000)])
            connection.commit()
        reset_verification_cache()
        started = time.perf_counter()
        database.connect().close()
        first = time.perf_counter() - started
        later = []
        for _ in range(15):
            started = time.perf_counter()
            database.connect().close()
            later.append(time.perf_counter() - started)
        # Before FR-03 every open cost ~190 ms here; a cached open must be a small fraction of the full verification.
        self.assertLess(statistics.median(later), 0.030, f"cached open median {statistics.median(later) * 1000:.1f} ms (first open {first * 1000:.1f} ms)")
        self.assertLess(statistics.median(later), first / 5)


if __name__ == "__main__":
    unittest.main()
