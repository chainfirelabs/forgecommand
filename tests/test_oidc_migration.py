"""Stage 17a.5 (D-028, D-035): migration 051 (schema 51) adds sign-in with an identity provider: the link between a provider subject and an account, the pending sign-ins, and a
sign-in session method of 'oidc' (which rebuilds the session table without losing a row).

A fresh install and an upgrade end with empty provider tables; the script is pinned by digest and checked by a structural verifier; the rebuild keeps every session byte for byte
and its guards; the downgrade helper removes exactly what the schema added; and the tables enforce their own rules.
"""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA68_72_OBJECTS
from tests.schema_downgrade import drop_schema51_objects


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SCHEMA51_TABLES = {"oidc_identities", "oidc_pending_states"}
HEX64 = "a" * 64
ALEX = "ac-0123456789abcdef"
SESSION = ("0123456789abcdef", "c" * 64, ALEX, "session:0123456789abcdef", 0, "password", "Firefox on Linux", "192.168.1.20", "2026-10-10T12:00:00+00:00", "2026-10-11T00:00:00+00:00",
           "2026-10-10T12:30:00+00:00", None, None)


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def tables(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def seed_session(self, connection: sqlite3.Connection, ended: bool = False) -> None:
        connection.execute("INSERT OR IGNORE INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES(?,'Alex','admin','active','t','a','t','a')", (ALEX,))
        connection.execute("INSERT OR IGNORE INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('session:0123456789abcdef','human','t','a')")
        values = list(SESSION)
        if ended:
            values[-2:] = ["2026-10-10T13:00:00+00:00", "signed out"]
        connection.execute("INSERT INTO password_sessions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", values)

    def test_a_fresh_install_has_the_empty_tables_and_the_script_is_pinned_by_digest(self) -> None:
        Database(self.path).migrate()
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 51)
        self.assertTrue(SCHEMA51_TABLES <= self.tables())
        self.assertNotIn("password_sessions_v51", self.tables())
        script = Path(database_module.__file__).parent / "migrations" / "051_openid_connect_sign_in.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[51])
        step = database_module.MIGRATION_STEPS[51]
        self.assertEqual(("_verify_openid_connect_sign_in_shape",), step.verifiers)
        self.assertEqual(("_snapshot_password_sessions",), step.pre_hooks)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table in SCHEMA51_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

    def test_a_schema_50_database_upgrades_keeping_every_session_and_nobody_is_linked_to_a_provider(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.seed_session(connection)
            connection.commit()
            before = {table: list(connection.execute(f"SELECT * FROM {table}")) for table in ("accounts", "operator_principals", "password_sessions", "audit_events", "controller_metadata")}
            self.assertEqual(1, len(before["password_sessions"]))
            drop_schema51_objects(connection)
            connection.execute("PRAGMA user_version=50")
            connection.commit()
        self.assertFalse(SCHEMA51_TABLES & self.tables())
        with closing(sqlite3.connect(self.path)) as connection:                               # a genuine schema-50 file: the old method check, no 'oidc'
            self.assertNotIn("'oidc'", connection.execute("SELECT sql FROM sqlite_master WHERE name='password_sessions'").fetchone()[0])
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("INSERT INTO password_sessions VALUES('1123456789abcdef',?,?,'session:1123456789abcdef',0,'oidc','x','y','t','u','t',NULL,NULL)", ("d" * 64, ALEX))
        Database(self.path).migrate()
        self.assertTrue(SCHEMA51_TABLES <= self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table, rows in before.items():
                self.assertEqual(rows, list(connection.execute(f"SELECT * FROM {table}"))[:len(rows)], table)
            for table in SCHEMA51_TABLES:                                                       # nothing is inferred: nobody is linked, nothing is pending
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
            self.assertIn("'oidc'", connection.execute("SELECT sql FROM sqlite_master WHERE name='password_sessions'").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_the_rebuilt_session_table_keeps_its_guards(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            self.seed_session(connection)
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE password_sessions SET account_id='ac-fedcba9876543210'")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE password_sessions SET method='oidc'")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("DELETE FROM password_sessions")
            connection.execute("UPDATE password_sessions SET ended_at='t2',ended_reason='signed out'")                    # a session may end ...
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE password_sessions SET ended_reason='changed'")                                  # ... once
            insert = "INSERT INTO password_sessions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('session:1123456789abcdef','human','t','a')")
            good = ["1123456789abcdef", "d" * 64, ALEX, "session:1123456789abcdef", 0, "oidc", "Firefox on Linux", "192.168.1.20", "2026-10-10T12:00:00+00:00", "2026-10-11T00:00:00+00:00",
                    "2026-10-10T12:00:00+00:00", None, None]
            for index, value in ((5, "token"), (5, ""), (4, 2), (0, "short"), (3, "device:x")):
                bad = list(good)
                bad[index] = value
                with self.subTest(index=index, value=value), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(insert, bad)
            connection.execute(insert, good)                                                                               # 'oidc' is a method now
            self.assertEqual("oidc", connection.execute("SELECT method FROM password_sessions WHERE session_id='1123456789abcdef'").fetchone()[0])

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
            drop_schema51_objects(connection)
            after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
        removed = before - after
        self.assertTrue(SCHEMA51_TABLES <= removed)
        self.assertEqual(set(), {name for name in removed if name not in SCHEMA68_72_OBJECTS and not name.startswith(("oidc_", "job_", "approval_advice", "api_key", "policy_document_versions", "repository_profile_assignments", "repository_group_", "work_set", "change_set_decisions", "enrollment_codes", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events"))})
        self.assertEqual(set(), after - before)                                                                              # the rebuilt table has the names it had

    def test_the_downgrade_helper_refuses_a_session_a_schema_50_file_could_not_hold(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.seed_session(connection)
            connection.execute("DROP TRIGGER password_sessions_immutable_fields")
            connection.execute("UPDATE password_sessions SET method='oidc'")
            with self.assertRaises(AssertionError):
                drop_schema51_objects(connection)

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        Database(self.path).migrate()
        for statement, words in (("DROP TRIGGER oidc_identities_immutable_delete", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER oidc_identities_immutable_fields", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER password_sessions_immutable_fields", "immutable triggers are incomplete"),
                                 ("DROP INDEX oidc_pending_states_address_idx", "indexes are incomplete"),
                                 ("DROP TABLE oidc_pending_states", "shape is incomplete")):
            with self.subTest(statement), closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("PRAGMA foreign_keys=OFF")
                connection.execute("BEGIN")
                connection.execute(statement)
                with self.assertRaisesRegex(ConfigurationError, words):
                    Database._verify_openid_connect_sign_in_shape(connection)
                connection.execute("ROLLBACK")
        with closing(sqlite3.connect(self.path)) as connection:   # nothing above was committed
            Database._verify_openid_connect_sign_in_shape(connection)

    def test_the_verifier_refuses_a_session_table_that_does_not_accept_the_provider_method(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("BEGIN")
            connection.execute("ALTER TABLE password_sessions RENAME TO sessions_old")
            old = connection.execute("SELECT sql FROM sqlite_master WHERE name='sessions_old'").fetchone()[0]
            connection.execute(old.replace("'password+authenticator','oidc'", "'password+authenticator'").replace("sessions_old", "password_sessions").replace('"password_sessions"', "password_sessions"))
            with self.assertRaisesRegex(ConfigurationError, "checks or composite foreign keys are incomplete"):
                Database._verify_openid_connect_sign_in_shape(connection)
            connection.execute("ROLLBACK")

    def test_the_verifier_of_schema_49_still_accepts_the_rebuilt_table(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            Database._verify_password_sign_in_shape(connection)

    def test_the_tables_enforce_their_own_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES(?,'Alex','admin','active','t','a','t','a')", (ALEX,))
            connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES('ac-fedcba9876543210','casey','operator','active','t','a','t','a')")
            link = "INSERT INTO oidc_identities(account_id,issuer,subject,linked_at,last_sign_in_at) VALUES(?,?,?,'t','t')"
            for values in ((ALEX, "", "sub"), (ALEX, "https://id.example.test", ""), (ALEX, "x" * 201, "sub"), (ALEX, "https://id.example.test", "s" * 256), ("ac-ffffffffffffffff", "https://id.example.test", "sub")):
                with self.subTest(values), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK|FOREIGN"):
                    connection.execute(link, values)
            connection.execute(link, (ALEX, "https://id.example.test", "sub-alex"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE|PRIMARY"):
                connection.execute(link, (ALEX, "https://id.example.test", "other"))                                      # an account has one provider identity
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(link, ("ac-fedcba9876543210", "https://id.example.test", "sub-alex"))                  # a provider identity belongs to one account
            connection.execute(link, ("ac-fedcba9876543210", "https://other.example.test", "sub-alex"))                   # (the same subject at another issuer is another person)
            connection.execute("UPDATE oidc_identities SET last_sign_in_at='t2' WHERE account_id=?", (ALEX,))             # only the last sign-in moves
            for column, value in (("issuer", "https://evil.example.test"), ("subject", "sub-other"), ("account_id", "ac-fedcba9876543210"), ("linked_at", "later")):
                with self.subTest(column), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row|UNIQUE"):
                    connection.execute(f"UPDATE oidc_identities SET {column}=? WHERE account_id=?", (value, ALEX))
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("DELETE FROM oidc_identities")

            pending = "INSERT INTO oidc_pending_states(state_sha256,code_verifier,nonce,redirect_uri,config_digest,address,binding_sha256,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)"
            good = [HEX64, "v" * 43, "n" * 16, "https://forge.example.test/sign-in", HEX64, "192.168.1.20", HEX64, "2026-10-10T12:00:00+00:00", "2026-10-10T12:10:00+00:00"]
            for index, value in ((0, "nothex"), (1, "short"), (1, "v" * 129), (2, "short"), (3, ""), (4, "zz"), (5, ""), (6, "zz"), (6, "a" * 63), (8, "2026-10-10T11:00:00+00:00")):
                bad = list(good)
                bad[index] = value
                with self.subTest(index=index, value=value), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(pending, bad)
            connection.execute(pending, good)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE|PRIMARY"):
                connection.execute(pending, good)
            connection.execute("DELETE FROM oidc_pending_states")                                                          # a pending sign-in is single use: it is deleted
