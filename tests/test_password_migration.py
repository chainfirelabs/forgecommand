"""Stage 17a.4 (D-035): migration 049 (schema 49) adds password sign-in: password hashes, setup codes, authenticator records and sign-in sessions.

A fresh install and an upgrade both end with the same empty tables; the script is pinned by digest and checked by a structural verifier; the downgrade helper removes exactly what
the schema added; and the tables enforce their own rules (no secret in the clear, one pending code, a session that cannot be edited into another account's).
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
from tests.schema_downgrade import drop_schema49_objects


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SCHEMA49_TABLES = {"password_credentials", "setup_codes", "authenticators", "password_sessions"}
HEX64 = "a" * 64
HEX32 = "b" * 32


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def tables(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def test_a_fresh_install_has_the_empty_tables_and_the_script_is_pinned_by_digest(self) -> None:
        Database(self.path).migrate()
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 49)
        self.assertTrue(SCHEMA49_TABLES <= self.tables())
        script = Path(database_module.__file__).parent / "migrations" / "049_password_sign_in.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[49])
        step = database_module.MIGRATION_STEPS[49]
        self.assertEqual(("_verify_password_sign_in_shape",), step.verifiers)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table in SCHEMA49_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

    def test_a_schema_48_database_upgrades_keeping_every_row_and_nobody_gets_a_password(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES('ac-0123456789abcdef','Alex','admin','active','t','a','t','a')")
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('alex-phone','human','t','a')")
            connection.execute("INSERT INTO account_devices(principal_id,account_id,attached_at,attached_by) VALUES('alex-phone','ac-0123456789abcdef','t','a')")
            connection.commit()
            before = {table: list(connection.execute(f"SELECT * FROM {table}")) for table in ("accounts", "account_devices", "operator_principals", "audit_events", "controller_metadata")}
            self.assertTrue(before["accounts"])
            drop_schema49_objects(connection)
            connection.execute("PRAGMA user_version=48")
            connection.commit()
        self.assertFalse(SCHEMA49_TABLES & self.tables())
        Database(self.path).migrate()
        self.assertTrue(SCHEMA49_TABLES <= self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table, rows in before.items():
                self.assertEqual(rows, list(connection.execute(f"SELECT * FROM {table}"))[:len(rows)], table)
            for table in SCHEMA49_TABLES:                         # nothing is inferred: nobody has a password, a code, an authenticator or a session
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
            drop_schema49_objects(connection)
            after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
        removed = before - after
        self.assertTrue(SCHEMA49_TABLES <= removed)
        self.assertEqual(set(), {name for name in removed if name not in SCHEMA68_72_OBJECTS and not name.startswith(("api_key", "policy_document_versions", "repository_profile_assignments", "repository_group_", "work_set", "change_set_decisions", "enrollment_codes", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events", "oidc_", "job_", "approval_advice", "password_credentials", "setup_codes", "authenticators", "password_sessions", "request_documents", "request_directions", "request_plan_links"))})
        self.assertIn("password_sessions_account_idx", removed)

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        Database(self.path).migrate()
        for statement, words in (("DROP TRIGGER password_sessions_immutable_delete", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER authenticators_immutable_seed", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER setup_codes_immutable_fields", "immutable triggers are incomplete"),
                                 ("DROP INDEX password_sessions_account_idx", "indexes are incomplete"),
                                 ("DROP TABLE setup_codes", "shape is incomplete")):
            with self.subTest(statement), closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("PRAGMA foreign_keys=OFF")
                connection.execute("BEGIN")
                connection.execute(statement)
                with self.assertRaisesRegex(ConfigurationError, words):
                    Database._verify_password_sign_in_shape(connection)
                connection.execute("ROLLBACK")
        with closing(sqlite3.connect(self.path)) as connection:   # nothing above was committed
            Database._verify_password_sign_in_shape(connection)

    def test_the_verifier_refuses_a_trigger_whose_body_was_changed(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("BEGIN")
            connection.execute("DROP TRIGGER password_sessions_immutable_fields")
            connection.execute("CREATE TRIGGER password_sessions_immutable_fields BEFORE UPDATE ON password_sessions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
            with self.assertRaisesRegex(ConfigurationError, "immutable trigger body is not exact"):
                Database._verify_password_sign_in_shape(connection)
            connection.execute("ROLLBACK")

    def test_the_tables_enforce_their_own_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES('ac-0123456789abcdef','Alex','admin','active','t','a','t','a')")
            connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES('ac-fedcba9876543210','team-reviewer','operator','active','t','a','t','a')")
            insert = "INSERT INTO password_credentials(account_id,hash_hex,salt_hex,scrypt_n,scrypt_r,scrypt_p,set_at,set_by) VALUES(?,?,?,?,?,?,'t','a')"
            for values in (("ac-0123456789abcdef", "zz", HEX32, 16, 8, 1), ("ac-0123456789abcdef", HEX64, "short", 16, 8, 1), ("ac-0123456789abcdef", HEX64, HEX32, 15, 8, 1),
                           ("ac-0123456789abcdef", HEX64, HEX32, 16, 0, 1), ("ac-0123456789abcdef", HEX64, HEX32, 16, 8, 99), ("ac-ffffffffffffffff", HEX64, HEX32, 16, 8, 1)):
                with self.subTest(values), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK|FOREIGN"):
                    connection.execute(insert, values)
            connection.execute(insert, ("ac-0123456789abcdef", HEX64, HEX32, 16, 8, 1))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE|PRIMARY"):
                connection.execute(insert, ("ac-0123456789abcdef", HEX64, HEX32, 16, 8, 1))
            connection.execute("UPDATE password_credentials SET hash_hex=? WHERE account_id='ac-0123456789abcdef'", ("c" * 64,))      # a password may change
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE password_credentials SET account_id='ac-fedcba9876543210'")
            connection.execute("DELETE FROM password_credentials")                                                                  # and a reset removes it

            code = "INSERT INTO setup_codes(account_id,code_sha256,issued_at,issued_by,expires_at) VALUES(?,?,?,'a',?)"
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(code, ("ac-0123456789abcdef", "nothex", "2026-10-10T00:00:00+00:00", "2026-10-11T00:00:00+00:00"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(code, ("ac-0123456789abcdef", HEX64, "2026-10-10T00:00:00+00:00", "2026-10-09T00:00:00+00:00"))
            connection.execute(code, ("ac-0123456789abcdef", HEX64, "2026-10-10T00:00:00+00:00", "2026-10-11T00:00:00+00:00"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE|PRIMARY"):
                connection.execute(code, ("ac-0123456789abcdef", "d" * 64, "2026-10-10T00:00:00+00:00", "2026-10-11T00:00:00+00:00"))     # at most one pending code
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(code, ("ac-fedcba9876543210", HEX64, "2026-10-10T00:00:00+00:00", "2026-10-11T00:00:00+00:00"))        # a code names exactly one account
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE setup_codes SET expires_at='2030-01-01T00:00:00+00:00'")
            connection.execute("DELETE FROM setup_codes")

            auth = "INSERT INTO authenticators(account_id,state,enc_version,nonce_hex,ciphertext_hex,tag_hex,last_step,created_at) VALUES(?,?,?,?,?,?,?,'t')"
            for values in (("ac-0123456789abcdef", "maybe", 2, HEX32, "e" * 40, HEX64, -1), ("ac-0123456789abcdef", "pending", 1, HEX32, "e" * 40, HEX64, -1),
                           ("ac-0123456789abcdef", "pending", 3, HEX32, "e" * 40, HEX64, -1),
                           ("ac-0123456789abcdef", "pending", 2, HEX32, "e" * 10, HEX64, -1), ("ac-0123456789abcdef", "pending", 2, HEX32, "e" * 40, HEX64, -2)):
                with self.subTest(values), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(auth, values)
            connection.execute(auth, ("ac-0123456789abcdef", "pending", 2, HEX32, "e" * 40, HEX64, -1))
            connection.execute("UPDATE authenticators SET state='active',activated_at='t',last_step=5")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE authenticators SET last_step=4")                  # a used code cannot be made usable again
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE authenticators SET ciphertext_hex=?", ("f" * 40,))
            connection.execute("DELETE FROM authenticators")

            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('session:0123456789abcdef','human','t','a')")
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('alex-phone','human','t','a')")
            session = ("INSERT INTO password_sessions(session_id,secret_sha256,account_id,principal_id,remembered,method,device_label,address,created_at,expires_at,last_seen_at)"
                       " VALUES(?,?,?,?,?,?,'Firefox on Linux','10.0.0.1','2026-10-10T00:00:00+00:00','2026-10-10T12:00:00+00:00','2026-10-10T00:00:00+00:00')")
            for values in (("0123", HEX64, "ac-0123456789abcdef", "session:0123456789abcdef", 0, "password"), ("0123456789abcdef", "nothex", "ac-0123456789abcdef", "session:0123456789abcdef", 0, "password"),
                           ("0123456789abcdef", HEX64, "ac-0123456789abcdef", "alex-phone", 0, "password"), ("0123456789abcdef", HEX64, "ac-0123456789abcdef", "session:0123456789abcdef", 2, "password"),
                           ("0123456789abcdef", HEX64, "ac-0123456789abcdef", "session:0123456789abcdef", 0, "token")):
                with self.subTest(values), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(session, values)
            connection.execute(session, ("0123456789abcdef", HEX64, "ac-0123456789abcdef", "session:0123456789abcdef", 0, "password"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE password_sessions SET ended_at='2026-10-10T01:00:00+00:00'")                      # an end needs its reason
            connection.execute("UPDATE password_sessions SET last_seen_at='2026-10-10T01:00:00+00:00'")                         # use is recorded
            connection.execute("UPDATE password_sessions SET ended_at='2026-10-10T02:00:00+00:00',ended_reason='signed out'")
            for statement in ("UPDATE password_sessions SET account_id='ac-fedcba9876543210'", "UPDATE password_sessions SET secret_sha256='%s'" % ("9" * 64),
                              "UPDATE password_sessions SET expires_at='2031-01-01T00:00:00+00:00'", "UPDATE password_sessions SET ended_reason='something else'",
                              "UPDATE password_sessions SET ended_at=NULL,ended_reason=NULL", "DELETE FROM password_sessions"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)


if __name__ == "__main__":
    unittest.main()
