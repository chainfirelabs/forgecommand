"""Stage 17a.2 (D-028 addendum): migration 047 (schema 47) adds the emergency admin record, device restrictions and account removals."""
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
from tests.schema_downgrade import drop_schema47_objects

def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SCHEMA47_TABLES = {"emergency_admin", "device_restrictions", "account_removals"}
HASH, SALT = "a" * 64, "b" * 32


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def tables(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def test_a_fresh_install_has_the_three_tables_and_the_script_is_pinned_by_digest(self) -> None:
        Database(self.path).migrate()
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 47)
        self.assertTrue(SCHEMA47_TABLES <= self.tables())
        script = Path(database_module.__file__).parent / "migrations" / "047_admin_and_emergency.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[47])
        step = database_module.MIGRATION_STEPS[47]
        self.assertEqual(("_verify_admin_and_emergency_shape",), step.verifiers)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table in SCHEMA47_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

    def test_a_schema_46_database_upgrades_keeping_every_row_and_gets_the_empty_tables(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO accounts VALUES('ac-0000000000000000','Alex','admin','active','2026-10-01T00:00:00+00:00','tester','2026-10-01T00:00:00+00:00','tester')")
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('alex-phone','human','2026-10-01T00:00:00+00:00','tester')")
            connection.execute("INSERT INTO account_devices VALUES('alex-phone','ac-0000000000000000','2026-10-01T00:00:00+00:00','tester')")
            connection.commit()
            before = {table: list(connection.execute(f"SELECT * FROM {table}")) for table in ("accounts", "account_devices", "operator_principals", "audit_events")}
            drop_schema47_objects(connection)
            connection.execute("PRAGMA user_version=46")
            connection.commit()
        self.assertFalse(SCHEMA47_TABLES & self.tables())
        Database(self.path).migrate()
        self.assertTrue(SCHEMA47_TABLES <= self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table, rows in before.items():
                self.assertEqual(rows, list(connection.execute(f"SELECT * FROM {table}"))[:len(rows)], table)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
            drop_schema47_objects(connection)
            after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
        removed = before - after
        self.assertTrue(SCHEMA47_TABLES <= removed)
        self.assertEqual(set(), {name for name in removed if name not in SCHEMA68_72_OBJECTS and not name.startswith(("api_key", "policy_document_versions", "repository_profile_assignments", "repository_group_", "work_set", "change_set_decisions", "enrollment_codes", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events", "oidc_", "job_", "approval_advice", "emergency_admin", "device_restrictions", "account_removals", "controller_settings_versions", "repository_cloud_events", "password_credentials", "setup_codes", "authenticators", "password_sessions", "request_documents", "request_directions", "request_plan_links"))})

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        Database(self.path).migrate()
        for statement, words in (("DROP TRIGGER emergency_admin_immutable_delete", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER account_removals_immutable_update", "immutable triggers are incomplete"),
                                 ("DROP TABLE device_restrictions", "shape is incomplete")):
            with self.subTest(statement), closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("PRAGMA foreign_keys=OFF")
                connection.execute("BEGIN")
                connection.execute(statement)
                with self.assertRaisesRegex(ConfigurationError, words):
                    Database._verify_admin_and_emergency_shape(connection)
                connection.execute("ROLLBACK")
        with closing(sqlite3.connect(self.path)) as connection:   # nothing above was committed
            Database._verify_admin_and_emergency_shape(connection)

    def test_the_tables_enforce_their_own_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            insert = "INSERT INTO emergency_admin(slot,state,hash_hex,salt_hex,scrypt_n,scrypt_r,scrypt_p,created_at,created_by,used_unacknowledged) VALUES(?,?,?,?,?,?,?,'t','a',0)"
            for values, words in (((2, "ready", HASH, SALT, 16, 8, 1), "CHECK"), ((1, "open", HASH, SALT, 16, 8, 1), "CHECK"), ((1, "ready", "zz", SALT, 16, 8, 1), "CHECK"),
                                  ((1, "ready", HASH, "short", 16, 8, 1), "CHECK"), ((1, "ready", HASH, SALT, 17, 8, 1), "CHECK"), ((1, "ready", HASH, SALT, 2 ** 21, 8, 1), "CHECK")):
                with self.subTest(values), self.assertRaisesRegex(sqlite3.IntegrityError, words):
                    connection.execute(insert, values)
            connection.execute(insert, (1, "ready", HASH, SALT, 16, 8, 1))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE|PRIMARY"):
                connection.execute(insert, (1, "ready", HASH, SALT, 16, 8, 1))   # one emergency admin only
            connection.execute("UPDATE emergency_admin SET state='spent',used_unacknowledged=1,last_used_at='t2'")            # it can be used,
            connection.execute("UPDATE emergency_admin SET state='ready',used_unacknowledged=0,rotated_at='t3',acknowledged_by='a'")   # rotated and acknowledged
            for statement in ("UPDATE emergency_admin SET created_at='other'", "UPDATE emergency_admin SET created_by='other'", "DELETE FROM emergency_admin"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                connection.execute("INSERT INTO device_restrictions VALUES('nobody','t','a')")
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('alex-phone','human','t','a')")
            connection.execute("INSERT INTO device_restrictions VALUES('alex-phone','t','a')")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE device_restrictions SET restricted_by='b'")
            connection.execute("DELETE FROM device_restrictions")                      # making the device full again deletes the restriction
            connection.execute("INSERT INTO accounts VALUES('ac-0000000000000000','Alex','operator','disabled','t','a','t','a')")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("INSERT INTO account_removals VALUES('ac-0000000000000000','t','a',-1)")
            connection.execute("INSERT INTO account_removals VALUES('ac-0000000000000000','t','a',2)")
            for statement in ("UPDATE account_removals SET tokens_revoked=3", "DELETE FROM account_removals"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)


if __name__ == "__main__":
    unittest.main()
