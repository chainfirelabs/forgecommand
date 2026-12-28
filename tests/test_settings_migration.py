"""Stage 17a.3 (D-027, D-028): migration 048 (schema 48) adds the versioned controller settings and the repository cloud access ledger.

Cloud connections are off on a fresh install and after an upgrade: the migration adds empty tables and infers nothing from existing configuration.
"""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand.cloud_access import CloudAccess
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA68_72_OBJECTS
from tests.schema_downgrade import drop_schema48_objects


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SCHEMA48_TABLES = {"controller_settings_versions", "repository_cloud_events"}
DIGEST = "a" * 64


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def tables(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def test_a_fresh_install_has_the_empty_tables_the_script_is_pinned_by_digest_and_cloud_is_off(self) -> None:
        Database(self.path).migrate()
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 48)
        self.assertTrue(SCHEMA48_TABLES <= self.tables())
        script = Path(database_module.__file__).parent / "migrations" / "048_settings_and_cloud_access.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[48])
        step = database_module.MIGRATION_STEPS[48]
        self.assertEqual(("_verify_settings_and_cloud_access_shape",), step.verifiers)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table in SCHEMA48_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        record = SettingsStore(Database(self.path)).current()
        self.assertEqual(("off", 0), (record.state, record.version))

    def test_a_schema_47_database_upgrades_keeping_every_row_and_cloud_stays_off(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES('p','1.0','1','{}','now')")
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                               "credential_profile,policy_profile,created_at,updated_at) VALUES('acme/app','1.0','github','acme','u','origin','/c','main','private','c','p','now','now')")
            connection.commit()
            before = {table: list(connection.execute(f"SELECT * FROM {table}")) for table in ("repositories", "audit_events", "controller_metadata")}
            self.assertTrue(before["repositories"])      # an existing configuration: a registered repository ...
            drop_schema48_objects(connection)
            connection.execute("PRAGMA user_version=47")
            connection.commit()
        self.assertFalse(SCHEMA48_TABLES & self.tables())
        Database(self.path).migrate()
        self.assertTrue(SCHEMA48_TABLES <= self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table, rows in before.items():
                self.assertEqual(rows, list(connection.execute(f"SELECT * FROM {table}"))[:len(rows)], table)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        database = Database(self.path)
        self.assertEqual("off", SettingsStore(database).current().state)                  # nothing was inferred from the existing configuration
        self.assertEqual(set(), CloudAccess(database).granted_ids())                      # and no repository was granted
        decision = CloudAccess(database).decision(before["repositories"][0][0])
        self.assertEqual((False, "OFF"), (decision.allowed, decision.code))

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
            drop_schema48_objects(connection)
            after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
        removed = before - after
        self.assertTrue(SCHEMA48_TABLES <= removed)
        self.assertEqual(set(), {name for name in removed if name not in SCHEMA68_72_OBJECTS and not name.startswith(("oidc_", "job_", "approval_advice", "controller_settings_versions", "repository_cloud_events", "password_credentials", "setup_codes", "authenticators", "password_sessions", "request_documents", "request_directions", "request_plan_links", "api_key", "policy_document_versions", "repository_profile_assignments", "repository_group_", "work_set", "change_set_decisions", "enrollment_codes", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events"))})

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        Database(self.path).migrate()
        for statement, words in (("DROP TRIGGER controller_settings_versions_immutable_delete", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER repository_cloud_events_immutable_update", "immutable triggers are incomplete"),
                                 ("DROP INDEX repository_cloud_events_repository_idx", "indexes are incomplete"),
                                 ("DROP TABLE repository_cloud_events", "shape is incomplete")):
            with self.subTest(statement), closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("PRAGMA foreign_keys=OFF")
                connection.execute("BEGIN")
                connection.execute(statement)
                with self.assertRaisesRegex(ConfigurationError, words):
                    Database._verify_settings_and_cloud_access_shape(connection)
                connection.execute("ROLLBACK")
        with closing(sqlite3.connect(self.path)) as connection:   # nothing above was committed
            Database._verify_settings_and_cloud_access_shape(connection)

    def test_the_tables_enforce_their_own_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            insert = "INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(?,?,?,?,'t','a','r')"
            for values, words in (((0, "{}", DIGEST, 0), "CHECK"), ((1, "{", DIGEST, 0), "CHECK"), ((1, "{}", "zz", 0), "CHECK"), ((1, "{}", DIGEST, 1), "CHECK"), ((1, "{}", DIGEST, -1), "CHECK")):
                with self.subTest(values), self.assertRaisesRegex(sqlite3.IntegrityError, words):
                    connection.execute(insert, values)
            connection.execute(insert, (1, "{}", DIGEST, 0))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE|PRIMARY"):
                connection.execute(insert, (1, "{}", DIGEST, 0))
            for statement in ("UPDATE controller_settings_versions SET reason='x'", "DELETE FROM controller_settings_versions"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            event = "INSERT INTO repository_cloud_events(repository_id,action,occurred_at,actor) VALUES(?,?,'t','a')"
            for values in (("", "GRANTED"), ("repo", "ALLOWED"), ("x" * 201, "GRANTED")):
                with self.subTest(values), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(event, values)
            connection.execute(event, ("repo", "GRANTED"))
            connection.execute(event, ("repo", "REVOKED"))
            for statement in ("UPDATE repository_cloud_events SET actor='b'", "DELETE FROM repository_cloud_events"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)


if __name__ == "__main__":
    unittest.main()
