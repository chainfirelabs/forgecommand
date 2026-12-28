"""Stage 17b.2 (D-027, D-038, D-040): migration 053 (schema 53) adds stored API keys, their versions, the entry attempts, and the key name and version recorded with a job route.

A fresh install and an upgrade end with every new table empty and nothing inferred; the script is pinned by digest and checked by a structural verifier; the downgrade helper removes
exactly what the schema added; route evidence written before the schema keeps its rows; and the tables enforce their own rules (a retired version cannot keep ciphertext).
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
from tests.schema_downgrade import drop_schema53_objects


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SCHEMA53_TABLES = {"api_keys", "api_key_versions", "api_key_entry_attempts"}
HEX64 = "a" * 64
ALEX = "ac-0123456789abcdef"
NOW = "2026-10-12T00:00:00+00:00"


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def tables(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def add_key(self, connection: sqlite3.Connection, name: str = "key-one", source: str = "encrypted") -> None:
        connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,created_at,created_by,updated_at,updated_by) VALUES(?,?,?,?,?,?,?,?)",
                           (name, source, "{}", '["api.example.test"]', NOW, "alex", NOW, "alex"))

    def test_a_fresh_install_has_empty_key_tables_and_the_script_is_pinned_by_digest(self) -> None:
        Database(self.path).migrate()
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 53)
        self.assertTrue(SCHEMA53_TABLES <= self.tables())
        script = Path(database_module.__file__).parent / "migrations" / "053_hosted_apis_and_stored_keys.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[53])
        step = database_module.MIGRATION_STEPS[53]
        self.assertEqual(("_verify_hosted_apis_and_keys_shape",), step.verifiers)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table in SCHEMA53_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
            columns = {row[1] for row in connection.execute("PRAGMA table_info(job_route_evidence)")}
            self.assertTrue({"key_name", "key_version"} <= columns)

    def test_a_schema_52_database_upgrades_keeping_its_route_evidence_and_inferring_no_key(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO job_route_evidence(job,subject_kind,subject_id,repository_id,outcome,connection_id,list_position,cloud_route,list_digest,skipped_json,unavailable_json,recorded_at) "
                               "VALUES('planner','PLAN','plan-1','repo','USED','tool-a',0,1,?, '[]','[]',?)", (HEX64, NOW))
            connection.commit()
            before = list(connection.execute("SELECT job,subject_kind,subject_id,repository_id,outcome,connection_id,list_position,cloud_route,list_digest,skipped_json,unavailable_json,recorded_at "
                                             "FROM job_route_evidence"))
            audit_before = list(connection.execute("SELECT * FROM audit_events"))
            drop_schema53_objects(connection)
            connection.execute("PRAGMA user_version=52")
            connection.commit()
        self.assertFalse(SCHEMA53_TABLES & self.tables())
        with closing(sqlite3.connect(self.path)) as connection:      # a genuine schema-52 file: no key columns on the evidence table
            self.assertNotIn("key_name", {row[1] for row in connection.execute("PRAGMA table_info(job_route_evidence)")})
        Database(self.path).migrate()
        self.assertTrue(SCHEMA53_TABLES <= self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            after = list(connection.execute("SELECT job,subject_kind,subject_id,repository_id,outcome,connection_id,list_position,cloud_route,list_digest,skipped_json,unavailable_json,recorded_at "
                                            "FROM job_route_evidence"))
            self.assertEqual(before, after)
            self.assertEqual([(None, None)], list(connection.execute("SELECT key_name,key_version FROM job_route_evidence")))      # nothing is inferred for old rows
            self.assertEqual(audit_before, list(connection.execute("SELECT * FROM audit_events"))[:len(audit_before)])
            for table in SCHEMA53_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
            drop_schema53_objects(connection)
            after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
        self.assertEqual(set(), after - before)
        later = ("policy_document_versions", "repository_profile_assignments", "repository_group_", "work_set", "change_set_decisions", "enrollment_codes", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events")   # (drop_schema53_objects also takes a newer schema's objects off, like every helper here)
        self.assertEqual(set(), {name for name in before - after if name not in SCHEMA68_72_OBJECTS and not name.startswith(("api_key",) + later)})
        self.assertTrue(SCHEMA53_TABLES <= before - after)

    def test_the_verifier_refuses_a_database_that_lost_an_index_or_a_column(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("DROP INDEX api_key_versions_one_current_idx")
            connection.commit()
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()

    def test_the_tables_enforce_their_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            for name in ("Key", "1key", "key_underscore", "k" * 49, ""):
                with self.subTest(name=name), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    self.add_key(connection, name)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                self.add_key(connection, source="elsewhere")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,expires_on,created_at,created_by,updated_at,updated_by) VALUES('k','encrypted','{}','[\"a.example.test\"]','soon',?,'a',?,'a')", (NOW, NOW))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,refused_version,created_at,created_by,updated_at,updated_by) VALUES('k','encrypted','{}','[\"a.example.test\"]','e1',?,'a',?,'a')", (NOW, NOW))
            self.add_key(connection)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                connection.execute("INSERT INTO api_key_versions(name,version_id,state,created_at,created_by,entered_via) VALUES('missing','e1','CURRENT',?,'a','command-line')", (NOW,))
            version = ("INSERT INTO api_key_versions(name,version_id,state,enc_version,nonce_hex,ciphertext_hex,tag_hex,created_at,created_by,entered_via,presence) "
                       "VALUES('key-one',?,?,?,?,?,?,?,'alex',?,?)")
            sealed = (1, "b" * 32, "cd" * 8, "e" * 64)
            connection.execute(version, ("e1", "CURRENT", *sealed, NOW, "command-line", "workstation"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(version, ("e1", "PENDING", *sealed, NOW, "command-line", "workstation"))          # a version id is used once per key
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(version, ("e2", "CURRENT", *sealed, NOW, "command-line", "workstation"))          # one current version
            connection.execute(version, ("e2", "PENDING", *sealed, NOW, "admin-page", "authenticator-code"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(version, ("e3", "PENDING", *sealed, NOW, "admin-page", "recent-sign-in"))         # one pending version
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("e4", "RETIRED", *sealed, NOW, "command-line", "workstation"))          # a retired version cannot keep ciphertext
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("e5", "DISCARDED", *sealed, NOW, "command-line", "workstation"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("e6", "RETIRED", 1, None, None, None, NOW, "command-line", "workstation"))          # ciphertext columns are all present or all absent
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("e7", "RETIRED", None, None, None, None, NOW, "somewhere", "workstation"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("e8", "RETIRED", None, None, None, None, NOW, "command-line", "magic"))
            connection.execute(version, ("e9", "RETIRED", None, None, None, None, NOW, "source", None))
            connection.execute("UPDATE api_key_versions SET state='RETIRED',ciphertext_hex=NULL,nonce_hex=NULL,tag_hex=NULL,enc_version=NULL WHERE version_id='e2'")      # a wipe is an update
            connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES(?,'Alex','admin','active','t','a','t','a')", (ALEX,))
            connection.execute("INSERT INTO api_key_entry_attempts(account_id,attempted_at,outcome) VALUES(?,?,'ACCEPTED')", (ALEX, NOW))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("INSERT INTO api_key_entry_attempts(account_id,attempted_at,outcome) VALUES(?,?,'MAYBE')", (ALEX, NOW))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                connection.execute("INSERT INTO api_key_entry_attempts(account_id,attempted_at,outcome) VALUES('ac-ffffffffffffffff',?,'REFUSED')", (NOW,))
            evidence = ("INSERT INTO job_route_evidence(job,subject_kind,subject_id,outcome,connection_id,list_position,cloud_route,list_digest,skipped_json,unavailable_json,recorded_at,key_name,key_version) "
                        "VALUES('planner','PLAN','plan-1','USED','hosted-a',0,1,?, '[]','[]',?,?,?)")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(evidence, (HEX64, NOW, "k" * 49, "e1"))
            connection.execute(evidence, (HEX64, NOW, "key-one", "e1"))


if __name__ == "__main__":
    unittest.main()
