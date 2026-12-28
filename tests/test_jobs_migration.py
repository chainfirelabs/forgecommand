"""Stage 17b.1 (D-027, D-038): migration 052 (schema 52) adds the job qualifications of tool connections, the approval advice, the route evidence, and a larger settings document.

A fresh install and an upgrade end with every new table empty and nothing inferred; the script is pinned by digest and checked by a structural verifier; the rebuilt settings table
keeps every version byte for byte and its guards; the downgrade helper removes exactly what the schema added; and the tables enforce their own rules.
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
from tests.schema_downgrade import SCHEMA68_72_OBJECTS
from tests.schema_downgrade import drop_schema52_objects

SCHEMA52_TABLES = {"job_qualifications", "approval_advice", "job_route_evidence"}
HEX64 = "a" * 64
SHA40 = "b" * 40
DOCUMENT = '{"cloud.air_gapped_lock":false,"cloud.connections":"off"}'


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
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 52)
        self.assertTrue(SCHEMA52_TABLES <= self.tables())
        self.assertNotIn("controller_settings_versions_v52", self.tables())
        script = Path(database_module.__file__).parent / "migrations" / "052_jobs_and_fallback_lists.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[52])
        step = database_module.MIGRATION_STEPS[52]
        self.assertEqual(("_verify_jobs_and_fallback_shape",), step.verifiers)
        self.assertEqual(("_snapshot_settings_versions",), step.pre_hooks)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table in SCHEMA52_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM controller_settings_versions").fetchone()[0])      # nothing is inferred: no settings version exists

    def test_a_schema_51_database_upgrades_keeping_every_settings_version(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            for version in (1, 2):
                connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(?,?,?,?,?,?,?)",
                                   (version, DOCUMENT, HEX64, version - 1, "2026-10-10T00:00:00+00:00", "alex", f"change {version}"))
            connection.commit()
            before = list(connection.execute("SELECT * FROM controller_settings_versions ORDER BY version"))
            audit_before = list(connection.execute("SELECT * FROM audit_events"))
            drop_schema52_objects(connection)
            connection.execute("PRAGMA user_version=51")
            connection.commit()
        self.assertFalse(SCHEMA52_TABLES & self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertIn("4096", connection.execute("SELECT sql FROM sqlite_master WHERE name='controller_settings_versions'").fetchone()[0])      # a genuine schema-51 file
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(3,?,?,2,'t','a','big')",
                                   ('{"x":"' + "y" * 5000 + '"}', HEX64))
        Database(self.path).migrate()
        self.assertTrue(SCHEMA52_TABLES <= self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(before, list(connection.execute("SELECT * FROM controller_settings_versions ORDER BY version")))
            self.assertEqual(audit_before, list(connection.execute("SELECT * FROM audit_events"))[:len(audit_before)])
            for table in SCHEMA52_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
            self.assertIn("262144", connection.execute("SELECT sql FROM sqlite_master WHERE name='controller_settings_versions'").fetchone()[0])      # (schema 52 made it 32768; schema 59 raised it)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_the_rebuilt_settings_table_keeps_its_guards(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(1,?,?,0,'t','a','r')", (DOCUMENT, HEX64))
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE controller_settings_versions SET reason='x'")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("DELETE FROM controller_settings_versions")
            for document in ("{", '{"x":"' + "y" * 262_144 + '"}'):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(2,?,?,1,'t','a','r')", (document, HEX64))
            connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(2,?,?,1,'t','a','r')",
                               ('{"x":"' + "y" * 20000 + '"}', HEX64))

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
            drop_schema52_objects(connection)
            after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
        removed = before - after
        self.assertTrue(SCHEMA52_TABLES <= removed)
        self.assertEqual(set(), {name for name in removed if name not in SCHEMA68_72_OBJECTS and not name.startswith(("job_qualifications", "approval_advice", "job_route_evidence", "api_key", "policy_document_versions", "repository_profile_assignments", "repository_group_", "work_set", "change_set_decisions", "enrollment_codes", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events"))})
        self.assertEqual(set(), after - before)       # the rebuilt table has the names it had

    def test_the_downgrade_refuses_a_document_the_old_table_could_not_hold(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(1,?,?,0,'t','a','r')",
                               ('{"x":"' + "y" * 5000 + '"}', HEX64))
            connection.commit()
            with self.assertRaises(AssertionError):
                drop_schema52_objects(connection)

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("DROP TRIGGER approval_advice_immutable_update")
            connection.commit()
        with self.assertRaises(ConfigurationError):
            Database(self.path).migrate()

    def test_the_new_tables_enforce_their_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            qualification = "INSERT INTO job_qualifications(connection_id,job,identity_sha256,identity_json,result,suite_id,suite_version,cases_json,observed_at,expires_at,actor) VALUES(?,?,?,?,?,?,?,?,?,?,?)"
            good = ["tool-a", "planner", HEX64, "{}", "PASS", "forgecommand-quick", "3", "[]", "2026-10-01T00:00:00+00:00", "2026-10-31T00:00:00+00:00", "alex"]
            for index, value in ((1, "sorter"), (2, "short"), (4, "MAYBE"), (9, "2026-09-01T00:00:00+00:00")):
                bad = list(good)
                bad[index] = value
                with self.subTest(table="job_qualifications", index=index), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(qualification, bad)
            connection.execute(qualification, good)
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE job_qualifications SET result='FAIL'")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("DELETE FROM job_qualifications")

            evidence = ("INSERT INTO job_route_evidence(job,subject_kind,subject_id,repository_id,outcome,connection_id,list_position,cloud_route,list_digest,skipped_json,unavailable_json,recorded_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
            used = ["planner", "PLAN", "plan-1", "repo", "USED", "tool-a", 0, 1, HEX64, "[]", "[]", "2026-10-01T00:00:00+00:00"]
            for index, value in ((1, "OTHER"), (4, "MAYBE"), (6, 5), (9, "not json"), (5, None)):
                bad = list(used)
                bad[index] = value
                with self.subTest(table="job_route_evidence", index=index), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(evidence, bad)
            connection.execute(evidence, used)
            connection.execute(evidence, ["planner", "PLAN", "plan-2", None, "NO_ROUTE", None, None, None, HEX64, "[]", "[]", "2026-10-01T00:00:00+00:00"])
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("DELETE FROM job_route_evidence")

    def test_advice_needs_a_real_task_and_attempt_and_names_one_candidate_once(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            insert = ("INSERT INTO approval_advice(task_id,attempt_id,candidate_sha,candidate_digest,risk_class,status,recommendation,reasons_json,risks_json,connection_id,list_position,cloud_route,note,created_at) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                connection.execute(insert, ["task-1", "attempt-1", SHA40, HEX64, "LOW", "ADVICE", "approve", "[]", "[]", "tool-a", 0, 1, None, "2026-10-01T00:00:00+00:00"])
            # the row-shape rules do not depend on the parents: advice needs its route, and "no advice" needs its reason
            connection.execute("PRAGMA foreign_keys=OFF")
            for bad in (["task-1", "attempt-1", SHA40, HEX64, "LOW", "ADVICE", None, "[]", "[]", "tool-a", 0, 1, None, "t"],
                        ["task-1", "attempt-1", SHA40, HEX64, "LOW", "NONE", None, "[]", "[]", None, None, None, None, "t"],
                        ["task-1", "attempt-1", SHA40, HEX64, "LOW", "ADVICE", "ship", "[]", "[]", "tool-a", 0, 1, None, "t"],
                        ["task-1", "attempt-1", "short", HEX64, "LOW", "NONE", None, "[]", "[]", None, None, None, "why", "t"]):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(insert, bad)
            good = ["task-1", "attempt-1", SHA40, HEX64, "LOW", "ADVICE", "approve", "[]", "[]", "tool-a", 0, 1, None, "2026-10-01T00:00:00+00:00"]
            connection.execute(insert, good)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(insert, good)
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE approval_advice SET recommendation='reject'")


if __name__ == "__main__":
    unittest.main()
