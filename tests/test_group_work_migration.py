"""Stage 17b.3b (D-041, D-042): migration 055 (schema 55) adds the work sets, their members, the set decisions and the approved commit on dependencies.

A fresh install and an upgrade end with every new table empty and the new column empty; the script is pinned by digest and checked by a structural verifier; an upgrade from a real
schema-54 database keeps every row; the tables enforce their own rules (immutable rows, one set for one request, a decision is APPROVED or REJECTED once per round); the downgrade
helper removes exactly what the schema added.
"""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand.errors import ConfigurationError
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database, reset_verification_cache
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA68_72_OBJECTS
from tests.schema_downgrade import drop_schema55_objects

SCHEMA55_TABLES = {"work_sets", "work_set_members", "change_set_decisions"}
NOW = "2026-10-13T00:00:00+00:00"
SHA = "a" * 40
HEX64 = "b" * 64


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def objects(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}

    def downgrade_to_54(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema55_objects(connection)
            connection.execute("PRAGMA user_version=54")
            connection.commit()
        reset_verification_cache()

    def test_a_fresh_install_has_empty_tables_and_the_script_is_pinned_by_digest(self) -> None:
        Database(self.path).migrate()
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 55)
        script = Path(database_module.__file__).parent / "migrations" / "055_group_work_and_change_sets.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[55])
        step = database_module.MIGRATION_STEPS[55]
        self.assertEqual(("_verify_group_work_shape",), step.verifiers)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table in SCHEMA55_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM dependencies WHERE approved_sha IS NOT NULL").fetchone()[0])

    def test_an_upgrade_from_schema_54_keeps_every_row_and_adds_only_empty_things(self) -> None:
        Database(self.path).migrate()
        self.downgrade_to_54()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertNotIn("approved_sha", {row[1] for row in connection.execute("PRAGMA table_info(dependencies)")}, "a genuine schema-54 file has no such column")
            connection.executescript("""
                INSERT INTO policy_profiles VALUES('default','1.0','1','{}','now');
                INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,network_requirement,
                    credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at)
                  VALUES('example/repo','1.0','github','example','LOCAL_ONLY','origin','/tmp/x','main','private','none','none','default','local','[]','t','t');
                INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,current_attempt,created_at,updated_at)
                  VALUES('T1','example/repo','QUEUED','one',100,'LOW','auto','[]','[]',3,0,'t','t'),('T2','example/repo','QUEUED','two',100,'LOW','auto','[]','[]',3,0,'t','t');
                INSERT INTO dependencies(task_id,depends_on_task_id,accepted_sha) VALUES('T2','T1',NULL);
            """)
            connection.commit()
            before = list(connection.execute("SELECT task_id,depends_on_task_id,accepted_sha FROM dependencies"))
            audit_before = list(connection.execute("SELECT * FROM audit_events"))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(before, list(connection.execute("SELECT task_id,depends_on_task_id,accepted_sha FROM dependencies")))
            self.assertEqual([(None,)], list(connection.execute("SELECT approved_sha FROM dependencies")))
            self.assertEqual(audit_before, list(connection.execute("SELECT * FROM audit_events"))[:len(audit_before)])
            for table in SCHEMA55_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_the_tables_enforce_their_own_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            add_set = "INSERT INTO work_sets(set_id,request_id,group_id,group_created_event,members_json,planner_cloud,created_at,created_by) VALUES(?,?,?,?,?,?,?,?)"
            connection.execute(add_set, ("set-0123456789abcdef", "rq-0123456789abcdef", "example-group", 1, "[]", 0, NOW, "bob"))
            for bad, words in ((("set-0123", "rq-1", "example-group", 1, "[]", 0, NOW, "bob"), "CHECK"),                          # not a set id
                               (("set-fedcba9876543210", "rq-0123456789abcdef", "example-group", 1, "[]", 0, NOW, "bob"), "UNIQUE"),   # one set for one request
                               (("set-fedcba9876543210", "rq-2", "Example Group", 1, "[]", 0, NOW, "bob"), "CHECK"),                 # not a group id
                               (("set-fedcba9876543210", "rq-2", "example-group", 1, "not json", 0, NOW, "bob"), "CHECK"),
                               (("set-fedcba9876543210", "rq-2", "example-group", 1, "[]", 2, NOW, "bob"), "CHECK")):               # planner_cloud is 0 or 1
                with self.subTest(bad), self.assertRaisesRegex(sqlite3.IntegrityError, words):
                    connection.execute(add_set, bad)
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE work_sets SET created_by='someone'")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("DELETE FROM work_sets")
            add_member = "INSERT INTO work_set_members(set_id,repository_id,version,objective_plan_id,base_sha,created_at) VALUES(?,?,?,?,?,?)"
            connection.execute(add_member, ("set-0123456789abcdef", "example/repo", 1, "plan-1", SHA, NOW))
            connection.execute(add_member, ("set-0123456789abcdef", "example/repo", 2, "plan-2", SHA, NOW))                       # a member planned again gets a new version
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(add_member, ("set-0123456789abcdef", "example/repo", 2, "plan-3", SHA, NOW))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(add_member, ("set-0123456789abcdef", "example/other", 1, "plan-4", "not-a-commit", NOW))
            for statement in ("UPDATE work_set_members SET version=9", "DELETE FROM work_set_members"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            add_decision = "INSERT INTO change_set_decisions(set_id,round,decision,set_digest,rollout_mode,actor,reason,occurred_at) VALUES(?,?,?,?,?,?,?,?)"
            connection.execute(add_decision, ("set-0123456789abcdef", 1, "REJECTED", HEX64, "SHADOW", "dana", "again", NOW))
            connection.execute(add_decision, ("set-0123456789abcdef", 1, "APPROVED", HEX64, "SHADOW", "dana", "", NOW))        # approving after rejecting in the same round is its own record
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(add_decision, ("set-0123456789abcdef", 1, "APPROVED", HEX64, "SHADOW", "dana", "", NOW))
            connection.execute(add_decision, ("set-0123456789abcdef", 1, "APPROVED", "c" * 64, "SHADOW", "dana", "", NOW))       # B4: a member planned again is a new state: approved again, same round
            for bad in (("set-0123456789abcdef", 0, "APPROVED", HEX64, "SHADOW", "dana", "", NOW), ("set-0123456789abcdef", 2, "MAYBE", HEX64, "SHADOW", "dana", "", NOW),
                        ("set-0123456789abcdef", 2, "APPROVED", "xyz", "SHADOW", "dana", "", NOW)):
                with self.subTest(bad), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(add_decision, bad)
            for statement in ("UPDATE change_set_decisions SET reason='x'", "DELETE FROM change_set_decisions"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            connection.execute("INSERT INTO policy_profiles VALUES('default','1.0','1','{}','now')")
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                               "network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) "
                               "VALUES('example/repo','1.0','github','example','LOCAL_ONLY','origin','/tmp/x','main','private','none','none','default','local','[]','t','t')")
            for task in ("T8", "T9"):
                connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,"
                                   "current_attempt,created_at,updated_at) VALUES(?,'example/repo','QUEUED','x',1,'LOW','auto','[]','[]',3,0,'t','t')", (task,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("INSERT INTO dependencies(task_id,depends_on_task_id,approved_sha) VALUES('T9','T8','not-a-commit')")
            connection.execute("INSERT INTO dependencies(task_id,depends_on_task_id,approved_sha) VALUES('T9','T8',?)", (SHA,))

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        before = self.objects()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema55_objects(connection)
        after = self.objects()
        self.assertTrue(SCHEMA55_TABLES <= before - after)
        self.assertEqual(set(), {name for name in before - after if name not in SCHEMA68_72_OBJECTS and not name.startswith(("work_set", "change_set_decisions", "enrollment_codes", "api_keys_purpose", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events"))})
        self.assertEqual(set(), after - before)

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        for statement, words in (("DROP INDEX change_set_decisions_set_idx", "indexes are incomplete"),
                                 ("DROP TRIGGER work_sets_immutable_delete", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER change_set_decisions_immutable_update", "immutable triggers are incomplete"),
                                 ("DROP TABLE change_set_decisions", "shape is incomplete")):
            with self.subTest(statement):
                path = Path(self.temp.name) / (hashlib.sha256(statement.encode()).hexdigest()[:8] + ".sqlite3")
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    connection.execute(statement)
                    connection.commit()
                reset_verification_cache()
                with closing(sqlite3.connect(path)) as connection, self.assertRaisesRegex(ConfigurationError, words):
                    Database._verify_group_work_shape(connection)


if __name__ == "__main__":
    unittest.main()
