"""Stage 17b.3a (D-027, D-028, D-041): migration 054 (schema 54) adds the controller-held policy documents, the profile assignments and the group ledgers, and rebuilds the capacity
activation ledger so a change made in the controller can be recorded with its own source.

A fresh install and an upgrade end with every new table empty and nothing widened; the script is pinned by digest and checked by a structural verifier; the rebuilt ledger keeps every
row and the numbering table exactly as it was; the downgrade helper removes exactly what the schema added; the tables enforce their own rules.  The first start after the upgrade imports
the files as version 1 and changes nothing about what a repository may do.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand.controller import Controller
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database, reset_verification_cache
from forgecommand.errors import ConfigurationError
from forgecommand.policy_store import POLICIES, PolicyStore
from forgecommand.profiles import effective_policy_for
from tests import fast_fixtures
from tests.intent_world import IntentWorld
from tests.schema_downgrade import SCHEMA68_72_OBJECTS
from tests.schema_downgrade import drop_schema54_objects

SCHEMA54_TABLES = {"policy_document_versions", "repository_profile_assignments", "repository_group_events", "repository_group_actions"}
HEX64 = "a" * 64
NOW = "2026-10-12T00:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def tables(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def objects(self) -> set[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}

    def downgrade_to_53(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema54_objects(connection)
            connection.execute("PRAGMA user_version=53")
            connection.commit()
        reset_verification_cache()

    def test_a_fresh_install_has_empty_tables_and_the_script_is_pinned_by_digest(self) -> None:
        Database(self.path).migrate()
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 54)
        self.assertTrue(SCHEMA54_TABLES <= self.tables())
        script = Path(database_module.__file__).parent / "migrations" / "054_groups_policies_and_limits.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[54])
        step = database_module.MIGRATION_STEPS[54]
        self.assertEqual(("_verify_groups_policies_and_limits_shape",), step.verifiers)
        self.assertEqual(("_snapshot_capacity_activations",), step.pre_hooks)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table in SCHEMA54_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)

    def test_an_upgrade_keeps_every_capacity_activation_and_the_numbering_table_exactly_and_infers_nothing(self) -> None:
        Database(self.path).migrate()
        self.downgrade_to_53()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,?,?,?)",
                               (HEX64, "VALID", '{"schema_version":"1.0"}', "builtin-default", "no capacity policy file; built-in default (no pools)", NOW, "controller"))
            connection.execute("INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,?,?,?)",
                               ("b" * 64, "INVALID", None, "file", "capacity policy file is not valid UTF-8 JSON", NOW, "controller"))
            connection.execute("INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,?,?,?)",
                               ("c" * 64, "VALID", '{"schema_version":"1.0","pools":[]}', "file", "capacity policy file validated", NOW, "controller"))
            connection.commit()
            before = list(connection.execute("SELECT * FROM capacity_policy_activations ORDER BY sequence_id"))
            sequence = list(connection.execute("SELECT rowid,name,seq FROM sqlite_sequence ORDER BY rowid"))
            audit_before = list(connection.execute("SELECT * FROM audit_events"))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(before, list(connection.execute("SELECT * FROM capacity_policy_activations ORDER BY sequence_id")))
            self.assertEqual(sequence, list(connection.execute("SELECT rowid,name,seq FROM sqlite_sequence ORDER BY rowid")), "the numbering table is exactly as it was")
            self.assertEqual(audit_before, list(connection.execute("SELECT * FROM audit_events"))[:len(audit_before)])
            for table in SCHEMA54_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            connection.execute("INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,?,?,?)",
                               ("d" * 64, "VALID", '{"schema_version":"1.0"}', "controller", "capacity policy version 2 recorded in the controller", NOW, "alex"))
            self.assertEqual(4, connection.execute("SELECT MAX(sequence_id) FROM capacity_policy_activations").fetchone()[0], "numbering goes on from where it was")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,?,?,?)",
                                   ("e" * 64, "VALID", '{"schema_version":"1.0"}', "elsewhere", "x", NOW, "alex"))
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE capacity_policy_activations SET reason='x'")

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        before = self.objects()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema54_objects(connection)
        after = self.objects()
        self.assertTrue(SCHEMA54_TABLES <= before - after)
        self.assertEqual(set(), {name for name in before - after if name not in SCHEMA68_72_OBJECTS and not name.startswith(("policy_document_versions", "repository_profile_assignments", "repository_group_", "work_set", "change_set_decisions", "enrollment_codes", "api_keys_purpose", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events"))})
        self.assertEqual(set(), after - before, "the rebuilt activation ledger has the names it had")

    def test_the_downgrade_refuses_an_activation_the_old_table_could_not_hold(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO capacity_policy_activations(policy_digest,state,payload_json,source,reason,activated_at,activated_by) VALUES(?,?,?,?,?,?,?)",
                               (HEX64, "VALID", '{"schema_version":"1.0"}', "controller", "x", NOW, "alex"))
            connection.commit()
            with self.assertRaisesRegex(AssertionError, "cannot be downgraded"):
                drop_schema54_objects(connection)

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        for statement, words in (("DROP INDEX repository_group_events_group_idx", "indexes are incomplete"),
                                 ("DROP TRIGGER policy_document_versions_immutable_delete", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER capacity_policy_activations_immutable_update", "immutable triggers are incomplete"),
                                 ("DROP TABLE repository_group_actions", "shape is incomplete")):
            with self.subTest(statement):
                path = Path(self.temp.name) / (hashlib.sha256(statement.encode()).hexdigest()[:8] + ".sqlite3")
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    connection.execute(statement)
                    connection.commit()
                reset_verification_cache()
                with self.assertRaisesRegex(ConfigurationError, words):
                    Database(path).migrate()

    def test_the_tables_enforce_their_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            version = "INSERT INTO policy_document_versions(doc_key,version,document_json,document_digest,based_on,source,changed_at,changed_by,reason) VALUES(?,?,?,?,?,?,?,?,?)"
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("elsewhere", 1, "{}", HEX64, 0, "import", NOW, "a", "r"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("policies", 1, "{}", HEX64, 0, "somewhere", NOW, "a", "r"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("policies", 1, "{", HEX64, 0, "import", NOW, "a", "r"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("policies", 1, "{}", HEX64, 1, "import", NOW, "a", "r"))       # based_on is below the version
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(version, ("policies", 1, "{}", "short", 0, "import", NOW, "a", "r"))
            connection.execute(version, ("policies", 1, "{}", HEX64, 0, "first-start", NOW, "controller", "imported"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(version, ("policies", 1, "{}", HEX64, 0, "import", NOW, "a", "r"))
            connection.execute(version, ("retry", 1, "{}", HEX64, 0, "first-start", NOW, "controller", "imported"))           # (the version counts per document)
            event = "INSERT INTO repository_group_events(group_id,event_type,repository_id,label,occurred_at,actor) VALUES(?,?,?,?,?,?)"
            for bad in (("Bad", "CREATED", None, "x", NOW, "a"), ("g" * 49, "CREATED", None, "x", NOW, "a"), ("example-group", "CREATED", None, None, NOW, "a"),
                        ("example-group", "MEMBER_ADDED", None, None, NOW, "a"), ("example-group", "CREATED", "example/repo", "x", NOW, "a"), ("example-group", "SHARED", None, None, NOW, "a")):
                with self.subTest(bad), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(event, bad)
            connection.execute(event, ("example-group", "CREATED", None, "Example group", NOW, "a"))
            connection.execute(event, ("example-group", "MEMBER_ADDED", "example/repo", None, NOW, "a"))
            action = "INSERT INTO repository_group_actions(group_id,group_created_event,action_type,detail_json,members_json,occurred_at,actor) VALUES(?,1,?,?,?,?,?)"
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(action, ("example-group", "SOMETHING", "{}", "[]", NOW, "a"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(action, ("example-group", "CLOUD_GRANTED", "{", "[]", NOW, "a"))
            connection.execute(action, ("example-group", "CLOUD_GRANTED", "{}", '["example/repo"]', NOW, "a"))
            assignment = "INSERT INTO repository_profile_assignments(repository_id,version,profile,was_profile,based_on,policies_version,via_group,assigned_at,assigned_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?)"
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(assignment, ("example/repo", 1, "example-profile", None, 1, 1, None, NOW, "a", "r"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute(assignment, ("example/repo", 1, "example-profile", None, 0, 1, "Bad Group", NOW, "a", "r"))
            connection.execute(assignment, ("example/repo", 1, "example-profile", None, 0, 1, "example-group", NOW, "a", "r"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(assignment, ("example/repo", 1, "example-profile", None, 0, 1, None, NOW, "a", "r"))
            for table in ("policy_document_versions", "repository_group_events", "repository_group_actions", "repository_profile_assignments"):
                with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(f"DELETE FROM {table}")


class FirstStartAfterTheUpgradeTests(IntentWorld):
    CLOUD_ALLOWED = False

    def test_a_schema_53_database_upgrades_then_imports_the_files_as_version_one_and_widens_nothing(self) -> None:
        digest_before = {name: effective_policy_for(self.controller.policy_body, name).digest for name in self.controller.policy_body["profiles"]}
        activations = [tuple(row) for row in self.db.query("SELECT sequence_id,policy_digest,state,source FROM capacity_policy_activations ORDER BY sequence_id")]
        path = self.db.path
        del self.controller
        with closing(sqlite3.connect(path)) as connection:
            drop_schema54_objects(connection)
            connection.execute("PRAGMA user_version=53")
            connection.execute("DELETE FROM controller_metadata WHERE key IN ('policy_version','retry_policy_version')")
            connection.commit()
        reset_verification_cache()
        upgraded = Controller.from_root(self.root)
        self.assertEqual(CURRENT_SCHEMA_VERSION, upgraded.db.query("PRAGMA user_version")[0][0])
        store = PolicyStore(upgraded.db)
        self.assertEqual({"policies": 1, "retry": 1, "capacity": 1}, store.heads())
        self.assertEqual(json.loads((self.root / "config" / "policies.json").read_text()), store.current(POLICIES).document, "the file, exactly")
        self.assertEqual(digest_before, {name: effective_policy_for(upgraded.policy_body, name).digest for name in upgraded.policy_body["profiles"]},
                         "every profile composes to exactly the policy it did before the upgrade")
        self.assertEqual(activations, [tuple(row) for row in upgraded.db.query("SELECT sequence_id,policy_digest,state,source FROM capacity_policy_activations ORDER BY sequence_id")],
                         "the capacity pools in force are the same document, so nothing was activated again")
        imported = [json.loads(row["details_json"]) for row in upgraded.db.query("SELECT details_json FROM audit_events WHERE event_type='POLICY_VERSION_RECORDED' ORDER BY audit_id")]
        self.assertEqual([("policies", 1, "first-start"), ("retry", 1, "first-start"), ("capacity", 1, "first-start")], [(item["document"], item["version"], item["source"]) for item in imported[-3:]],
                         "the import after the upgrade is audited too (the first three rows are the original install's)")


if __name__ == "__main__":
    unittest.main()
