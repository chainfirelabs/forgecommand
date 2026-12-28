"""Stage 17c (D-036): migration 050 (schema 50) adds request documents, directions and the plan-to-request links.

A fresh install and an upgrade both end with the same empty tables; the script is pinned by digest and checked by a structural verifier; the downgrade helper removes exactly
what the schema added; and the tables enforce their own rules (a document is attached once and never moved, only an unattached upload may be deleted, a direction is decided once).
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
from tests.schema_downgrade import drop_schema50_objects


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SCHEMA50_TABLES = {"request_documents", "request_directions", "request_plan_links"}
HEX64 = "a" * 64
DOC = "doc-0123456789abcdef"
DOC2 = "doc-fedcba9876543210"
RQ = "rq-0123456789abcdef"
DIR = "dir-0123456789abcdef"
INSERT_DOC = ("INSERT INTO request_documents(document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary) "
              "VALUES(?,?,?,?,?,'alex-phone','2026-10-11T00:00:00+00:00',?,?)")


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
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 50)
        self.assertTrue(SCHEMA50_TABLES <= self.tables())
        script = Path(database_module.__file__).parent / "migrations" / "050_request_documents_and_directions.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[50])
        step = database_module.MIGRATION_STEPS[50]
        self.assertEqual(("_verify_request_documents_shape",), step.verifiers)
        self.assertTrue(step.atomic)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table in SCHEMA50_TABLES:
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])

    def test_a_schema_49_database_upgrades_keeping_every_row_and_nothing_is_inferred(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES('ac-0123456789abcdef','Alex','admin','active','t','a','t','a')")
            connection.commit()
            before = {table: list(connection.execute(f"SELECT * FROM {table}")) for table in ("accounts", "audit_events", "controller_metadata")}
            self.assertTrue(before["accounts"])
            drop_schema50_objects(connection)
            connection.execute("PRAGMA user_version=49")
            connection.commit()
        self.assertFalse(SCHEMA50_TABLES & self.tables())
        Database(self.path).migrate()
        self.assertTrue(SCHEMA50_TABLES <= self.tables())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            for table, rows in before.items():
                self.assertEqual(rows, list(connection.execute(f"SELECT * FROM {table}"))[:len(rows)], table)
            for table in SCHEMA50_TABLES:                       # no document, direction or link is invented for work that already exists
                self.assertEqual(0, connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], table)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_a_fresh_install_and_an_upgrade_have_the_same_shape(self) -> None:
        Database(self.path).migrate()
        other = Path(self.temp.name) / "upgraded.sqlite3"
        Database(other).migrate()
        with closing(sqlite3.connect(other)) as connection:
            drop_schema50_objects(connection)
            connection.execute("PRAGMA user_version=49")
            connection.commit()
        Database(other).migrate()

        def shape(path: Path) -> list[tuple]:
            with closing(sqlite3.connect(path)) as connection:
                return list(connection.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name LIKE 'request_%' ORDER BY type,name"))
        self.assertEqual(shape(self.path), shape(other))
        self.assertGreaterEqual(len(shape(self.path)), 11)      # three tables, four indexes, six triggers (SQLite adds an automatic index for the unique pair)

    def test_the_downgrade_helper_removes_exactly_what_the_schema_added(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
            drop_schema50_objects(connection)
            after = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
        removed = before - after
        self.assertTrue(SCHEMA50_TABLES <= removed)
        self.assertEqual(set(), {name for name in removed if name not in SCHEMA68_72_OBJECTS and not name.startswith(("api_key", "policy_document_versions", "repository_profile_assignments", "repository_group_", "work_set", "change_set_decisions", "enrollment_codes", "cluster_", "pod_job_tokens", "ssh_", "declared_services", "service_restarts", "machine_commands", "machine_identit", "machine_certificates", "worker_job", "recovered_work", "activity_", "skill_lint_verdicts", "mcp_probe_results", "plan_template", "external_job", "ui_layouts", "task_hold_events", "skill_fixture_runs", "task_assessment_steps", "assessment_run_events", "oidc_", "job_", "approval_advice", "request_documents", "request_directions", "request_plan_links"))})
        self.assertIn("request_documents_request_idx", removed)

    def test_the_verifier_refuses_a_database_that_lost_a_guard(self) -> None:
        Database(self.path).migrate()
        for statement, words in (("DROP TRIGGER request_documents_no_delete_attached", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER request_documents_immutable_fields", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER request_directions_immutable_fields", "immutable triggers are incomplete"),
                                 ("DROP TRIGGER request_plan_links_immutable_delete", "immutable triggers are incomplete"),
                                 ("DROP INDEX request_documents_request_idx", "indexes are incomplete"),
                                 ("DROP TABLE request_directions", "shape is incomplete")):
            with self.subTest(statement), closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("PRAGMA foreign_keys=OFF")
                connection.execute("BEGIN")
                connection.execute(statement)
                with self.assertRaisesRegex(ConfigurationError, words):
                    Database._verify_request_documents_shape(connection)
                connection.execute("ROLLBACK")
        with closing(sqlite3.connect(self.path)) as connection:   # nothing above was committed
            Database._verify_request_documents_shape(connection)

    def test_the_verifier_refuses_a_trigger_whose_body_was_changed(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute("BEGIN")
            connection.execute("DROP TRIGGER request_documents_immutable_fields")
            connection.execute("CREATE TRIGGER request_documents_immutable_fields BEFORE UPDATE ON request_documents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
            with self.assertRaisesRegex(ConfigurationError, "immutable trigger body is not exact"):
                Database._verify_request_documents_shape(connection)
            connection.execute("ROLLBACK")

    def test_documents_enforce_their_own_rules(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            for values in ((DOC[:-1], HEX64, "plan.md", "text/markdown", 10, "clean", "ok"), (DOC, "nothex", "plan.md", "text/markdown", 10, "clean", "ok"),
                           (DOC, HEX64, "", "text/markdown", 10, "clean", "ok"), (DOC, HEX64, "plan.md", "text/html", 10, "clean", "ok"),
                           (DOC, HEX64, "plan.md", "text/markdown", 0, "clean", "ok"), (DOC, HEX64, "plan.md", "text/markdown", 10485761, "clean", "ok"),
                           (DOC, HEX64, "plan.md", "text/markdown", 10, "maybe", "ok"), (DOC, HEX64, "plan.md", "text/markdown", 10, "clean", "x" * 1001)):
                with self.subTest(values), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(INSERT_DOC, values)
            connection.execute(INSERT_DOC, (DOC, HEX64, "plan.md", "text/markdown", 10, "findings", "1 possible secret found"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE|PRIMARY"):
                connection.execute(INSERT_DOC, (DOC, HEX64, "plan.md", "text/markdown", 10, "clean", "ok"))
            # attached once, as a whole: a request needs its time and person, "send anyway" only means something for a finding
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE request_documents SET request_id=? WHERE document_id=?", (RQ, DOC))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE request_documents SET request_id=?,attached_at='t',attached_by='alex-phone',sent_anyway=2 WHERE document_id=?", (RQ[:-1], DOC))
            connection.execute("UPDATE request_documents SET request_id=?,attached_at='t',attached_by='alex-phone',sent_anyway=1 WHERE document_id=?", (RQ, DOC))
            connection.execute(INSERT_DOC, (DOC2, HEX64, "notes.txt", "text/plain", 10, "clean", "ok"))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE request_documents SET request_id=?,attached_at='t',attached_by='alex-phone',sent_anyway=1 WHERE document_id=?", (RQ, DOC2))   # no finding to send anyway
            for statement in (f"UPDATE request_documents SET request_id='rq-ffffffffffffffff' WHERE document_id='{DOC}'",     # never moved to another request
                              f"UPDATE request_documents SET digest='{'b' * 64}' WHERE document_id='{DOC}'",
                              f"UPDATE request_documents SET name='other.md' WHERE document_id='{DOC}'",
                              f"UPDATE request_documents SET uploader='someone-else' WHERE document_id='{DOC}'",
                              f"UPDATE request_documents SET scan_status='clean' WHERE document_id='{DOC}'",
                              f"UPDATE request_documents SET size_bytes=11 WHERE document_id='{DOC}'",
                              f"UPDATE request_documents SET sent_anyway=0 WHERE document_id='{DOC}'",
                              f"DELETE FROM request_documents WHERE document_id='{DOC}'"):                                    # an attached document is never deleted
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            connection.execute("UPDATE request_documents SET removed_at='t2',removed_reason='the request was removed' WHERE document_id=?", (DOC,))
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE request_documents SET removed_reason='something else' WHERE document_id=?", (DOC,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE request_documents SET removed_at='t3' WHERE document_id=?", (DOC2,))                # a removal needs its reason
            connection.execute("DELETE FROM request_documents WHERE document_id=?", (DOC2,))                                  # an unattached upload may be deleted (the 24-hour sweep)

    def test_directions_are_decided_once_and_never_edited_or_deleted(self) -> None:
        Database(self.path).migrate()
        insert = "INSERT INTO request_directions(direction_id,request_id,sequence,principal_id,note,interrupt_requested,created_at) VALUES(?,?,?,'alex-phone',?,?,'t')"
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            for values in ((DIR[:-1], RQ, 1, "note", 0), (DIR, "rq-nothex", 1, "note", 0), (DIR, RQ, 0, "note", 0), (DIR, RQ, 1, "", 0), (DIR, RQ, 1, "x" * 20001, 0), (DIR, RQ, 1, "note", 2)):
                with self.subTest(values), self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    connection.execute(insert, values)
            connection.execute(insert, (DIR, RQ, 1, "x" * 20000, 1))                                      # the longest direction allowed
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(insert, ("dir-1111111111111111", RQ, 1, "note", 0))                    # one sequence number per request
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE request_directions SET decision='next_step'")                  # a decision needs who decided it, why and when
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE request_directions SET decision='stop',decided_by='planner',reason='r',decided_at='t'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE request_directions SET decision='replan',decided_by='robot',reason='r',decided_at='t'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("UPDATE request_directions SET decision='replan',decided_by='planner',reason='%s',decided_at='t'" % ("r" * 501))
            connection.execute("UPDATE request_directions SET decision='replan',decided_by='planner',reason='the plan changes',decided_at='t'")
            for statement in ("UPDATE request_directions SET note='different'", "UPDATE request_directions SET decision='next_step'", "UPDATE request_directions SET reason='other'",
                              "UPDATE request_directions SET request_id='rq-ffffffffffffffff'", "UPDATE request_directions SET interrupt_requested=0", "DELETE FROM request_directions"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)

    def test_plan_links_are_written_once(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                connection.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES('plan-1','rq-short','t')")
            connection.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES('plan-1',?,'t')", (RQ,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE|PRIMARY"):
                connection.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES('plan-1',?,'t')", (RQ,))
            for statement in ("UPDATE request_plan_links SET request_id='rq-ffffffffffffffff'", "DELETE FROM request_plan_links"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)


if __name__ == "__main__":
    unittest.main()
