"""FC-32.1a (D-092), slice A: migration 074 and the authorized hard purge of a deleted work project.

* **The migration** adds `work_project_purges` and recreates the delete refusals of the project's history tables so that they hold unless a purge of that project is in progress; its verifier checks the
  guards exactly, an upgrade from 73 keeps every row, and an older build refuses the file.
* **The triggers:** outside a purge every delete refusal and every update refusal holds (each table); a purge row can be created only for a deleted project past its date; it is finished once.
* **The purge** (through `gc plan` and `gc apply`): disabled by default; a plan lists ids, dates and counts only; applying it removes every row of the project (the two event histories too), keeps the tombstone and the ledger row,
  writes an audit row, and leaves requests, tasks and the audit log alone; a project recovered or changed since the plan is refused.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
import unittest.mock
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand import database as database_module
from forgecommand import retention, work_project_purge
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError, ConfirmationRequired
from tests import fast_fixtures
from tests.schema_downgrade import drop_schema74_objects
from tests.test_work_project_controls import ControlWorld, OTHER, WP
from tests.test_work_project_migration import historical, rows

SCRIPT = Path(database_module.__file__).parent / "migrations" / "074_work_project_purges.sql"
A, B = "pj-aaaaaaaaaaaaaaaa", "pj-bbbbbbbbbbbbbbbb"
LONG_AGO = "2026-01-01T00:00:00+00:00"
NOW = datetime(2026, 10, 27, 12, 0, tzinfo=UTC)
SECRET_NAME, SECRET_TEXT = "Quarterly layoffs plan", "Reduce the Berlin team by half"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def fill(connection: sqlite3.Connection, project: str, *, state: str = "DELETED", deleted_at: str | None = LONG_AGO, name: str = SECRET_NAME, suffix: str = "a", grants: bool = True) -> None:
    """One work project with a row in every table a purge removes (the two event histories included), through a connection that enforces the foreign keys."""
    request, instruction, decision = f"rq-{suffix * 16}", f"in-{suffix * 16}", f"dc-{suffix * 16}"
    connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at,deleted_at) VALUES(?,?,?,'ACTIVE',?,?,NULL)", (project, name, f"owner-{suffix}", LONG_AGO, LONG_AGO))
    connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,?,'owner','x',?)", (project, f"owner-{suffix}", LONG_AGO))
    connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,?,'viewer','x',?)", (project, f"viewer-{suffix}", LONG_AGO))
    connection.execute("INSERT INTO work_project_events(work_project_id,kind,detail_json,actor,intent_id,created_at) VALUES(?,'CREATED','{}','x',NULL,?)", (project, LONG_AGO))
    connection.execute("INSERT INTO work_project_member_events(work_project_id,member_id,kind,role,previous_role,actor,intent_id,created_at) VALUES(?,?,'GRANTED','owner',NULL,'x',NULL,?)", (project, f"owner-{suffix}", LONG_AGO))
    connection.execute("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,'example/repo','LINKED','selected','x',NULL,?)", (project, LONG_AGO))
    connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,'submit')", (request, project, LONG_AGO))
    connection.execute("INSERT INTO work_project_plans(plan_id,request_id,work_project_id,recorded_at) VALUES(?,?,?,?)", (f"plan-{suffix}", request, project, LONG_AGO))
    for seq in (1, 2):
        connection.execute("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES(?,?,?,'operator','person:x',0,?,'{}',?,?)",
                           (project, seq, f"m-{suffix * 15}{seq}", SECRET_TEXT, f"src-{seq}", LONG_AGO))
    connection.execute("INSERT INTO project_instructions(instruction_id,work_project_id,author_id,principal_id,is_local,text,position,created_at) VALUES(?,?,'x','x',0,?,1,?)", (instruction, project, SECRET_TEXT, LONG_AGO))
    connection.execute("INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES(?,'QUEUED',NULL,NULL,'x',?)", (instruction, LONG_AGO))
    connection.execute("INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES(?,'WITHDRAWN','withdrawn',NULL,'x',?)", (instruction, LONG_AGO))
    if grants:      # (FC-32.3: a file an instruction held; a file older than schema 77 has none)
        connection.execute("INSERT INTO project_instruction_documents(instruction_id,document_id,send_anyway) VALUES(?,?,0)", (instruction, f"doc-{suffix * 16}"))
    connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,?,?,'[]',?,1,?)", (decision, project, "directory_access" if grants else "clarification", f"{request}:q", SECRET_TEXT, LONG_AGO))
    connection.execute("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES(?,'PENDING','x',?)", (decision, LONG_AGO))
    if grants:      # (a grant's decision was answered with Allow; an older file has no such decision)
        connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,'ANSWERED','recommended','x',?)", (decision, LONG_AGO))
    else:
        connection.execute("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES(?,'EXPIRED','x',?)", (decision, LONG_AGO))
    if grants:      # (FC-32.2: a grant, with the decision that allowed it; a file older than schema 76 has neither)
        connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at) VALUES(?,?,'/srv/example/data','/srv/example',?,'x',?)", (f"dg-{suffix * 16}", project, decision, LONG_AGO))
    if grants:      # (FC-33.2: the claim on a task name; a file older than schema 78 has none)
        connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES(?,?,?)", (project, "Update the docs", f"T-{suffix}"))
    connection.execute("INSERT INTO work_project_holds(work_project_id,kind,reason,actor,intent_id,created_at) VALUES(?,'HOLD','',?,'i',?)", (project, "x", LONG_AGO))
    if (state, deleted_at) != ("ACTIVE", None):      # (the grant is recorded while the project accepts changes; the project then takes the state the test wants)
        connection.execute("UPDATE work_projects SET state=?,deleted_at=? WHERE work_project_id=?", (state, deleted_at, project))


def open_purge(connection: sqlite3.Connection, project: str, *, due: str = "2026-04-01T00:00:00+00:00", started: str = "2026-10-27T12:00:00+00:00") -> None:
    connection.execute("INSERT INTO work_project_purges(purge_id,work_project_id,due_at,planned_digest,actor,started_at) VALUES(?,?,?,?,?,?)", ("pg-" + hashlib.sha256(project.encode()).hexdigest()[:16], project, due, "d" * 64, "admin", started))


TABLES = [table for table, _where in work_project_purge.TABLES]


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "controller.sqlite3"

    def connect(self) -> sqlite3.Connection:
        Database(self.path).migrate()
        connection = sqlite3.connect(self.path)
        connection.execute("PRAGMA foreign_keys=ON")
        self.addCleanup(connection.close)
        return connection

    def test_the_step_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[74])
        self.assertTrue(MIGRATION_STEPS[74].atomic)
        self.assertEqual(("_verify_work_project_purges_shape",), MIGRATION_STEPS[74].verifiers)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 74;"))

    def test_a_fresh_install_has_the_ledger_and_the_guards_at_version_74(self) -> None:
        connection = self.connect()
        self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
        names = {row[0]: row[1] for row in connection.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'")}
        for name in ("work_project_purges_no_delete", "work_project_purges_finish_once", "work_project_purges_only_when_due", "work_projects_purged_final"):
            self.assertIn(name, names)
        for name in database_module._PURGE_GUARDED_TRIGGERS:
            self.assertIn("work_project_purges", names[name], name)

    def test_the_upgrade_from_73_keeps_every_row_adds_one_empty_table_and_writes_a_backup(self) -> None:
        historical(self.path, 73)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            fill(connection, A, grants=False)
            fill(connection, B, suffix="b", state="ACTIVE", deleted_at=None, name="Docs", grants=False)
            connection.commit()
        before = rows(self.path)
        self.assertNotIn("work_project_purges", before)
        Database(self.path).migrate()
        after = rows(self.path)
        self.assertEqual(before, {name: value for name, value in after.items() if name in before}, "no stored row changes")
        self.assertEqual({"work_project_purges", "project_path_grants", "project_instruction_documents", "task_name_allocations", "folder_bindings", "folder_writes", "folder_write_events", "endpoint_holds", "endpoint_hold_events", "attempt_end_checks", "worker_job_end_identities", "machine_endpoint_baselines", "machine_endpoint_baseline_events", "machine_telemetry_grants", "machine_telemetry_challenges", "user_documents", "user_document_versions", "docs_sync_runs", "tool_gateway_calls", "project_adds", "project_add_plan_reads", "machine_project_bases", "worker_job_input_events", "machine_skills_flags", "machine_folders_flags"}, set(after) - set(before))      # (and the schema-76, schema-77 and schema-78 tables, which follow)
        self.assertEqual([], after["work_project_purges"])
        backup, = self.root.glob("controller.sqlite3.pre-v73-*.sqlite")
        self.assertEqual(before, rows(backup))
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())
            with self.assertRaises(sqlite3.IntegrityError):      # the refusals still hold on the migrated rows
                connection.execute("DELETE FROM project_messages WHERE work_project_id=?", (A,))
            open_purge(connection, A)
            self.assertEqual(2, connection.execute("DELETE FROM project_messages WHERE work_project_id=?", (A,)).rowcount, "and open for the project being purged")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM project_messages WHERE work_project_id=?", (B,))

    def test_the_downgrade_helper_puts_back_exactly_the_schema_73_triggers(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema74_objects(connection)
            connection.execute("PRAGMA user_version=73")
            connection.commit()
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
            self.assertNotIn("work_project_purges", names)
            self.assertEqual([], [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND sql LIKE '%work_project_purges%'")])
        Database(self.path).migrate()      # (and the upgrade from the downgraded file works)
        self.assertIn("work_project_purges", {row[0] for row in sqlite3.connect(self.path).execute("SELECT name FROM sqlite_master")})

    def tampered(self, name: str, old: str, new: str) -> Path:
        path = self.root / (hashlib.sha256((name + old + new).encode()).hexdigest()[:12] + ".sqlite3")
        Database(path).migrate()
        with closing(sqlite3.connect(path)) as connection:
            self.assertIn(old, connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0])
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute("UPDATE sqlite_master SET sql=replace(sql,?,?) WHERE name=?", (old, new, name))
            connection.execute("PRAGMA writable_schema=OFF")
            connection.commit()
        return path

    def test_the_verifier_refuses_a_weakened_guard_table_or_trigger(self) -> None:
        guard = "p.finished_at IS NULL"
        cases = [(name, guard, "1=1") for name in database_module._PURGE_GUARDED_TRIGGERS]
        cases += [(name, "NOT EXISTS (", "EXISTS (") for name in ("work_project_requests_no_delete", "project_instruction_events_no_delete", "decision_events_no_delete", "work_project_members_owner_kept", "work_project_events_no_delete", "work_project_member_events_no_delete")]
        cases += [("project_instruction_events_no_delete", "i.instruction_id=OLD.instruction_id", "i.instruction_id IS NOT NULL"),
                  ("work_project_members_owner_kept", "WHEN OLD.role='owner' AND", "WHEN 1 OR"),
                  ("project_messages_no_delete", "RAISE(ABORT,'immutable ledger row')", "RAISE(IGNORE)"),
                  ("work_project_purges_no_delete", "BEFORE DELETE", "AFTER DELETE"),
                  ("work_project_purges_finish_once", "OLD.finished_at IS NOT NULL OR", "0 OR"),
                  ("work_project_purges_finish_once", "NEW.counts_json IS NULL OR", ""),
                  ("work_project_purges_only_when_due", "datetime(NEW.due_at)<=datetime(NEW.started_at)", "1"),
                  ("work_project_purges_only_when_due", "w.state='DELETED'", "1"),
                  ("work_projects_purged_final", "p.finished_at IS NOT NULL", "1"),
                  ("work_project_purges", "length(planned_digest)=64", "length(planned_digest)>=0"),
                  ("work_project_purges", "CHECK((finished_at IS NULL) = (counts_json IS NULL))", "CHECK(1)")]
        for name, old, new in cases:
            with self.subTest(name=name, old=old):
                with self.assertRaises(ConfigurationError):
                    Database(self.tampered(name, old, new)).connect()

    def test_the_verifier_refuses_the_old_unguarded_refusal_and_a_missing_trigger(self) -> None:
        for statement in ("DROP TRIGGER work_project_purges_only_when_due", "DROP TRIGGER work_projects_purged_final", "DROP TRIGGER project_messages_no_delete",
                          "DROP TRIGGER project_messages_no_delete; CREATE TRIGGER project_messages_no_delete BEFORE DELETE ON project_messages BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END"):
            with self.subTest(statement=statement):
                path = self.root / (hashlib.sha256(statement.encode()).hexdigest()[:12] + ".sqlite3")
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    connection.executescript(statement)
                    connection.commit()
                with self.assertRaises(ConfigurationError):
                    Database(path).connect()

    def test_an_older_build_refuses_schema_74(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 73]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 73):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()


class TriggerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        Database(Path(self.temp.name) / "c.sqlite3").migrate()
        self.connection = sqlite3.connect(Path(self.temp.name) / "c.sqlite3")
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.addCleanup(self.connection.close)
        fill(self.connection, A)
        fill(self.connection, B, suffix="b", name="Docs")
        self.connection.commit()

    def where(self, table: str, project: str) -> str:
        return dict(work_project_purge.TABLES)[table].replace("?", f"'{project}'")

    def test_outside_a_purge_every_delete_refusal_holds_for_every_table(self) -> None:
        for table in TABLES + ["work_projects"]:
            with self.subTest(table=table), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"DELETE FROM {table}")
        with self.assertRaises(sqlite3.IntegrityError):      # the owner's member row
            self.connection.execute("DELETE FROM work_project_members WHERE role='owner'")
        self.assertEqual(1, self.connection.execute("DELETE FROM work_project_members WHERE member_id='viewer-a'").rowcount, "a plain member can always be removed")

    def test_outside_a_purge_every_update_refusal_holds_for_every_table(self) -> None:
        for table, assignment in (("decisions", "prompt='x'"), ("decision_events", "actor='y'"), ("project_instructions", "text='x'"), ("project_instruction_events", "actor='y'"), ("project_messages", "body='x'"),
                                  ("work_project_plans", "plan_id='plan-z'"), ("work_project_requests", "source='backfill'"), ("work_project_repositories", "actor='y'"), ("work_project_holds", "reason='y'"),
                                  ("work_project_events", "actor='y'"), ("work_project_member_events", "actor='y'"), ("work_projects", "owner_id='someone'"), ("work_projects", "work_project_id='pj-cccccccccccccccc'")):
            with self.subTest(table=table):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.connection.execute(f"UPDATE {table} SET {assignment}")
        open_purge(self.connection, A)
        with self.assertRaises(sqlite3.IntegrityError):      # a purge in progress does not relax an update
            self.connection.execute("UPDATE project_messages SET body='x' WHERE work_project_id=?", (A,))

    def test_a_purge_in_progress_opens_only_that_projects_rows_in_only_the_listed_tables(self) -> None:
        open_purge(self.connection, A)
        for table in TABLES:
            with self.subTest(table=table, project="other"), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"DELETE FROM {table} WHERE {self.where(table, B)}")
        for table in ("work_project_purges",):
            with self.subTest(table=table, kept=True), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"DELETE FROM {table}")
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("DELETE FROM work_projects WHERE work_project_id=?", (A,))
        for table in TABLES:
            with self.subTest(table=table, project="purged"):
                self.assertGreaterEqual(self.connection.execute(f"DELETE FROM {table} WHERE {self.where(table, A)}").rowcount, 1)
        self.assertEqual(0, self.connection.execute("SELECT COUNT(*) FROM work_project_members WHERE work_project_id=?", (A,)).fetchone()[0], "the owner row went with the others")
        self.assertEqual(2, self.connection.execute("SELECT COUNT(*) FROM work_project_members WHERE work_project_id=?", (B,)).fetchone()[0])

    def test_the_refusals_close_again_when_the_purge_is_finished(self) -> None:
        open_purge(self.connection, A)
        self.connection.execute("UPDATE work_project_purges SET finished_at=?,counts_json='{}'", ("2026-10-27T12:00:01+00:00",))
        for table in TABLES:
            with self.subTest(table=table), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"DELETE FROM {table} WHERE {self.where(table, A)}")

    def test_a_purge_row_is_made_only_for_a_deleted_project_past_its_date(self) -> None:
        self.connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES('pj-cccccccccccccccc','Live','o','ACTIVE',?,?)", (LONG_AGO, LONG_AGO))
        self.connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at,deleted_at) VALUES('pj-dddddddddddddddd','Fresh','o','DELETED',?,?,?)",
                                (LONG_AGO, LONG_AGO, "2026-10-26T12:00:00+00:00"))
        for label, project, due, started in (("active", "pj-cccccccccccccccc", "2026-04-01T00:00:00+00:00", "2026-10-27T12:00:00+00:00"),
                                             ("not yet due", "pj-dddddddddddddddd", "2027-01-24T12:00:00+00:00", "2026-10-27T12:00:00+00:00"),
                                             ("due_at is not the project's date", A, "2026-02-01T00:00:00+00:00", "2026-10-27T12:00:00+00:00"),
                                             ("started before the date", A, "2026-04-01T00:00:00+00:00", "2026-03-01T00:00:00+00:00"),
                                             ("no such project", "pj-eeeeeeeeeeeeeeee", "2026-04-01T00:00:00+00:00", "2026-10-27T12:00:00+00:00")):
            with self.subTest(label=label), self.assertRaises(sqlite3.IntegrityError):
                open_purge(self.connection, project, due=due, started=started)
        with self.assertRaises(sqlite3.IntegrityError):      # born finished
            self.connection.execute("INSERT INTO work_project_purges(purge_id,work_project_id,due_at,planned_digest,actor,started_at,finished_at,counts_json) VALUES('pg-0123456789abcdef',?,?,?,?,?,?,'{}')",
                                    (A, "2026-04-01T00:00:00+00:00", "d" * 64, "admin", "2026-10-27T12:00:00+00:00", "2026-10-27T12:00:00+00:00"))
        open_purge(self.connection, A)      # (a date in another time zone notation is the same instant)
        with self.assertRaises(sqlite3.IntegrityError):      # one purge for each project
            self.connection.execute("INSERT INTO work_project_purges(purge_id,work_project_id,due_at,planned_digest,actor,started_at) VALUES('pg-0123456789abcdef',?,?,?,?,?)",
                                    (A, "2026-04-01T00:00:00+00:00", "d" * 64, "admin", "2026-10-27T12:00:00+00:00"))

    def test_the_ledger_is_finished_once_and_never_changed_or_deleted(self) -> None:
        open_purge(self.connection, A)
        for assignment in ("actor='x'", "due_at='2026-05-01T00:00:00+00:00'", "planned_digest='" + "e" * 64 + "'", "started_at='2026-10-28T00:00:00+00:00'", "work_project_id='" + B + "'", "purge_id='pg-0000000000000000'",
                           "finished_at='2026-10-27T13:00:00+00:00'", "counts_json='{}'", "finished_at=NULL"):
            with self.subTest(assignment=assignment), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"UPDATE work_project_purges SET {assignment}")
        self.connection.execute("UPDATE work_project_purges SET finished_at='2026-10-27T13:00:00+00:00',counts_json='{\"project_messages\": 2}'")
        for assignment in ("finished_at='2026-10-28T00:00:00+00:00'", "counts_json='{}'"):
            with self.subTest(after=assignment), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"UPDATE work_project_purges SET {assignment}")
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("DELETE FROM work_project_purges")

    def test_a_purged_project_cannot_be_restored(self) -> None:
        open_purge(self.connection, A)
        self.connection.execute("UPDATE work_project_purges SET finished_at='2026-10-27T13:00:00+00:00',counts_json='{}'")
        for assignment in ("state='ACTIVE'", "deleted_at=NULL", "state='ARCHIVED'"):
            with self.subTest(assignment=assignment), self.assertRaises(sqlite3.IntegrityError):
                self.connection.execute(f"UPDATE work_projects SET {assignment} WHERE work_project_id=?", (A,))
        self.connection.execute("UPDATE work_projects SET name='Purged project' WHERE work_project_id=?", (A,))      # (the tombstone's name is the one change)
        self.connection.execute("UPDATE work_projects SET state='ACTIVE' WHERE work_project_id=?", (B,))      # (and another project is unaffected)


class RetentionWorld(ControlWorld):
    """WP was deleted long ago (rows in every table, the secret name and text in them); OTHER is untouched.  The cleanup policy file is the shipped one unless a test enables the class."""

    def setUp(self) -> None:
        super().setUp()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("UPDATE work_projects SET name=?,state='DELETED',deleted_at=? WHERE work_project_id=?", (SECRET_NAME, LONG_AGO, WP))
            self.fill_children(connection, WP, "rq-" + "1" * 16)
            connection.commit()
        self.settings = self.controller.settings
        self.policy_path = self.root / "config" / "retention-policy.json"

    @staticmethod
    def fill_children(connection: sqlite3.Connection, project: str, request: str, suffix: str = "a") -> None:
        """A row in every table a purge removes, for the project and request ControlWorld made (it has its owner row, its request link and nothing else)."""
        connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,'viewer','viewer','x',?)", (project, LONG_AGO))
        connection.execute("INSERT INTO work_project_plans(plan_id,request_id,work_project_id,recorded_at) VALUES(?,?,?,?)", (f"plan-x-{suffix}", request, project, LONG_AGO))
        connection.execute("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,'example/repo','LINKED','selected','x',NULL,?)", (project, LONG_AGO))
        connection.execute("INSERT INTO work_project_holds(work_project_id,kind,reason,actor,intent_id,created_at) VALUES(?,'HOLD','',?,'i',?)", (project, "x", LONG_AGO))
        for seq in (1, 2):
            connection.execute("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES(?,?,?,'operator','person:x',0,?,'{}',?,?)",
                               (project, seq, f"m-{suffix * 15}{seq}", SECRET_TEXT, f"src-{seq}", LONG_AGO))
        instruction, decision = f"in-{suffix * 16}", f"dc-{suffix * 16}"
        connection.execute("INSERT INTO project_instructions(instruction_id,work_project_id,author_id,principal_id,is_local,text,position,created_at) VALUES(?,?,'x','x',0,?,1,?)", (instruction, project, SECRET_TEXT, LONG_AGO))
        connection.execute("INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES(?,'QUEUED',NULL,NULL,'x',?)", (instruction, LONG_AGO))
        connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,'clarification',?,'[]',?,1,?)", (decision, project, f"{request}:q", SECRET_TEXT, LONG_AGO))
        connection.execute("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES(?,'EXPIRED','x',?)", (decision, LONG_AGO))
        connection.execute("INSERT INTO work_project_events(work_project_id,kind,detail_json,actor,intent_id,created_at) VALUES(?,'CREATED','{}','x',NULL,?)", (project, LONG_AGO))
        connection.execute("INSERT INTO work_project_member_events(work_project_id,member_id,kind,role,previous_role,actor,intent_id,created_at) VALUES(?,'viewer','GRANTED','viewer',NULL,'x',NULL,?)", (project, LONG_AGO))

    def enable(self, enabled: bool = True, days: int = 0) -> None:
        policy = json.loads(self.policy_path.read_text())
        policy["classes"]["work_projects"] = {"enabled": enabled, "min_age_days": days}
        self.policy_path.write_text(json.dumps(policy))

    def counts(self, project: str = WP) -> dict[str, int]:
        with self.db.transaction(immediate=False) as connection:
            return work_project_purge.row_counts(connection, project)

    def plan(self, now: datetime | None = None) -> dict:
        return retention.plan_gc(self.settings, now=now or datetime.now(UTC))

    def table_sizes(self) -> dict[str, int]:
        return {table: self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in ("tasks", "attempts", "plan_nodes", "request_plan_links", "objective_plans")}


class DisabledByDefaultTests(RetentionWorld):
    def test_the_shipped_policy_has_the_class_disabled_and_a_plan_lists_nothing_for_it(self) -> None:
        shipped = json.loads((Path(__file__).resolve().parents[1] / "config" / "retention-policy.json").read_text())
        self.assertEqual({"enabled": False, "min_age_days": 0}, shipped["classes"]["work_projects"])
        self.assertEqual({"enabled": False, "min_age_days": 0}, retention.DEFAULT_POLICY["classes"]["work_projects"])
        plan = self.plan()
        self.assertNotIn("work_projects", plan["enabled_classes"])
        self.assertEqual([], [item for item in plan["delete"] if item["class"] == "work_projects"])
        self.assertEqual(0, retention.apply_gc(self.settings, confirm=plan["plan_digest"])["DELETED"])
        self.assertEqual(2, self.counts()["project_messages"], "nothing was purged")

    def test_a_policy_file_from_before_the_class_still_loads_with_it_disabled(self) -> None:
        policy = json.loads(self.policy_path.read_text())
        del policy["classes"]["work_projects"]
        self.policy_path.write_text(json.dumps(policy))
        self.assertEqual({"enabled": False, "min_age_days": 0}, retention.load_policy(self.settings)["classes"]["work_projects"])

    def test_the_class_takes_exactly_enabled_and_min_age_days(self) -> None:
        for bad in ({"enabled": True}, {"enabled": True, "min_age_days": -1}, {"enabled": True, "min_age_days": 1, "extra": 1}, {"enabled": "yes", "min_age_days": 1}):
            with self.subTest(bad=bad):
                policy = json.loads(self.policy_path.read_text())
                policy["classes"]["work_projects"] = bad
                self.policy_path.write_text(json.dumps(policy))
                with self.assertRaises(ConfigurationError):
                    retention.load_policy(self.settings)


class PlanTests(RetentionWorld):
    def setUp(self) -> None:
        super().setUp()
        self.enable()

    def test_a_project_still_inside_its_recovery_period_is_only_counted_among_the_kept(self) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET deleted_at=? WHERE work_project_id=?", ((datetime.now(UTC) - timedelta(days=10)).isoformat(timespec="seconds"), WP))
            connection.commit()
        plan = self.plan()
        self.assertEqual([], plan["delete"])
        self.assertEqual(1, plan["kept_reasons"]["deleted work project still inside its recovery period"])
        self.assertEqual(0, retention.apply_gc(self.settings, confirm=plan["plan_digest"])["DELETED"])

    def test_min_age_days_are_further_days_to_wait_after_the_purge_date(self) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET deleted_at=? WHERE work_project_id=?", ((datetime.now(UTC) - timedelta(days=92)).isoformat(timespec="seconds"), WP))      # (past the date by two days)
            connection.commit()
        self.enable(days=1)
        self.assertEqual(1, len([entry for entry in self.plan()["delete"] if entry["class"] == "work_projects"]))
        self.enable(days=0)
        self.assertEqual(1, len([entry for entry in self.plan()["delete"] if entry["class"] == "work_projects"]), "0 extra days: as soon as the date has passed")
        self.enable(days=5)
        plan = self.plan()
        self.assertEqual([], [entry for entry in plan["delete"] if entry["class"] == "work_projects"])
        self.assertEqual(1, plan["kept_reasons"]["deleted work project still inside its recovery period"])
        item, = [entry for entry in self.plan(datetime.now(UTC) + timedelta(days=5))["delete"] if entry["class"] == "work_projects"]
        with self.assertRaisesRegex(work_project_purge.PurgeRefused, "not past its recovery date"):      # and the purge re-proves it
            work_project_purge.purge(Database(self.settings.database), WP, expected_identity=item["purge_identity"], plan_digest="d" * 64, actor="admin", now=datetime.now(UTC), grace_days=5)

    def test_the_plan_lists_the_project_by_id_date_and_counts_and_never_by_name_or_text(self) -> None:
        plan = self.plan()
        item, = [entry for entry in plan["delete"] if entry["class"] == "work_projects"]
        self.assertEqual(WP, item["subject"])
        self.assertEqual("2026-04-01T00:00:00+00:00", item["purge_on"])
        self.assertEqual({"task_name_allocations": 0, "project_path_grants": 0, "decision_events": 1, "decisions": 1, "project_instruction_documents": 0, "project_instruction_events": 1, "project_instructions": 1, "project_messages": 2, "work_project_plans": 1, "work_project_requests": 1,
                          "work_project_repositories": 1, "work_project_holds": 1, "work_project_events": 1, "work_project_member_events": 1, "work_project_members": 2}, item["rows"])
        dumped = json.dumps(plan)
        for secret in (SECRET_NAME, SECRET_TEXT, "alice", "example/repo"):
            self.assertNotIn(secret, dumped)
        self.assertEqual([f"forgecommand gc apply --confirm {plan['plan_digest']}"], plan["next"])
        self.assertNotIn(OTHER, dumped, "a project that was not deleted is not in the plan")

    def test_the_plan_digest_moves_when_the_project_changes(self) -> None:
        first = self.plan()["plan_digest"]
        self.assertEqual(first, self.plan()["plan_digest"])
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES(?,3,'m-aaaaaaaaaaaaaaa3','controller','controller',0,'x','{}','src-3',?)", (WP, LONG_AGO))
            connection.commit()
        self.assertNotEqual(first, self.plan()["plan_digest"])


class PurgeTests(RetentionWorld):
    def setUp(self) -> None:
        super().setUp()
        self.enable()

    def apply(self) -> dict:
        plan = self.plan()
        return retention.apply_gc(self.settings, confirm=plan["plan_digest"], actor="the-administrator")

    def test_a_wrong_digest_purges_nothing(self) -> None:
        with self.assertRaises(ConfirmationRequired):
            retention.apply_gc(self.settings, confirm="0" * 64)
        self.assertEqual(2, self.counts()["project_messages"])

    def test_the_purge_removes_the_rows_keeps_the_tombstone_and_the_history_and_writes_a_ledger_and_an_audit_row(self) -> None:
        before = self.counts()
        sizes = self.table_sizes()
        audit_before = self.db.query("SELECT COUNT(*) FROM audit_events")[0][0]
        other_before = self.counts(OTHER)
        result = self.apply()
        self.assertEqual({"DELETED": 1, "FAILED": 0}, {key: result[key] for key in ("DELETED", "FAILED")})
        self.assertEqual({table: 0 for table in TABLES}, self.counts())
        tombstone, = self.db.query("SELECT * FROM work_projects WHERE work_project_id=?", (WP,))
        self.assertEqual(("Purged project", "DELETED", LONG_AGO), (tombstone["name"], tombstone["state"], tombstone["deleted_at"]))
        self.assertEqual("alice", tombstone["owner_id"])
        # no row of the project remains in any work-project table but the tombstone and the ledger row (every table that names a project, or a row of one that does)
        tables = [row[0] for row in self.db.query("SELECT name FROM sqlite_master WHERE type='table' AND (name LIKE 'work_project%' OR name LIKE 'project_%' OR name IN ('decisions','decision_events')) ORDER BY name")]
        for table in tables:
            if table in ("work_projects", "work_project_purges", "project_projector_cursors"):
                continue
            columns = [row[1] for row in self.db.query(f"PRAGMA table_info({table})")]
            if "work_project_id" in columns:
                self.assertEqual(0, self.db.query(f"SELECT COUNT(*) FROM {table} WHERE work_project_id=?", (WP,))[0][0], table)
        self.assertEqual((0, 0), tuple(self.db.query(f"SELECT COUNT(*) FROM {t} WHERE {w.replace('?', repr(WP))}")[0][0] for t, w in work_project_purge.TABLES[:2]))
        self.assertGreaterEqual(len(tables), 14)
        purge, = self.db.query("SELECT * FROM work_project_purges")
        self.assertEqual((WP, "2026-04-01T00:00:00+00:00", "the-administrator"), (purge["work_project_id"], purge["due_at"], purge["actor"]))
        self.assertTrue(purge["finished_at"])
        self.assertEqual(64, len(purge["planned_digest"]))
        self.assertEqual(before, json.loads(purge["counts_json"]))
        audit, = self.db.query("SELECT actor,reason,details_json FROM audit_events WHERE event_type='WORK_PROJECT_PURGED'")
        self.assertEqual("the-administrator", audit["actor"])
        for secret in (SECRET_NAME, SECRET_TEXT):
            self.assertNotIn(secret, audit["details_json"] + audit["reason"])
        self.assertEqual({"work_project_id": WP, "purge_id": purge["purge_id"], "plan_digest": purge["planned_digest"], "due_at": purge["due_at"], "removed": before, "documents": 0}, json.loads(audit["details_json"]))
        self.assertEqual(audit_before + 1, self.db.query("SELECT COUNT(*) FROM audit_events")[0][0], "one audit row, and no audit row was removed")
        self.assertEqual(sizes, self.table_sizes(), "tasks, attempts and plans are not touched")
        self.assertEqual(other_before, self.counts(OTHER), "another project is not touched")

    def test_a_purged_project_is_gone_from_every_read_and_cannot_be_recovered_or_relinked(self) -> None:
        self.apply()
        self.assertEqual([], [item for item in self.service.work_projects.list_for(self.service.viewer(self.person), state="deleted")["work_projects"]], "its tombstone is not listed")
        outcome = self.control("work_project.recover", WP, {})
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("permanently deleted", outcome["error"]["message"])
        self.assertEqual("DELETED", self.db.query("SELECT state FROM work_projects WHERE work_project_id=?", (WP,))[0][0])
        # the projector and the linker do not write to it again, even from the beginning (the events it would read are gone too, and appending to a purged thread is refused)
        self.service.project_projector.run_once()
        self.assertEqual(0, self.counts()["project_messages"])
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("DELETE FROM project_projector_cursors")
            connection.commit()
        self.service.project_projector.run_once()
        self.assertEqual(({k: 0 for k in self.counts()}), self.counts(), "a rebuild from the first row recreates nothing")
        from forgecommand import project_messages as pm
        with self.db.transaction() as connection:
            self.assertIsNone(pm.append(connection, WP, "controller", "controller", "A line", "rebuild:1", refs={}))
        self.assertEqual(0, self.counts()["work_project_requests"])
        record = {"request_id": "rq-" + "a" * 16, "work_project_id": WP, "principal_id": "alice", "text": SECRET_TEXT, "created_at": LONG_AGO}
        self.assertIsNone(self.service.work_projects.link_existing_request(record))
        self.assertEqual(0, self.counts()["work_project_requests"])

    def test_a_second_apply_does_nothing(self) -> None:
        self.apply()
        again = self.plan()
        self.assertEqual([], [item for item in again["delete"] if item["class"] == "work_projects"])
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM work_project_purges")))

    def test_a_project_recovered_since_the_plan_is_refused_and_nothing_is_removed(self) -> None:
        plan = self.plan()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='ACTIVE',deleted_at=NULL WHERE work_project_id=?", (WP,))
            connection.commit()
        with self.assertRaises(ConfirmationRequired):      # the plan itself changed
            retention.apply_gc(self.settings, confirm=plan["plan_digest"])
        item, = [entry for entry in plan["delete"] if entry["class"] == "work_projects"]
        with self.assertRaisesRegex(work_project_purge.PurgeRefused, "not deleted any more"):      # and the purge re-proves it on its own
            work_project_purge.purge(Database(self.settings.database), WP, expected_identity=item["purge_identity"], plan_digest=plan["plan_digest"], actor="admin", now=datetime.now(UTC))
        self.assertEqual(2, self.counts()["project_messages"])
        self.assertEqual([], self.db.query("SELECT 1 FROM work_project_purges"))

    def test_a_project_changed_since_the_plan_is_refused(self) -> None:
        plan = self.plan()
        item, = [entry for entry in plan["delete"] if entry["class"] == "work_projects"]
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES(?,3,'m-aaaaaaaaaaaaaaa3','controller','controller',0,'x','{}','src-3',?)", (WP, LONG_AGO))
            connection.commit()
        with self.assertRaisesRegex(work_project_purge.PurgeRefused, "changed since the plan"):
            work_project_purge.purge(Database(self.settings.database), WP, expected_identity=item["purge_identity"], plan_digest=plan["plan_digest"], actor="admin", now=datetime.now(UTC))
        self.assertEqual(3, self.counts()["project_messages"])

    def test_a_project_not_past_its_date_is_refused_by_the_purge_itself(self) -> None:
        item, = [entry for entry in self.plan()["delete"] if entry["class"] == "work_projects"]
        with self.assertRaisesRegex(work_project_purge.PurgeRefused, "not past its recovery date"):
            work_project_purge.purge(Database(self.settings.database), WP, expected_identity=item["purge_identity"], plan_digest="d" * 64, actor="admin", now=datetime(2026, 3, 1, tzinfo=UTC))
        self.assertEqual(2, self.counts()["project_messages"])

    def test_a_failure_inside_the_purge_leaves_the_project_exactly_as_it_was(self) -> None:
        before = self.counts()
        with unittest.mock.patch.object(Database, "audit", side_effect=RuntimeError("the audit write failed")):
            with self.assertRaises(RuntimeError):
                work_project_purge.purge(Database(self.settings.database), WP, expected_identity=[e for e in self.plan()["delete"] if e["class"] == "work_projects"][0]["purge_identity"],
                                         plan_digest="d" * 64, actor="admin", now=datetime.now(UTC))
        self.assertEqual(before, self.counts())
        self.assertEqual(([], SECRET_NAME), ([], self.db.query("SELECT name FROM work_projects WHERE work_project_id=?", (WP,))[0][0]))
        self.assertEqual([], self.db.query("SELECT 1 FROM work_project_purges"), "the ledger row went with the transaction")

    def test_a_failed_purge_is_audited_and_the_plan_is_not_stopped_for_other_projects(self) -> None:
        with patch_purge_to_fail():
            result = self.apply()
        self.assertEqual({"DELETED": 0, "FAILED": 1}, {key: result[key] for key in ("DELETED", "FAILED")})
        failed, = self.db.query("SELECT details_json FROM audit_events WHERE event_type='GC_WORK_PROJECT'")
        self.assertEqual("FAILED", json.loads(failed["details_json"])["outcome"])
        self.assertEqual(2, self.counts()["project_messages"])


class TesterPurgeProbeTests(RetentionWorld):
    """Tester probes (FC-32.1a verification pass): the audit trail of the project before the purge survives it, the foreign keys stay clean, a project deleted again since the plan is refused,
    and the purge date is exactly deleted_at plus retention_days."""

    def setUp(self) -> None:
        super().setUp()
        self.enable()

    def apply(self) -> dict:
        return retention.apply_gc(self.settings, confirm=self.plan()["plan_digest"], actor="the-administrator")

    def test_audit_rows_written_before_the_purge_remain_and_only_one_row_is_added(self) -> None:
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="alice", event_type="WORK_PROJECT_DELETED", reason="a person deleted the work project", controller_version="test", policy_version="retention",
                          details={"work_project_id": WP, "from": "ENDED", "to": "DELETED"}, correlation={"outcome_class": "SUCCEEDED"})
        before = self.db.query("SELECT COUNT(*) FROM audit_events")[0][0]
        self.apply()
        self.assertEqual(before + 1, self.db.query("SELECT COUNT(*) FROM audit_events")[0][0])
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type='WORK_PROJECT_DELETED' AND details_json LIKE ?", (f"%{WP}%",))[0][0])

    def test_the_purge_adds_no_foreign_key_violation(self) -> None:
        """(The fixture's objective plans were written with foreign keys off, so their violations are there before the purge too; the purge must add none.)"""
        def violations() -> list:
            with closing(sqlite3.connect(self.db.path)) as connection:
                return connection.execute("PRAGMA foreign_key_check").fetchall()
        before = violations()
        self.apply()
        after = violations()
        self.assertEqual(before, after)
        self.assertEqual([], [row for row in after if row[0] in TABLES or row[2] in TABLES])
        with closing(sqlite3.connect(self.db.path)) as connection:
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_a_project_deleted_again_since_the_plan_is_refused_and_nothing_is_removed(self) -> None:
        plan = self.plan()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET deleted_at='2026-01-15T00:00:00+00:00' WHERE work_project_id=?", (WP,))      # (deleted again later; still past its date)
            connection.commit()
        with self.assertRaises(ConfirmationRequired):
            retention.apply_gc(self.settings, confirm=plan["plan_digest"], actor="the-administrator")
        self.assertEqual(2, self.counts()["project_messages"])
        self.assertEqual([], self.db.query("SELECT 1 FROM work_project_purges"))

    def test_the_purge_date_is_exactly_deleted_at_plus_retention_days(self) -> None:
        due = datetime(2026, 4, 1, 0, 0, 0, tzinfo=UTC)      # LONG_AGO (2026-01-01) plus 90 days
        with self.db.transaction(immediate=False) as connection:
            before = work_project_purge.candidates(connection, due - timedelta(seconds=1))
            at = work_project_purge.candidates(connection, due)
        self.assertEqual("2026-04-01T00:00:00+00:00", at[0]["purge_on"])
        self.assertEqual((False, True), ([item["due"] for item in before if item["work_project_id"] == WP][0], [item["due"] for item in at if item["work_project_id"] == WP][0]))
        with self.assertRaisesRegex(work_project_purge.PurgeRefused, "not past its recovery date"):
            work_project_purge.purge(Database(self.settings.database), WP, expected_identity="x" * 64, plan_digest="d" * 64, actor="admin", now=due - timedelta(seconds=1))
        self.assertEqual(2, self.counts()["project_messages"], "one second early purges nothing")


def patch_purge_to_fail():
    return unittest.mock.patch.object(work_project_purge, "purge", side_effect=work_project_purge.PurgeRefused("The project changed since the plan was made, so it was kept. Run the plan again."))


if __name__ == "__main__":
    unittest.main()
