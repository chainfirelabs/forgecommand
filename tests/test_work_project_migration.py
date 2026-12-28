"""Schemas 71 and 72 (FC-30, D-085): the work-project tables, and the instruction, decision and preference tables.

A fresh install and an upgrade from 70 end with the same shape; the upgrade touches no existing row and adds only empty tables after a verified backup; the downgrade helper removes exactly the new
objects; the shape verifier refuses a file whose columns, CHECKs, foreign keys, indexes or triggers were weakened; the immutability triggers and CHECKs hold; and an older build refuses the newer file.
"""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA71_72_OBJECTS, SCHEMA71_72_TABLES, SCHEMA71_TABLES, SCHEMA72_TABLES, SCHEMA73_TABLES, SCHEMA74_TABLES, SCHEMA76_TABLES, SCHEMA77_TABLES, SCHEMA78_TABLES, SCHEMA79_TABLES, SCHEMA80_TABLES, SCHEMA81_TABLES, SCHEMA83_TABLES, SCHEMA84_TABLES, SCHEMA85_TABLES, SCHEMA88_TABLES, SCHEMA92_TABLES, SCHEMA78_NEW_KEYS, SCHEMA74_TRIGGER_KEYS, SCHEMA75_CHANGED_KEYS, drop_schema71_objects, drop_schema72_objects
from tests.test_schema_upgrade_equivalence import _migrate_to as _scripts_to, _snapshot

SCRIPT = Path(database_module.__file__).parent / "migrations" / "071_work_projects.sql"
WP, WP2 = "pj-0123456789abcdef", "pj-fedcba9876543210"
NOW = "2026-10-26T00:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def historical(path: Path, version: int) -> None:
    with unittest.mock.patch.object(Database, "_migrate_unlocked", fast_fixtures._REAL_MIGRATE_UNLOCKED):
        _scripts_to(path, version)


def rows(path: Path) -> dict[str, list]:
    with closing(sqlite3.connect(path)) as connection:
        names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        # (schema 75 gave work_projects three empty columns; a comparison of the rows an older schema held leaves them out)
        return {name: connection.execute("SELECT %s FROM %s" % (",".join(column[1] for column in connection.execute(f"PRAGMA table_info({name})").fetchall()
                                                                       if not (name == "work_projects" and column[1].startswith("subject_"))), name)).fetchall() for name in names}


def project(connection: sqlite3.Connection, work_project_id: str = WP, owner: str = "alice") -> None:
    connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,'ACTIVE',?,?)", (work_project_id, "Docs", owner, NOW, NOW))
    connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,?,'owner','alice',?)", (work_project_id, owner, NOW))


class WorkProjectMigrationTests(unittest.TestCase):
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
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[71])
        self.assertTrue(MIGRATION_STEPS[71].atomic)
        self.assertEqual(("_verify_work_projects_shape",), MIGRATION_STEPS[71].verifiers)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 71;"))

    def test_a_fresh_install_has_the_tables_at_version_72(self) -> None:
        historical(self.path, 70)
        with closing(sqlite3.connect(self.path)) as connection:
            older = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
        self.assertTrue(set(SCHEMA71_72_TABLES) <= names)
        self.assertEqual(set(SCHEMA71_72_OBJECTS), {name for name in names - older if not name.startswith("sqlite_autoindex_")}, "the downgrade helper lists exactly what schema 71 added")

    def test_the_upgrade_from_70_keeps_every_row_adds_only_empty_tables_and_writes_a_backup(self) -> None:
        historical(self.path, 70)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO policy_profiles VALUES('preserved','1.0','1','{}','now')")
            connection.commit()
        before = rows(self.path)
        self.assertFalse(set(SCHEMA71_72_TABLES) & set(before))
        Database(self.path).migrate()
        after = rows(self.path)
        self.assertEqual(before, {name: value for name, value in after.items() if name in before})
        self.assertEqual(set(SCHEMA71_72_TABLES), set(after) - set(before))
        self.assertTrue(all(not after[name] for name in SCHEMA71_72_TABLES))
        backup, = self.root.glob("controller.sqlite3.pre-v70-*.sqlite")
        self.assertEqual(before, rows(backup))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())

    def test_the_downgrade_helper_removes_exactly_the_new_objects_and_the_upgrade_restores_the_fresh_shape(self) -> None:
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema71_objects(connection)
            connection.execute("PRAGMA user_version=70")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual(set(SCHEMA71_72_TABLES), {table for (kind, name), (table, _sql) in fresh.items() if (kind, name) not in gone and kind == "table"})
        self.assertEqual({key: value for key, value in fresh.items() if key[1] not in SCHEMA71_72_OBJECTS and not key[1].startswith("sqlite_autoindex_") and key not in SCHEMA75_CHANGED_KEYS},
                         {key: value for key, value in gone.items() if not key[1].startswith("sqlite_autoindex_") and key not in SCHEMA75_CHANGED_KEYS})
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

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

    def test_the_verifier_refuses_a_weakened_definition(self) -> None:
        for name, old, new in (
                ("work_projects", "state IN ('ACTIVE','COMPLETED','ENDED','ARCHIVED','DELETED')", "state IN ('ACTIVE','COMPLETED','ENDED','ARCHIVED','DELETED','OTHER')"),
                ("work_projects", "length(name) BETWEEN 1 AND 120", "length(name)>=0"),
                ("work_projects", "retention_days BETWEEN 1 AND 3650", "retention_days>=0"),
                ("work_project_events", "kind IN ('CREATED','RENAMED','STATE')", "kind IN ('CREATED','RENAMED','STATE','X')"),
                ("work_project_events", "length(CAST(detail_json AS BLOB)) <= 8192", "length(detail_json)>=0"),
                ("work_project_members", "role IN ('viewer','collaborator','owner')", "role IN ('viewer','collaborator','owner','admin')"),
                ("work_project_members", "REFERENCES work_projects(work_project_id)", ""),
                ("work_project_member_events", "CHECK((kind='REMOVED') = (role IS NULL))", "CHECK(1)"),
                ("work_project_repositories", "source IN ('selected','request','backfill')", "source IN ('selected','request','backfill','x')"),
                ("work_project_repositories", "kind IN ('LINKED','UNLINKED')", "kind IN ('LINKED','UNLINKED','x')"),
                ("work_project_requests", "source IN ('submit','backfill')", "source IN ('submit','backfill','x')"),
                ("work_project_plans", "REFERENCES work_project_requests(request_id)", ""),
                ("project_messages", "kind IN ('operator','controller','controller_explained','decision','decision_answer','event')", "kind IN ('operator','controller','event','other')"),
                ("project_messages", "model_text IN (0,1)", "model_text>=0"),
                ("project_messages", "length(body) BETWEEN 1 AND 100000", "length(body)>=0"),
                ("project_messages", "UNIQUE(work_project_id, source_event)", "UNIQUE(source_event)"),
                ("project_messages", "PRIMARY KEY(work_project_id, seq)", "PRIMARY KEY(seq, work_project_id)"),
                ("project_projector_cursors", "position >= 0", "position >= -5"),
                ("work_project_members_one_owner_idx", "WHERE role='owner'", "WHERE role='viewer'"),
                ("work_project_events_project_idx", "(work_project_id, event_id)", "(work_project_id)"),
                ("work_project_repositories_project_idx", "(work_project_id, repository_id, event_id)", "(work_project_id)"),
                ("project_messages_no_update", "BEFORE UPDATE", "AFTER UPDATE"),
                ("project_messages_no_delete", "RAISE(ABORT,'immutable ledger row')", "RAISE(IGNORE)"),
                ("work_projects_identity", "NEW.owner_id IS NOT OLD.owner_id", "0"),
                ("work_project_members_owner_row", "(NEW.role='owner') IS NOT", "(NEW.role='owner') IS"),
                ("work_project_members_owner_fixed", "OLD.role='owner' OR NEW.role='owner'", "0"),
                ("work_project_members_owner_kept", "WHEN OLD.role='owner'", "WHEN 0")):
            with self.subTest(name=name, old=old):
                with self.assertRaises(ConfigurationError):
                    Database(self.tampered(name, old, new)).connect()

    def test_the_verifier_refuses_a_missing_trigger_index_or_column(self) -> None:
        for statement in ("DROP TRIGGER project_messages_no_delete", "DROP TRIGGER work_project_members_owner_kept", "DROP INDEX work_project_members_one_owner_idx"):
            with self.subTest(statement=statement):
                path = self.root / (hashlib.sha256(statement.encode()).hexdigest()[:12] + ".sqlite3")
                Database(path).migrate()
                with closing(sqlite3.connect(path)) as connection:
                    connection.execute(statement)
                    connection.commit()
                with self.assertRaises(ConfigurationError):
                    Database(path).connect()
        path = self.root / "column.sqlite3"
        Database(path).migrate()
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("ALTER TABLE project_messages ADD COLUMN extra TEXT")
            connection.commit()
        with self.assertRaises(ConfigurationError):
            Database(path).connect()

    def test_ledgers_are_append_only_and_the_project_identity_is_fixed(self) -> None:
        connection = self.connect()
        project(connection)
        connection.execute("INSERT INTO work_project_events(work_project_id,kind,detail_json,actor,intent_id,created_at) VALUES(?,'CREATED','{}','alice',NULL,?)", (WP, NOW))
        connection.execute("INSERT INTO work_project_member_events(work_project_id,member_id,kind,role,previous_role,actor,intent_id,created_at) VALUES(?,'alice','GRANTED','owner',NULL,'alice',NULL,?)", (WP, NOW))
        connection.execute("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,'example/repo','LINKED','selected','alice',NULL,?)", (WP, NOW))
        connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES('rq-0123456789abcdef',?,?,'submit')", (WP, NOW))
        connection.execute("INSERT INTO work_project_plans(plan_id,request_id,work_project_id,recorded_at) VALUES('plan-1','rq-0123456789abcdef',?,?)", (WP, NOW))
        connection.execute("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES(?,1,'m-0123456789abcdef','operator','person:alice',0,'hello','{}','request:rq-0123456789abcdef:text',?)", (WP, NOW))
        connection.commit()
        for table in ("work_project_events", "work_project_member_events", "work_project_repositories", "work_project_requests", "work_project_plans", "project_messages", "work_projects"):
            with self.subTest(table=table, verb="delete"), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(f"DELETE FROM {table}")
        for table, assignment in (("work_project_events", "actor='bob'"), ("work_project_member_events", "actor='bob'"), ("work_project_repositories", "actor='bob'"), ("work_project_requests", "source='backfill'"),
                                  ("work_project_plans", "plan_id='plan-2'"), ("project_messages", "body='changed'"), ("work_projects", "owner_id='bob'"), ("work_projects", "created_at='2000-01-01T00:00:00'"),
                                  ("work_projects", "work_project_id='pj-aaaaaaaaaaaaaaaa'")):
            with self.subTest(table=table, update=assignment), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(f"UPDATE {table} SET {assignment}")
        connection.execute("UPDATE work_projects SET name='Renamed',state='ENDED' WHERE work_project_id=?", (WP,))      # (the name and the state are the changing fields)
        self.assertEqual(("Renamed", "ENDED"), connection.execute("SELECT name,state FROM work_projects").fetchone())

    def test_exactly_one_owner_row_and_it_is_the_project_owner(self) -> None:
        connection = self.connect()
        project(connection)
        with self.assertRaises(sqlite3.IntegrityError):      # a second owner
            connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,'bob','owner','alice',?)", (WP, NOW))
        with self.assertRaises(sqlite3.IntegrityError):      # the owner as a plain member (the owner row is the owner's only row)
            connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,'alice','viewer','alice',?)", (WP, NOW))
        with self.assertRaises(sqlite3.IntegrityError):      # an owner row for a project that does not exist
            connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES('pj-aaaaaaaaaaaaaaaa','alice','owner','alice',?)", (NOW,))
        connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,'bob','viewer','alice',?)", (WP, NOW))
        for statement in ("UPDATE work_project_members SET role='collaborator' WHERE member_id='alice'", "UPDATE work_project_members SET role='owner' WHERE member_id='bob'",
                          "UPDATE work_project_members SET member_id='bob2' WHERE member_id='alice'", "DELETE FROM work_project_members WHERE member_id='alice'"):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(statement)
        connection.execute("UPDATE work_project_members SET role='collaborator' WHERE member_id='bob'")      # a plain member's role changes
        connection.execute("DELETE FROM work_project_members WHERE member_id='bob'")                          # and a plain member can be removed
        self.assertEqual([("alice", "owner")], connection.execute("SELECT member_id,role FROM work_project_members").fetchall())

    def test_the_checks_refuse_what_the_closed_sets_do_not_allow(self) -> None:
        connection = self.connect()
        project(connection)
        for statement, args in (
                ("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES('pj-short','x','a','ACTIVE',?,?)", (NOW, NOW)),
                ("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES('pj-aaaaaaaaaaaaaaaa','','a','ACTIVE',?,?)", (NOW, NOW)),
                ("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES('pj-aaaaaaaaaaaaaaaa','" + "x" * 121 + "','a','ACTIVE',?,?)", (NOW, NOW)),
                ("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES('pj-aaaaaaaaaaaaaaaa','x','a','PAUSED',?,?)", (NOW, NOW)),
                ("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES('" + WP + "','carol','admin','alice',?)", (NOW,)),
                ("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES('" + WP + "','r','LINKED','guess','a',NULL,?)", (NOW,)),
                ("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES('rq-not-hex',?,?,'submit')", (WP, NOW)),
                ("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES('" + WP + "',0,'m-0123456789abcdef','operator','a',0,'b','{}','s',?)", (NOW,)),
                ("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES('" + WP + "',1,'m-0123456789abcdef','shout','a',0,'b','{}','s',?)", (NOW,)),
                ("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES('" + WP + "',1,'bad-id','operator','a',0,'b','{}','s',?)", (NOW,)),
                ("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES('" + WP + "',1,'m-0123456789abcdef','operator','a',0,'','{}','s',?)", (NOW,)),
                ("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES('" + WP + "',1,'m-0123456789abcdef','operator','a',0,'b','[]','s',?)", (NOW,)),
                ("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES('" + WP + "',1,'m-0123456789abcdef','operator','a',2,'b','{}','s',?)", (NOW,)),
                ("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES('" + WP + "',1,'m-0123456789abcdef','operator','a',0,'" + "x" * 100001 + "','{}','s',?)", (NOW,)),
                ("INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES('pj-aaaaaaaaaaaaaaaa',1,'m-0123456789abcdef','operator','a',0,'b','{}','s',?)", (NOW,)),
                ("INSERT INTO project_projector_cursors(source,position,updated_at) VALUES('audit',-1,?)", (NOW,))):
            with self.subTest(statement=statement[:90]), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(statement, args)

    def test_a_message_body_of_100000_characters_is_kept_whole_and_a_source_event_or_seq_is_never_repeated(self) -> None:
        connection = self.connect()
        project(connection)
        big = "é" * 100_000
        insert = "INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES(?,?,?,'operator','person:alice',0,?,'{}',?,?)"
        connection.execute(insert, (WP, 1, "m-0123456789abcdef", big, "a", NOW))
        self.assertEqual(big, connection.execute("SELECT body FROM project_messages WHERE seq=1").fetchone()[0])
        for seq, message_id, source in ((1, "m-1111111111111111", "b"), (2, "m-0123456789abcdef", "b"), (2, "m-2222222222222222", "a")):
            with self.subTest(seq=seq, source=source), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(insert, (WP, seq, message_id, "x", source, NOW))
        project(connection, WP2, "bob")      # (another project may reuse a seq and a source event)
        connection.execute(insert, (WP2, 1, "m-3333333333333333", "x", "a", NOW))

    def test_an_older_build_refuses_schema_72_and_71(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 71]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 71):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 70]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 70):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()


SCRIPT72 = Path(database_module.__file__).parent / "migrations" / "072_instructions_decisions.sql"
IN1, DC1 = "in-0123456789abcdef", "dc-0123456789abcdef"


class InstructionDecisionMigrationTests(unittest.TestCase):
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
        project(connection)
        return connection

    def test_the_step_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(hashlib.sha256(SCRIPT72.read_bytes()).hexdigest(), MIGRATION_DIGESTS[72])
        self.assertTrue(MIGRATION_STEPS[72].atomic)
        self.assertEqual(("_verify_instructions_decisions_shape",), MIGRATION_STEPS[72].verifiers)
        self.assertTrue(SCRIPT72.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 72;"))

    def test_the_upgrade_from_71_keeps_every_row_adds_only_empty_tables_and_writes_a_backup(self) -> None:
        historical(self.path, 71)
        with closing(sqlite3.connect(self.path)) as connection:
            project(connection)
            connection.commit()
        before = rows(self.path)
        Database(self.path).migrate()
        after = rows(self.path)
        self.assertEqual(before, {name: value for name, value in after.items() if name in before})
        self.assertEqual(set(SCHEMA72_TABLES) | set(SCHEMA73_TABLES) | set(SCHEMA74_TABLES) | set(SCHEMA76_TABLES) | set(SCHEMA77_TABLES) | set(SCHEMA78_TABLES) | set(SCHEMA79_TABLES) | set(SCHEMA80_TABLES) | set(SCHEMA81_TABLES) | set(SCHEMA83_TABLES) | set(SCHEMA84_TABLES) | set(SCHEMA85_TABLES) | set(SCHEMA88_TABLES) | set(SCHEMA92_TABLES), set(after) - set(before))      # (a file at 71 also gets the schema-73 ledger, which follows)
        self.assertTrue(all(not after[name] for name in SCHEMA72_TABLES + SCHEMA73_TABLES + SCHEMA74_TABLES + SCHEMA76_TABLES + SCHEMA77_TABLES + SCHEMA78_TABLES + SCHEMA79_TABLES + SCHEMA80_TABLES + SCHEMA81_TABLES + SCHEMA83_TABLES + SCHEMA84_TABLES + SCHEMA85_TABLES))
        backup, = self.root.glob("controller.sqlite3.pre-v71-*.sqlite")
        self.assertEqual(before, rows(backup))

    def test_the_downgrade_helper_removes_exactly_the_schema_72_objects(self) -> None:
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema72_objects(connection)
            connection.execute("PRAGMA user_version=71")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual(set(SCHEMA72_TABLES) | set(SCHEMA73_TABLES) | set(SCHEMA74_TABLES) | set(SCHEMA76_TABLES) | set(SCHEMA77_TABLES) | set(SCHEMA78_TABLES) | set(SCHEMA79_TABLES) | set(SCHEMA80_TABLES) | set(SCHEMA81_TABLES) | set(SCHEMA83_TABLES) | set(SCHEMA84_TABLES) | set(SCHEMA85_TABLES) | set(SCHEMA88_TABLES) | set(SCHEMA92_TABLES), {table for (kind, name), (table, _sql) in fresh.items() if (kind, name) not in gone and kind == "table"})      # (the helper drops the schema-73 ledger with them)
        self.assertEqual({key: value for key, value in fresh.items() if value[0] not in SCHEMA72_TABLES + SCHEMA73_TABLES + SCHEMA74_TABLES + SCHEMA76_TABLES + SCHEMA77_TABLES + SCHEMA78_TABLES + SCHEMA79_TABLES + SCHEMA80_TABLES and key not in SCHEMA74_TRIGGER_KEYS and key not in SCHEMA75_CHANGED_KEYS and key not in SCHEMA78_NEW_KEYS},
                         {key: value for key, value in gone.items() if key not in SCHEMA74_TRIGGER_KEYS and key not in SCHEMA75_CHANGED_KEYS})
        self.assertFalse([key for key in SCHEMA74_TRIGGER_KEYS if key in gone and "work_project_purges" in gone[key][1].lower()], "the downgraded file has the delete refusals as schema 73 had them")
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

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

    def test_the_verifier_refuses_a_weakened_definition_a_missing_trigger_or_index(self) -> None:
        for name, old, new in (
                ("project_instructions", "length(text) BETWEEN 1 AND 20000", "length(text)>=0"),
                ("project_instructions", "UNIQUE(work_project_id, position)", "UNIQUE(position)"),
                ("project_instructions", "is_local IN (0,1)", "is_local>=0"),
                ("project_instruction_events", "state IN ('QUEUED','STARTED','APPLIED','WITHDRAWN')", "state IN ('QUEUED','STARTED','APPLIED','WITHDRAWN','X')"),
                ("project_instruction_events", "reason_code IN ('withdrawn','access_lost','project_inactive','refused','answered','approved','published','cancelled','failed','expired')", "reason_code IS NOT NULL"),
                ("project_instruction_events", "CHECK(state<>'WITHDRAWN' OR reason_code IN ('withdrawn','access_lost','project_inactive','refused'))", "CHECK(1)"),
                ("decisions", "source IN ('plan_confirmation','clarification','agent_question','rejection','policy','directory_access','cloud_analysis','instruction_refused')", "source IN ('plan_confirmation','x')"),
                ("decisions", "UNIQUE(source, source_ref)", "UNIQUE(source_ref)"),
                ("decisions", "json_type(blocks_json)='array'", "json_type(blocks_json)='object'"),
                ("decision_events", "state IN ('PENDING','ANSWERED','APPLIED','SUPERSEDED','EXPIRED')", "state IN ('PENDING','ANSWERED','APPLIED','SUPERSEDED','EXPIRED','X')"),
                ("decision_events", "CHECK((state IN ('ANSWERED','APPLIED')) = (choice IS NOT NULL))", "CHECK(1)"),
                ("account_preferences", "key IN ('work.submit_default')", "key IN ('work.submit_default','x')"),
                ("account_preferences", "value IN ('queue','steer')", "value IS NOT NULL"),
                ("decision_events_instruction_idx" if False else "decision_events_decision_idx", "(decision_id, event_id)", "(decision_id)"),
                ("decisions_no_update", "BEFORE UPDATE", "AFTER UPDATE"),
                ("account_preferences_no_delete", "RAISE(ABORT,'immutable ledger row')", "RAISE(IGNORE)")):
            with self.subTest(name=name, old=old):
                with self.assertRaises(ConfigurationError):
                    Database(self.tampered(name, old, new)).connect()
        for statement in ("DROP TRIGGER project_instruction_events_no_delete", "DROP INDEX decisions_project_idx"):
            path = self.root / (hashlib.sha256(statement.encode()).hexdigest()[:12] + ".sqlite3")
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(statement)
                connection.commit()
            with self.subTest(statement=statement), self.assertRaises(ConfigurationError):
                Database(path).connect()

    def test_ledgers_are_immutable_and_the_checks_hold(self) -> None:
        connection = self.connect()
        connection.execute("INSERT INTO project_instructions(instruction_id,work_project_id,author_id,principal_id,is_local,text,position,created_at) VALUES(?,?,'alice','alice-phone',0,'Do it',1,?)", (IN1, WP, NOW))
        connection.execute("INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES(?,'QUEUED',NULL,NULL,'alice',?)", (IN1, NOW))
        connection.execute("INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES(?,'STARTED',NULL,'rq-0123456789abcdef','controller',?)", (IN1, NOW))
        connection.execute("INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES(?,'APPLIED','approved','rq-0123456789abcdef','controller',?)", (IN1, NOW))
        connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) VALUES(?,?,'agent_question','question-1','[]','Which?',NULL,NULL,1,?)", (DC1, WP, NOW))
        connection.execute("INSERT INTO decision_events(decision_id,state,choice,answer_text,actor,intent_id,created_at) VALUES(?,'PENDING',NULL,NULL,'controller',NULL,?)", (DC1, NOW))
        connection.execute("INSERT INTO decision_events(decision_id,state,choice,answer_text,actor,intent_id,created_at) VALUES(?,'ANSWERED','other','yes','alice','i-1',?)", (DC1, NOW))
        connection.execute("INSERT INTO account_preferences(member_id,key,value,version,updated_at) VALUES('alice','work.submit_default','queue',1,?)", (NOW,))
        connection.commit()
        for table in ("project_instructions", "project_instruction_events", "decisions", "decision_events", "account_preferences"):
            with self.subTest(table=table, verb="delete"), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(f"DELETE FROM {table}")
        for table, assignment in (("project_instructions", "text='x'"), ("project_instruction_events", "actor='x'"), ("decisions", "prompt='x'"), ("decision_events", "actor='x'")):
            with self.subTest(table=table, verb="update"), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(f"UPDATE {table} SET {assignment}")
        connection.execute("UPDATE account_preferences SET value='steer',version=2")      # (a preference is changed in place)
        for statement in (
                "INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES('" + IN1 + "','STARTED',NULL,NULL,'a','" + NOW + "')",
                "INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES('" + IN1 + "','WITHDRAWN','approved',NULL,'a','" + NOW + "')",
                "INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES('" + IN1 + "','WITHDRAWN',NULL,NULL,'a','" + NOW + "')",
                "INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES('" + IN1 + "','QUEUED','withdrawn',NULL,'a','" + NOW + "')",
                "INSERT INTO project_instruction_events(instruction_id,state,reason_code,request_id,actor,created_at) VALUES('" + IN1 + "','APPLIED','refused',NULL,'a','" + NOW + "')",
                "INSERT INTO project_instructions(instruction_id,work_project_id,author_id,principal_id,is_local,text,position,created_at) VALUES('in-0000000000000001','" + WP + "','a','a',0,'x',1,'" + NOW + "')",
                "INSERT INTO project_instructions(instruction_id,work_project_id,author_id,principal_id,is_local,text,position,created_at) VALUES('in-0000000000000002','" + WP + "','a','a',0,'',2,'" + NOW + "')",
                "INSERT INTO project_instructions(instruction_id,work_project_id,author_id,principal_id,is_local,text,position,created_at) VALUES('in-0000000000000003','" + WP + "','a','a',0,'x',0,'" + NOW + "')",
                "INSERT INTO project_instructions(instruction_id,work_project_id,author_id,principal_id,is_local,text,position,created_at) VALUES('in-00000000000000044','" + WP + "','a','a',0,'x',4,'" + NOW + "')",
                "INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES('dc-0000000000000001','" + WP + "','agent_question','question-1','[]','x',1,'" + NOW + "')",
                "INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES('dc-0000000000000002','" + WP + "','guess','r','[]','x',1,'" + NOW + "')",
                "INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES('dc-0000000000000003','" + WP + "','policy','r','{}','x',1,'" + NOW + "')",
                "INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,allows_text,created_at) VALUES('dc-0000000000000004','" + WP + "','policy','r4','[]','x','[]',1,'" + NOW + "')",
                "INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES('" + DC1 + "','ANSWERED',NULL,'a','" + NOW + "')",
                "INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES('" + DC1 + "','PENDING','other','a','" + NOW + "')",
                "INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES('" + DC1 + "','DONE',NULL,'a','" + NOW + "')",
                "INSERT INTO account_preferences(member_id,key,value,version,updated_at) VALUES('bob','other','queue',1,'" + NOW + "')",
                "INSERT INTO account_preferences(member_id,key,value,version,updated_at) VALUES('bob','work.submit_default','later',1,'" + NOW + "')",
                "INSERT INTO account_preferences(member_id,key,value,version,updated_at) VALUES('bob','work.submit_default','queue',0,'" + NOW + "')"):
            with self.subTest(statement=statement[:120]), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(statement)

    def test_an_older_build_refuses_schema_72(self) -> None:
        Database(self.path).migrate()
        real = database_module._migration_scripts()
        with unittest.mock.patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= 71]), \
                unittest.mock.patch.object(database_module, "CURRENT_SCHEMA_VERSION", 71):
            with self.assertRaisesRegex(ConfigurationError, "schema is newer than this controller"):
                Database(self.path).migrate()


class IdTests(unittest.TestCase):
    def test_a_work_plan_id_is_not_a_work_project_id_and_the_other_way_round(self) -> None:
        from forgecommand import projects
        from forgecommand.service import _PLAN_ID
        self.assertIsNone(projects.ID.fullmatch("wp-0123456789abcdef"))
        self.assertIsNotNone(projects.ID.fullmatch("pj-0123456789abcdef"))
        self.assertIsNone(_PLAN_ID.fullmatch("pj-0123456789abcdef"))
        self.assertTrue(projects.new_id().startswith("pj-"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "c.sqlite3"
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection, self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES('wp-0123456789abcdef','x','a','ACTIVE',?,?)", (NOW, NOW))


if __name__ == "__main__":
    unittest.main()
