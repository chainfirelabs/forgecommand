"""FC-37.13d1: the durable record of writing an approved result to a person's folder (migration 080), and a SHADOW approval that names exactly what it approved.

* Schema: a fresh install and an upgrade from schema 79 end with the same objects; the shape check refuses a dropped trigger, a dropped index and an altered CHECK.
* Both tables are append only (no update, no delete); a write has one start and one end (a second ``STARTED``, or a ``DONE`` after a ``FAILED``, is refused) and restores may repeat; an unknown event, a
  malformed or oversize manifest or detail, a bad write id, a bad commit and a write that names no binding are each refused by the database itself.  No work-project purge can reach either table.
* Approval: a SHADOW approval of one step, and of a step through a set's decision, names the newest attempt and its candidate; ``dependency_state.approval_binding`` returns the names only while they
  still hold, and never raises; approving changes no state and no file.
Everything runs in a throwaway tree with a real database; no port, no network, no model.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import string
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import change_sets, dependency_state, timeline, work_project_purge
from forgecommand import database as database_module
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from forgecommand.project_messages import WORDING
from tests import fast_fixtures
from tests.intent_world import REPOSITORY, IntentWorld
from tests.schema_downgrade import SCHEMA80_NEW_KEYS, SCHEMA80_TABLES, SCHEMA81_TABLES, SCHEMA83_TABLES, SCHEMA84_TABLES, SCHEMA85_TABLES, SCHEMA88_TABLES, SCHEMA92_TABLES, SCHEMA87_CHANGED_KEYS, drop_schema80_objects

SCRIPT = Path(database_module.__file__).parent / "migrations" / "080_folder_writes.sql"
FOLDER = "local/folder-0123456789abcdef"
SHA_A, SHA_B, SHA_C = "a" * 40, "b" * 40, "c" * 64
DIGEST = "d" * 64
NOW = "2026-11-04T12:00:00Z"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _snapshot(path: Path) -> dict[tuple[str, str], tuple[str, str]]:
    with closing(sqlite3.connect(path)) as connection:
        return {(row[0], row[1]): (str(row[2]), str(row[3])) for row in connection.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}


class RecordWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.execute("INSERT INTO folder_bindings(repository_id,path,device,inode,account,created_at) VALUES(?,?,?,?,?,?)", (FOLDER, "/home/ana/notes", "64769", "1234567", None, NOW))
        self.connection.commit()

    def write(self, **overrides: object) -> str:
        values: dict[str, object] = {"write_id": "w-1", "repository_id": FOLDER, "task_id": "T1", "attempt_id": "attempt-T1", "candidate_sha": SHA_A, "base_sha": SHA_B, "route": "FILES",
                                     "path": "/home/ana/notes", "device": "64769", "inode": "1234567", "actor": "ana", "manifest_json": json.dumps({"files": []}),
                                     "manifest_digest": DIGEST, "created_at": NOW}
        values.update(overrides)
        self.connection.execute(f"INSERT INTO folder_writes({','.join(values)}) VALUES({','.join('?' for _ in values)})", tuple(values.values()))
        return str(values["write_id"])

    def event(self, write_id: str, event: str, detail: str = "{}") -> None:
        self.connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES(?,?,?,?,?)", (write_id, event, "ana", detail, NOW))

    def refused(self, statement: str) -> str:
        with self.assertRaises(sqlite3.DatabaseError) as raised:
            self.connection.execute(statement)
        return str(raised.exception)


class SchemaTests(RecordWorld):
    def test_the_script_the_pin_and_the_step_are_what_the_migration_is(self) -> None:
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[80])
        step = MIGRATION_STEPS[80]
        self.assertTrue(step.atomic)
        self.assertEqual(("_verify_folder_writes_shape",), step.verifiers)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 80;"))
        self.assertEqual(99,self.connection.execute("PRAGMA user_version").fetchone()[0])

    def test_an_upgrade_from_schema_79_gives_the_same_objects_as_a_fresh_install(self) -> None:
        fresh = _snapshot(self.path)
        self.connection.close()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema80_objects(connection)
            connection.execute("PRAGMA user_version=79")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual(SCHEMA80_NEW_KEYS, {key for key in fresh if key not in gone})
        self.assertEqual({key: value for key, value in fresh.items() if key not in SCHEMA80_NEW_KEYS and key not in SCHEMA87_CHANGED_KEYS},
                         {key: value for key, value in gone.items() if key not in SCHEMA87_CHANGED_KEYS})
        self.assertEqual(set(SCHEMA80_TABLES) | set(SCHEMA81_TABLES) | set(SCHEMA83_TABLES) | set(SCHEMA84_TABLES) | set(SCHEMA85_TABLES) | set(SCHEMA88_TABLES) | set(SCHEMA92_TABLES), {name for (kind, name) in SCHEMA80_NEW_KEYS if kind == "table"})      # (the helper takes schema 81 off first)
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))
        with closing(sqlite3.connect(self.path)) as connection:
            Database._verify_folder_writes_shape(connection)

    def test_the_shape_check_refuses_a_dropped_trigger_a_dropped_index_and_an_altered_check(self) -> None:
        Database._verify_folder_writes_shape(self.connection)
        for trigger in ("folder_writes_no_update", "folder_writes_no_delete", "folder_write_events_no_update", "folder_write_events_no_delete"):
            with self.subTest(trigger=trigger):
                sql = self.connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (trigger,)).fetchone()[0]
                self.connection.execute(f"DROP TRIGGER {trigger}")
                with self.assertRaisesRegex(ConfigurationError, "immutable triggers are incomplete"):
                    Database._verify_folder_writes_shape(self.connection)
                self.connection.execute(sql)
                Database._verify_folder_writes_shape(self.connection)
        for index in ("folder_writes_repository_idx", "folder_write_events_write_idx", "folder_write_events_started_once", "folder_write_events_ended_once"):
            with self.subTest(index=index):
                sql = self.connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (index,)).fetchone()[0]
                self.connection.execute(f"DROP INDEX {index}")
                with self.assertRaisesRegex(ConfigurationError, "indexes are incomplete"):
                    Database._verify_folder_writes_shape(self.connection)
                self.connection.execute(sql)
                Database._verify_folder_writes_shape(self.connection)
        # a partial unique index without its predicate is not the index that was shipped
        self.connection.execute("DROP INDEX folder_write_events_ended_once")
        self.connection.execute("CREATE UNIQUE INDEX folder_write_events_ended_once ON folder_write_events(write_id)")
        with self.assertRaisesRegex(ConfigurationError, "not exact"):
            Database._verify_folder_writes_shape(self.connection)
        self.connection.execute("DROP INDEX folder_write_events_ended_once")
        self.connection.execute("CREATE UNIQUE INDEX folder_write_events_ended_once ON folder_write_events(write_id) WHERE event IN ('DONE','FAILED')")
        Database._verify_folder_writes_shape(self.connection)
        # an altered CHECK: the text of the table is changed in place, as a tampered file would be
        self.connection.commit()
        self.connection.execute("PRAGMA writable_schema=ON")
        self.connection.execute("UPDATE sqlite_master SET sql=replace(sql,'length(candidate_sha) IN (40,64)','length(candidate_sha) IN (40,64,10)') WHERE name='folder_writes'")
        self.connection.execute("PRAGMA writable_schema=OFF")
        with self.assertRaisesRegex(ConfigurationError, "checks or composite foreign keys are incomplete"):
            Database._verify_folder_writes_shape(self.connection)


class AppendOnlyTests(RecordWorld):
    def test_a_row_of_either_table_can_be_neither_changed_nor_removed(self) -> None:
        write_id = self.write()
        self.event(write_id, "STARTED")
        for statement in ("UPDATE folder_writes SET actor='bob'", "DELETE FROM folder_writes", "UPDATE folder_write_events SET actor='bob'", "DELETE FROM folder_write_events"):
            with self.subTest(statement=statement):
                self.assertIn("immutable ledger row", self.refused(statement))
        self.assertEqual(("ana", 1), (self.connection.execute("SELECT actor FROM folder_writes").fetchone()[0], self.connection.execute("SELECT COUNT(*) FROM folder_write_events").fetchone()[0]))

    def test_a_write_has_one_start_and_one_end_and_restores_may_repeat(self) -> None:
        write_id = self.write()
        self.event(write_id, "STARTED")
        with self.assertRaises(sqlite3.IntegrityError):
            self.event(write_id, "STARTED")
        self.event(write_id, "FAILED")
        for second in ("DONE", "FAILED"):
            with self.subTest(second=second), self.assertRaises(sqlite3.IntegrityError):
                self.event(write_id, second)
        self.event(write_id, "RESTORE_STARTED")
        self.event(write_id, "RESTORE_DONE")
        self.event(write_id, "RESTORE_DONE")
        self.event(write_id, "RESTORE_FAILED")
        self.assertEqual(["STARTED", "FAILED", "RESTORE_STARTED", "RESTORE_DONE", "RESTORE_DONE", "RESTORE_FAILED"],
                         [row[0] for row in self.connection.execute("SELECT event FROM folder_write_events WHERE write_id=? ORDER BY event_id", (write_id,))])
        other = self.write(write_id="w-2")      # (another write has its own start and end)
        self.event(other, "STARTED")
        self.event(other, "DONE")

    def test_an_unknown_event_and_an_event_for_no_write_are_refused(self) -> None:
        write_id = self.write()
        with self.assertRaises(sqlite3.IntegrityError):
            self.event(write_id, "FINISHED")
        with self.assertRaises(sqlite3.IntegrityError):
            self.event("w-none", "STARTED")

    def test_malformed_and_oversize_manifests_and_details_are_refused(self) -> None:
        for label, manifest in (("not json", "{not json"), ("empty", ""), ("over 16 MiB", json.dumps({"x": "a" * (16 * 1024 * 1024)}))):
            with self.subTest(label), self.assertRaises(sqlite3.IntegrityError):
                self.write(write_id="w-m", manifest_json=manifest)
        self.write(write_id="w-m", manifest_json=json.dumps({"x": "a" * (16 * 1024 * 1024 - 20)}))      # (just under the limit is accepted)
        write_id = self.write()
        for label, detail in (("not json", "{oops"), ("over 1 MiB", json.dumps({"x": "a" * (1024 * 1024)}))):
            with self.subTest(label), self.assertRaises(sqlite3.IntegrityError):
                self.event(write_id, "STARTED", detail)
        self.event(write_id, "STARTED", json.dumps({"x": "a" * (1024 * 1024 - 20)}))

    def test_a_bad_write_id_and_a_bad_commit_are_refused(self) -> None:
        for label, overrides in (("empty id", {"write_id": ""}), ("long id", {"write_id": "w" * 81}), ("space", {"write_id": "w 1"}), ("slash", {"write_id": "w/1"}), ("dot", {"write_id": "w.1"}),
                                 ("newline", {"write_id": "w\n1"}), ("short sha", {"candidate_sha": "a" * 39}), ("long sha", {"candidate_sha": "a" * 41}), ("upper-case sha", {"candidate_sha": "A" * 40}),
                                 ("not hex", {"candidate_sha": "g" * 40}), ("bad base", {"base_sha": "x"}), ("bad digest", {"manifest_digest": "d" * 63}), ("upper digest", {"manifest_digest": "D" * 64}),
                                 ("route", {"route": "files"}), ("path", {"path": "relative"}), ("device", {"device": "12a"}), ("inode", {"inode": ""}), ("empty actor", {"actor": ""}),
                                 ("bad folder id", {"repository_id": "local/folder-XYZ"})):
            with self.subTest(label), self.assertRaises(sqlite3.IntegrityError):
                self.write(**overrides)
        for good in ("w", "W_1-a", "w" * 80):
            self.write(write_id=good)
        self.write(write_id="w-sha256", candidate_sha=SHA_C, base_sha=SHA_C, route="BUNDLE")
        self.assertEqual(4, self.connection.execute("SELECT COUNT(*) FROM folder_writes").fetchone()[0])

    def test_a_write_that_names_no_binding_is_refused(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.write(repository_id="local/folder-ffffffffffffffff")
        self.assertEqual(0, self.connection.execute("SELECT COUNT(*) FROM folder_writes").fetchone()[0])

    def test_no_work_project_purge_can_reach_either_table(self) -> None:
        purged = {table for table, _where in work_project_purge.TABLES}
        self.assertFalse(purged & set(SCHEMA80_TABLES))
        for table in SCHEMA80_TABLES:
            self.assertNotIn("work_project_id", [row[1] for row in self.connection.execute(f"PRAGMA table_info({table})")])
        for trigger in ("folder_writes_no_delete", "folder_write_events_no_delete"):
            sql = "".join(self.connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (trigger,)).fetchone()[0].lower().split())
            self.assertNotIn("work_project_purges", sql, "the refusal holds even while a purge is open")


def _hex(label: str) -> str:
    return hashlib.sha1(label.encode(), usedforsecurity=False).hexdigest()


class ApprovalWorld(IntentWorld):
    """T1..T4 are tasks of one repository; the helpers give a task a candidate and bring it to its human decision, as integration leaves it."""
    CLOUD_ALLOWED = False

    def attempt(self, task_id: str, number: int, *, result: str | None = None) -> tuple[str, str]:
        """An attempt with a branch head (the default) or, with ``result``, with only a result commit."""
        attempt_id = f"attempt-{task_id}-{number}"
        sha = result or _hex(attempt_id)
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_packet_json,result_commit_sha,verification_json,"
                "controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (attempt_id, task_id, number, f"dispatch-{attempt_id}", _hex("base"), "/nowhere", "{}", "{}", sha, "{}", "v", "p", "1", "VERIFIED"))
            connection.execute("UPDATE tasks SET current_attempt=? WHERE task_id=?", (number, task_id))
            if result is None:
                connection.execute("INSERT INTO branches(repository_id,branch_name,task_id,attempt_id,base_sha,head_sha,state) VALUES(?,?,?,?,?,?,?)",
                                   (REPOSITORY, f"agent/{task_id}/{number}", task_id, attempt_id, _hex("base"), sha, "CANDIDATE"))
        return attempt_id, sha

    def to_decision(self, task_id: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id=?", (task_id,))
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="test", controller_version="v", policy_version="p", task_id=task_id,
                          details={"from": "INTEGRATING", "to": "HUMAN_APPROVAL_REQUIRED"})

    def waiting(self, task_id: str = "T1") -> tuple[str, str]:
        candidate = self.attempt(task_id, 1)
        self.to_decision(task_id)
        return candidate

    def approve(self, task_id: str = "T1", extra: dict | None = None) -> str:
        with self.db.transaction() as connection:
            return self.controller._apply_approval(connection, task_id, actor="ana", reason="Reviewed it", extra=extra)

    def binding(self, task_id: str = "T1") -> dict | None:
        with self.db.transaction(immediate=False) as connection:
            return dependency_state.approval_binding(connection, task_id)

    def approved_details(self, task_id: str = "T1") -> list[dict]:
        return [json.loads(row[0]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_APPROVED' AND task_id=? ORDER BY audit_id", (task_id,))]

    def raw_approval(self, task_id: str, details_json: str) -> None:
        """A TASK_APPROVED row as an older release, or something else, could have written it."""
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO audit_events(occurred_at,actor,event_type,task_id,reason,policy_version,controller_version,details_json) VALUES(?,?,?,?,?,?,?,?)",
                               (NOW, "ana", "TASK_APPROVED", task_id, "raw", "p", "v", details_json))


class ApprovalNamesTests(ApprovalWorld):
    def test_a_single_approval_names_the_attempt_and_the_commit_it_approved(self) -> None:
        attempt_id, sha = self.waiting()
        self.assertIsNone(self.binding(), "nothing is bound before a person approves")
        self.assertEqual("RECORDED", self.approve())
        (details,) = self.approved_details()
        self.assertEqual({"state": "HUMAN_APPROVAL_REQUIRED", "rollout_mode": "SHADOW", "state_unchanged": True, "attempt_id": attempt_id, "candidate_sha": sha}, details)
        self.assertEqual({"attempt_id": attempt_id, "candidate_sha": sha}, self.binding())
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual((attempt_id, sha), dependency_state.candidate_attempt(connection, "T1"))
            self.assertEqual(sha, dependency_state.candidate_commit(connection, "T1"))

    def test_a_set_approval_names_them_too_and_the_set_reader_still_finds_its_attempt(self) -> None:
        attempt_id, sha = self.waiting()
        self.approve(extra={"set_id": "set-1", "round": 2, "set_digest": "digest", "attempt_id": attempt_id})
        (details,) = self.approved_details()
        self.assertEqual((attempt_id, sha, "set-1", 2), (details["attempt_id"], details["candidate_sha"], details["set_id"], details["round"]))
        self.assertEqual({"attempt_id": attempt_id, "candidate_sha": sha}, self.binding())
        with self.db.transaction(immediate=False) as connection:
            self.assertTrue(change_sets._approved_for(connection, "T1", "set-1", 2, attempt_id))
            self.assertFalse(change_sets._approved_for(connection, "T1", "set-1", 3, attempt_id))
            self.assertFalse(change_sets._approved_for(connection, "T1", "set-1", 2, "attempt-other"))

    def test_the_candidate_is_the_branch_head_else_the_result_commit_and_a_step_with_neither_has_none(self) -> None:
        self.attempt("T2", 1, result=_hex("result-only"))      # (no branch row: the attempt's result commit)
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual(("attempt-T2-1", _hex("result-only")), dependency_state.candidate_attempt(connection, "T2"))
            self.assertIsNone(dependency_state.candidate_attempt(connection, "T3"))
            self.assertIsNone(dependency_state.candidate_commit(connection, "T3"))

    def test_without_a_candidate_the_approval_is_recorded_as_before_with_neither_field(self) -> None:
        self.to_decision("T1")
        self.assertEqual("RECORDED", self.approve())
        (details,) = self.approved_details()
        self.assertEqual({"state": "HUMAN_APPROVAL_REQUIRED", "rollout_mode": "SHADOW", "state_unchanged": True}, details)
        self.assertIsNone(self.binding())
        self.attempt("T1", 1)      # (a candidate that appeared afterwards was not approved)
        self.assertIsNone(self.binding())

    def test_a_new_attempt_and_a_moved_head_end_the_binding(self) -> None:
        attempt_id, sha = self.waiting()
        self.approve()
        self.assertEqual({"attempt_id": attempt_id, "candidate_sha": sha}, self.binding())
        with self.db.transaction() as connection:      # the branch head moved
            connection.execute("UPDATE branches SET head_sha=? WHERE attempt_id=?", (_hex("moved"), attempt_id))
        self.assertIsNone(self.binding())
        with self.db.transaction() as connection:      # and back: the approval names that commit again
            connection.execute("UPDATE branches SET head_sha=? WHERE attempt_id=?", (sha, attempt_id))
        self.assertEqual({"attempt_id": attempt_id, "candidate_sha": sha}, self.binding())
        self.attempt("T1", 2)      # a newer attempt is the candidate now
        self.assertIsNone(self.binding())

    def test_entering_the_decision_state_again_needs_a_new_approval(self) -> None:
        attempt_id, sha = self.waiting()
        self.approve()
        self.to_decision("T1")
        self.assertIsNone(self.binding())
        self.approve()
        self.assertEqual({"attempt_id": attempt_id, "candidate_sha": sha}, self.binding())

    def test_a_task_that_left_its_decision_state_has_no_binding(self) -> None:
        self.waiting()
        self.approve()
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id='T1'")
        self.assertIsNone(self.binding())

    def test_an_old_approval_without_the_names_and_details_that_cannot_be_read_give_none(self) -> None:
        attempt_id, sha = self.waiting()
        cases = {
            "an old row without the names": {"state": "HUMAN_APPROVAL_REQUIRED", "rollout_mode": "SHADOW", "state_unchanged": True},
            "only the attempt": {"attempt_id": attempt_id},
            "only the commit": {"candidate_sha": sha},
            "numbers": {"attempt_id": 5, "candidate_sha": 7},
            "a list as the attempt": {"attempt_id": [attempt_id], "candidate_sha": sha},
            "null": {"attempt_id": None, "candidate_sha": None},
            "empty names": {"attempt_id": "", "candidate_sha": ""},
            "another commit": {"attempt_id": attempt_id, "candidate_sha": _hex("else")},
            "another attempt": {"attempt_id": "attempt-else", "candidate_sha": sha},
        }
        for label, body in cases.items():
            with self.subTest(label):
                self.to_decision("T1")      # (each case is the only approval since the step last came to its decision)
                self.raw_approval("T1", json.dumps(body))
                self.assertIsNone(self.binding())
        for label, text in (("not json", "{oops"), ("a list", "[1,2]"), ("a string", '"x"'), ("a number", "7"), ("null", "null"), ("empty", ""), ("deeply nested", "[" * 100000)):
            with self.subTest(label):
                self.to_decision("T1")
                self.raw_approval("T1", text)
                self.assertIsNone(self.binding())
        self.to_decision("T1")
        self.raw_approval("T1", json.dumps({"attempt_id": attempt_id, "candidate_sha": sha}))      # (the same names, written correctly, are accepted)
        self.assertEqual({"attempt_id": attempt_id, "candidate_sha": sha}, self.binding())

    def test_extra_naming_another_attempt_is_judged_against_the_newest(self) -> None:
        _attempt_id, sha = self.waiting()
        self.approve(extra={"set_id": "set-1", "round": 1, "attempt_id": "attempt-older"})
        (details,) = self.approved_details()
        self.assertEqual(("attempt-older", sha), (details["attempt_id"], details["candidate_sha"]))      # (extra wins for the key the set reader uses)
        self.assertIsNone(self.binding())

    def test_the_names_are_in_no_sentence_of_the_timeline_or_the_thread(self) -> None:
        attempt_id, sha = self.waiting()
        self.approve()
        row = dict(self.db.query("SELECT * FROM audit_events WHERE event_type='TASK_APPROVED' AND task_id='T1'")[0])
        self.assertIn(attempt_id, row["details_json"])
        said = json.dumps(timeline.describe(row))
        for hidden in (attempt_id, sha, "candidate_sha", "attempt_id"):
            self.assertNotIn(hidden, said)
        self.assertEqual({"objective"}, {name for _text, name, _spec, _conversion in string.Formatter().parse(WORDING["step_approved_shadow"]) if name})


class ApprovalChangesNothingTests(ApprovalWorld):
    def tree(self) -> tuple[str, str]:
        refs = subprocess.run(["git", "-C", str(self.repo), "for-each-ref", "--format=%(refname) %(objectname)"], check=True, capture_output=True, text=True, timeout=60).stdout
        files = sorted((str(path.relative_to(self.repo)), hashlib.sha256(path.read_bytes()).hexdigest()) for path in self.repo.rglob("*") if path.is_file() and ".git" not in path.parts)
        return refs, json.dumps(files)

    def rows(self, table: str, order: str) -> list[tuple]:
        return [tuple(row) for row in self.db.query(f"SELECT * FROM {table} ORDER BY {order}")]

    def test_approving_changes_no_state_and_no_file(self) -> None:
        self.waiting()
        before = {table: self.rows(table, order) for table, order in (("tasks", "task_id"), ("attempts", "attempt_id"), ("branches", "attempt_id"), ("folder_bindings", "repository_id"))}
        tree_before = self.tree()
        self.assertEqual("RECORDED", self.approve())
        for table, order in (("tasks", "task_id"), ("attempts", "attempt_id"), ("branches", "attempt_id"), ("folder_bindings", "repository_id")):
            self.assertEqual(before[table], self.rows(table, order), table)      # (tasks: the state, updated_at and every other field)
        self.assertEqual(tree_before, self.tree())
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM folder_writes")[0][0])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.db.query("SELECT state FROM tasks WHERE task_id='T1'")[0][0])

    def test_a_step_that_depends_on_it_still_builds_on_the_approved_commit(self) -> None:
        self.controller.add_task(task_id="B", repository_id=REPOSITORY, objective="Step B", risk_class="LOW", dependencies=["T1"])
        _attempt_id, sha = self.waiting()
        self.approve()
        self.assertEqual(sha, self.db.query("SELECT approved_sha FROM dependencies WHERE task_id='B'")[0][0])


if __name__ == "__main__":
    unittest.main()
