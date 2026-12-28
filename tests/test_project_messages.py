"""FC-30 (D-085): the conversation of a work project: the message store and its cursor reads, search, the projector (one test row for every line of its mapping table), placement, the linker, and rebuild.

* The store is append-only: a message is written whole, ``seq`` counts from 1 in each project, and a ``source_event`` already written is ignored, which is what makes every projection repeatable.
* Reads use the primary key ``(work_project_id, seq)`` (the query plans are asserted), take no write transaction, and write nothing.
* The projector turns the controller's records into fixed sentences; an event that cannot be placed yet is tried again and, after 1,000 newer rows, skipped and counted.  Re-running adds nothing, and
  emptying the message tables and running again gives the same set of messages.
* Free text quoted in a sentence, and an agent's question, are redacted.  Nothing here calls a model.
"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
import unittest
import unittest.mock
import uuid
from contextlib import closing
from pathlib import Path

from forgecommand import project_messages as pm
from forgecommand.database import Database
from forgecommand.project_messages import ProjectMessages, ProjectProjector, STOPPED_STEP_REF, WORDING
from forgecommand.projects import WorkProjects, new_id
from forgecommand.request_flow import SCHEMA, _write
from tests import fast_fixtures
from tests.test_job_callbacks import stop_between_record_and_start
from tests.intent_world import REPOSITORY
from tests.test_work_projects import ProjectWorld

NOW = "2026-10-26T00:00:00+00:00"
SECRET = "AKIAABCDEFGHIJKLMNOP"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class NoRequests:
    """A request source with no request files."""

    def ids(self) -> list[str]:
        return []

    def load(self, request_id: str) -> dict | None:
        return None


class StoreWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        self.wp = new_id()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,'ACTIVE',?,?)", (self.wp, "Docs", "alice", NOW, NOW))

    def add(self, count: int, *, body: str = "message {n}", project: str | None = None, start: int = 1) -> None:
        with self.db.transaction() as connection:
            for number in range(start, start + count):
                pm.append(connection, project or self.wp, "event", "controller", body.format(n=number), f"test:{number}", created_at=NOW)


class AppendTests(StoreWorld):
    def test_seq_counts_from_one_and_a_repeated_source_event_writes_nothing(self) -> None:
        with self.db.transaction() as connection:
            self.assertEqual(1, pm.append(connection, self.wp, "operator", "person:alice", "hello", "s:1", refs={"request": "rq-0123456789abcdef"}, created_at=NOW))
            self.assertEqual(2, pm.append(connection, self.wp, "controller", "controller", "second", "s:2", created_at=NOW))
            self.assertIsNone(pm.append(connection, self.wp, "controller", "controller", "again", "s:2", created_at=NOW))
        other = new_id()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,'ACTIVE',?,?)", (other, "Other", "bob", NOW, NOW))
            self.assertEqual(1, pm.append(connection, other, "event", "controller", "same source event, other project", "s:2", created_at=NOW))
        page = ProjectMessages(self.db).page(self.wp)
        self.assertEqual([1, 2], [item["seq"] for item in page["messages"]])
        self.assertEqual({"request": "rq-0123456789abcdef"}, page["messages"][0]["refs"])
        self.assertRegex(page["messages"][0]["message_id"], r"^m-[0-9a-f]{16}$")

    def test_a_long_body_is_kept_whole_and_the_limits_are_enforced(self) -> None:
        body = "é" * 100_000
        with self.db.transaction() as connection:
            pm.append(connection, self.wp, "operator", "person:alice", body, "long", created_at=NOW)
            with self.assertRaises(ValueError):
                pm.append(connection, self.wp, "operator", "person:alice", "x" * 100_001, "too-long")
            with self.assertRaises(ValueError):
                pm.append(connection, self.wp, "operator", "person:alice", "", "empty")
            with self.assertRaises(ValueError):
                pm.append(connection, self.wp, "shout", "person:alice", "x", "kind")
        self.assertEqual(body, ProjectMessages(self.db).page(self.wp)["messages"][0]["body"])
        self.assertEqual(20_000, pm.MAX_ENTRY_CHARS)


class PageTests(StoreWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add(120)
        self.reader = ProjectMessages(self.db)

    def seqs(self, page: dict) -> list[int]:
        return [item["seq"] for item in page["messages"]]

    def test_no_cursor_gives_the_newest_page_ascending(self) -> None:
        page = self.reader.page(self.wp)
        self.assertEqual(list(range(71, 121)), self.seqs(page))
        self.assertEqual((71, 120, 120, True), (page["first_seq"], page["last_seq"], page["latest_seq"], page["has_more"]))
        page = self.reader.page(self.wp, limit=500)
        self.assertEqual(list(range(1, 121)), self.seqs(page), "a limit above 200 is capped at 200, so 120 messages fit")
        self.assertFalse(page["has_more"])

    def test_after_reads_forward_and_before_reads_back(self) -> None:
        page = self.reader.page(self.wp, after=100, limit=10)
        self.assertEqual((list(range(101, 111)), True), (self.seqs(page), page["has_more"]))
        page = self.reader.page(self.wp, after=115, limit=10)
        self.assertEqual((list(range(116, 121)), False), (self.seqs(page), page["has_more"]))
        page = self.reader.page(self.wp, before=50, limit=10)
        self.assertEqual((list(range(40, 50)), True), (self.seqs(page), page["has_more"]))
        page = self.reader.page(self.wp, before=4, limit=10)
        self.assertEqual(([1, 2, 3], False), (self.seqs(page), page["has_more"]))
        page = self.reader.page(self.wp, after=120)
        self.assertEqual(([], None, None, 120, False), (self.seqs(page), page["first_seq"], page["last_seq"], page["latest_seq"], page["has_more"]))

    def test_the_page_never_exceeds_200_and_walking_back_finds_every_message_once(self) -> None:
        self.add(300, start=121)
        self.assertEqual(200, len(self.reader.page(self.wp, limit=200)["messages"]))
        self.assertEqual(200, len(self.reader.page(self.wp, limit=100000)["messages"]))
        seen, before = [], None
        while True:
            page = self.reader.page(self.wp, before=before, limit=75)
            seen = self.seqs(page) + seen
            if not page["has_more"]:
                break
            before = page["first_seq"]
        self.assertEqual(list(range(1, 421)), seen)

    def test_bad_options_are_refused_in_plain_words(self) -> None:
        for kwargs in ({"after": 1, "before": 5}, {"limit": 0}, {"limit": "many"}, {"after": "x"}, {"before": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(pm.MessageInvalid):
                self.reader.page(self.wp, **kwargs)

    def test_a_page_of_another_project_or_a_missing_one_is_empty(self) -> None:
        self.assertEqual([], self.reader.page("pj-" + "0" * 16)["messages"])


class SearchTests(StoreWorld):
    def setUp(self) -> None:
        super().setUp()
        bodies = ["Fix the Login page", "100% done", "snake_case name", "back\\slash", "nothing here", "LOGIN again", "a" * 50 + " needle " + "b" * 50]
        with self.db.transaction() as connection:
            for number, body in enumerate(bodies, 1):
                pm.append(connection, self.wp, "event", "controller", body, f"s:{number}", created_at=NOW)
        self.reader = ProjectMessages(self.db)

    def found(self, query: str, **kwargs: object) -> list[str]:
        return [item["body"] for item in self.reader.search(self.wp, query, **kwargs)["messages"]]

    def test_matching_ignores_case_and_returns_the_newest_first(self) -> None:
        self.assertEqual(["LOGIN again", "Fix the Login page"], self.found("login"))
        self.assertEqual(["LOGIN again"], self.found("login", limit=1))

    def test_percent_underscore_and_backslash_are_plain_text(self) -> None:
        self.assertEqual(["100% done"], self.found("100%"))
        self.assertEqual(["100% done"], self.found("%"), "a bare percent matches only a percent sign, not everything")
        self.assertEqual(["100% done"], self.found("% done"))
        self.assertEqual(["snake_case name"], self.found("e_c"))
        self.assertEqual([], self.found("e_x"), "an underscore is not a wildcard")
        self.assertEqual(["back\\slash"], self.found("back\\"))

    def test_the_query_and_limit_are_bounded(self) -> None:
        for bad in ("", "x" * 201, None, 5, "tab\there"):
            with self.subTest(bad=bad), self.assertRaises(pm.MessageInvalid):
                self.reader.search(self.wp, bad)
        self.assertEqual(5, len(self.found("e", limit=1000)))
        self.assertEqual(2, len(self.found("e", limit=2)))
        with self.assertRaises(pm.MessageInvalid):
            self.reader.search(self.wp, "e", limit=0)
        self.assertEqual(pm.SEARCH_MAX, 50)
        with self.db.transaction() as connection:
            for number in range(8, 80):
                pm.append(connection, self.wp, "event", "controller", f"extra needle {number}", f"s:{number}", created_at=NOW)
        self.assertEqual(50, len(self.found("needle", limit=1000)), "at most 50 are returned")

    def test_search_looks_only_at_the_newest_messages_and_says_so(self) -> None:
        result = self.reader.search(self.wp, "needle")
        self.assertEqual((True, 7), (result["complete"], result["latest_seq"]))
        with unittest.mock.patch.object(pm, "SEARCH_WINDOW", 3):
            near = self.reader.search(self.wp, "needle")
            far = self.reader.search(self.wp, "Fix")
        self.assertEqual((1, False), (len(near["messages"]), near["complete"]), "the newest three messages are looked at: the needle is the newest")
        self.assertEqual(([], False), (far["messages"], far["complete"]), "the first message is outside the window, and the answer says the search was not complete")


class QueryPlanTests(StoreWorld):
    def plan(self, statement: str, *args: object) -> str:
        with closing(sqlite3.connect(self.path)) as connection:
            return " | ".join(str(row[3]) for row in connection.execute("EXPLAIN QUERY PLAN " + statement, args))

    def test_every_read_uses_the_primary_key_and_none_scans_the_table(self) -> None:
        self.add(30)
        for name, statement, args in (("latest", pm.LATEST_SQL, (self.wp,)), ("after", pm.PAGE_AFTER_SQL, (self.wp, 5, 50)), ("before", pm.PAGE_BEFORE_SQL, (self.wp, 25, 50)),
                                      ("newest", pm.PAGE_NEWEST_SQL, (self.wp, 50)), ("search", pm.SEARCH_SQL, (self.wp, 0, "%a%", 20))):
            with self.subTest(read=name):
                plan = self.plan(statement, *args)
                self.assertIn("project_messages", plan)
                self.assertRegex(plan, r"SEARCH project_messages USING (COVERING )?INDEX sqlite_autoindex_project_messages_\d+ \(work_project_id=\?", plan)
                self.assertNotRegex(plan, r"SCAN project_messages")
        self.assertNotIn("USE TEMP B-TREE", self.plan(pm.PAGE_AFTER_SQL, self.wp, 5, 50), "the order is the index order")
        self.assertNotIn("USE TEMP B-TREE", self.plan(pm.PAGE_NEWEST_SQL, self.wp, 50))


class ReadIsolationTests(StoreWorld):
    def test_reads_do_not_wait_for_a_writer_and_write_nothing(self) -> None:
        self.add(10)
        before = json.dumps(self.rows())
        holder = sqlite3.connect(self.path, isolation_level=None)
        self.addCleanup(holder.close)
        holder.execute("BEGIN IMMEDIATE")
        started = time.monotonic()
        reader = ProjectMessages(self.db)
        reader.page(self.wp)
        reader.page(self.wp, before=5)
        reader.search(self.wp, "message")
        reader.latest_seq(self.wp)
        self.assertLess(time.monotonic() - started, 3.0)
        holder.execute("ROLLBACK")
        self.assertEqual(before, json.dumps(self.rows()))

    def test_a_read_runs_no_statement_that_changes_anything(self) -> None:
        self.add(10)
        statements: list[str] = []
        real_connect = self.db.connect

        def traced(*args, **kwargs):
            connection = real_connect(*args, **kwargs)
            connection.set_trace_callback(statements.append)
            return connection
        def counts():
            return [len(rows) for rows in self.rows()]
        before, cursors = counts(), self.rows()[1]
        with unittest.mock.patch.object(self.db, "connect", traced):
            reader = ProjectMessages(self.db)
            reader.page(self.wp)
            reader.page(self.wp, after=3, limit=4)
            reader.page(self.wp, before=8)
            reader.search(self.wp, "message")
            reader.latest_seq(self.wp)
        self.assertTrue(any(text.lstrip().upper().startswith("SELECT") for text in statements), "the reads were traced")
        writes = [text for text in statements if text.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER", "PRAGMA WRITABLE")) or "BEGIN IMMEDIATE" in text.upper()]
        self.assertEqual([], writes)
        self.assertEqual((before, cursors), (counts(), self.rows()[1]), "no row and no cursor changed")
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(0, connection.total_changes)

    def rows(self) -> list:
        with closing(sqlite3.connect(self.path)) as connection:
            return [connection.execute(f"SELECT * FROM {table}").fetchall() for table in ("project_messages", "project_projector_cursors", "work_projects")]


# ====================================================================================================== the projector
class ProjectorWorld(ProjectWorld):
    """Alice has one request, planned and confirmed (one task).  Events are added to the controller's own records, as the controller would write them, and projected."""

    def setUp(self) -> None:
        super().setUp()
        self.asked = self.ask("alice-phone", "Tidy the docs")
        self.request_id = self.asked["request_id"]
        self.tasks = self.confirm("alice-phone", self.asked)
        self.task = self.tasks[0]
        self.project = self.sql("SELECT work_project_id FROM work_project_requests WHERE request_id=?", self.request_id)[0][0]
        self.projector = self.service.project_projector
        self.alice = self.account_ids["Alice"]

    # ---- the records the controller would have written
    def audit_row(self, event_type: str, *, task: str | None = None, **details: object) -> int:
        with self.db.transaction() as connection:
            return self.db.audit(connection, actor="controller", event_type=event_type, reason="test", controller_version="test", policy_version="test", task_id=task, details=dict(details))

    def raw(self, statement: str, *args: object) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute(statement, args)
            connection.commit()

    def messages(self, project: str | None = None) -> list[dict]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            return [dict(row) for row in connection.execute("SELECT * FROM project_messages WHERE work_project_id=? ORDER BY seq", (project or self.project,))]

    def by_source(self, source: str, project: str | None = None) -> dict:
        found = [item for item in self.messages(project) if item["source_event"] == source]
        self.assertEqual(1, len(found), f"{source}: {[m['source_event'] for m in self.messages(project)]}")
        return found[0]

    def project_rows(self) -> dict:
        self.projector.run_once()
        return {item["source_event"]: item for item in self.messages()}

    def write_request(self, **fields: object) -> str:
        request_id = "rq-" + uuid.uuid4().hex[:16]
        record = {"schema": SCHEMA, "request_id": request_id, "principal_id": "alice-phone", "text": "An old request", "risk": "LOW", "repository_id": None, "created_at": "2026-01-01T00:00:00+00:00",
                  "state": "ANSWERED", "state_at": "2026-01-01T00:00:00+00:00", "kind": "QUESTION", "history": [], **fields}
        flow = self.service._requests()
        flow._directory(create=True)
        _write(flow._path(request_id), record, replace=False)
        return request_id


class MappingTableTests(ProjectorWorld):
    """One row of the module's mapping table per case: the source, the kind, the author and the fixed sentence."""

    def expect(self, audit_id: int, kind: str, text: str, *, author: str = "controller", refs: dict | None = None) -> None:
        self.projector.run_once()
        message = self.by_source(f"audit:{audit_id}")
        self.assertEqual((kind, author, text), (message["kind"], message["author"], message["body"]))
        self.assertEqual(0, message["model_text"])
        if refs is not None:
            self.assertEqual(refs, json.loads(message["refs_json"]))

    def test_the_request_text_is_the_first_operator_message(self) -> None:
        self.projector.run_once()
        first = self.messages()[0]
        self.assertEqual(("operator", f"person:{self.alice}", "Tidy the docs", f"request:{self.request_id}:text"), (first["kind"], first["author"], first["body"], first["source_event"]))
        self.assertEqual({"request": self.request_id}, json.loads(first["refs_json"]))

    def test_each_request_event_has_its_sentence(self) -> None:
        cases = (("REQUEST_SORTED", {"kind": "WORK"}, WORDING["sorted_work"]), ("REQUEST_SORTED", {"kind": "QUESTION"}, WORDING["sorted_question"]),
                 ("REQUEST_SORT_UNAVAILABLE", {}, WORDING["sort_unavailable"]), ("REQUEST_ANSWERED", {}, WORDING["answered"]), ("REQUEST_ANSWER_FAILED", {}, WORDING["answer_failed"]),
                 ("REQUEST_CANCELLED", {}, WORDING["cancelled"]), ("REQUEST_SWITCHED", {"kind": "WORK"}, WORDING["switched_work"]),
                 ("REQUEST_SWITCHED", {"kind": "QUESTION"}, WORDING["switched_question"]), ("REQUEST_CLOUD_ALLOWED", {}, WORDING["cloud_allowed"]),
                 ("REQUEST_CLOUD_REVOKED", {}, WORDING["cloud_revoked"]), ("REQUEST_CLARIFICATION_ANSWERED", {}, WORDING["clarification_answered"]),
                 ("REQUEST_REPLANNED", {}, WORDING["replanned"]), ("REQUEST_REPLAN_CONFIRMED", {}, WORDING["replan_confirmed"]),
                 ("REQUEST_ANALYSIS_SKIPPED", {}, WORDING["analysis_skipped"]),
                 ("REQUEST_PLANNING_NOT_STARTED", {}, WORDING["planning_not_started"]),      # (FC-33.4a; the facts in the event add a sentence each, never request or error text)
                 ("REQUEST_PLANNING_NOT_STARTED", {"discarded": True}, WORDING["planning_not_started"] + " " + WORDING["planning_not_started_discarded"]),
                 *(("REQUEST_PLANNING_NOT_STARTED", {"plans_left": [kind]}, WORDING["planning_not_started"] + " " + WORDING[f"planning_not_started_left_{kind}"]) for kind in ("ready", "planning", "confirmed", "unknown")),
                 ("REQUEST_PLANNING_NOT_STARTED", {"discarded": True, "plans_left": ["ready", "confirmed"]},
                  WORDING["planning_not_started"] + " " + WORDING["planning_not_started_discarded"] + " " + WORDING["planning_not_started_left_ready"] + " " + WORDING["planning_not_started_left_confirmed"]))
        for event, details, text in cases:
            with self.subTest(event=event, details=details):
                audit_id = self.audit_row(event, request_id=self.request_id, **details)
                self.expect(audit_id, "controller", text, refs={"request": self.request_id})

    def test_a_confirmed_plan_says_so_and_places_the_plan_and_links_the_repository_once(self) -> None:
        confirmed = [row for row in self.audit("REQUEST_CONFIRMED") if json.loads(row["details_json"])["request_id"] == self.request_id]
        self.projector.run_once()
        message = self.by_source(f"audit:{confirmed[0]['audit_id']}")
        self.assertEqual(("controller", WORDING["confirmed"]), (message["kind"], message["body"]))
        self.assertEqual([REPOSITORY], WorkProjects(self.db).current_repositories(self.project))
        self.assertEqual([("request", "controller")], self.sql("SELECT source,actor FROM work_project_repositories WHERE work_project_id=?", self.project))
        plan_id = json.loads(confirmed[0]["details_json"])["objective_plan_id"]
        self.assertEqual([(plan_id, self.request_id, self.project)], self.sql("SELECT plan_id,request_id,work_project_id FROM work_project_plans"))
        # a person unlinks it; running again puts nothing back
        self.assertEqual(200, self.intent("alice-phone", "work_project.repository_unlink", self.project, repository_id=REPOSITORY)[0])
        self.audit_row("REQUEST_CONFIRMED", request_id=self.request_id, objective_plan_id=plan_id)
        self.projector.run_once()
        self.assertEqual([], WorkProjects(self.db).current_repositories(self.project))

    def test_each_task_state_has_its_sentence_naming_the_step(self) -> None:
        objective = "Update the docs"      # (FC-33.2: a step is named by its name - here the plan step's title - not by its objective)
        cases = (("RUNNING", "step_running"), ("HUMAN_APPROVAL_REQUIRED", "step_review"), ("PUBLICATION_REVIEW_REQUIRED", "step_review"), ("ACCEPTED", "step_accepted"),
                 ("READY_FOR_MANUAL_PUBLICATION", "step_publish"), ("FAILED", "step_failed"), ("CANCELED", "step_cancelled"), ("REWORK", "step_rework"))
        for state, key in cases:
            with self.subTest(state=state):
                audit_id = self.audit_row("TASK_STATE_CHANGED", task=self.task, **{"from": "QUEUED", "to": state})
                self.expect(audit_id, "event", WORDING[key].format(objective=objective), refs={"request": self.request_id, "task": self.task})
        before = len(self.messages())
        self.audit_row("TASK_STATE_CHANGED", task=self.task, **{"from": "QUEUED", "to": "READY"})      # (a state the table does not name is ignored)
        self.projector.run_once()
        self.assertEqual(before, len(self.messages()))

    def stopped_refs(self) -> dict:
        return {"request": self.request_id, "task": self.task, "stopped_step": "yes"}

    def test_a_step_that_stopped_with_attempts_left_does_not_say_its_retries_are_used_up(self) -> None:
        self.raw("UPDATE tasks SET current_attempt=1, attempt_limit=3 WHERE task_id=?", self.task)
        audit_id = self.audit_row("RETRY_DECISION_RECORDED", task=self.task, action="FAIL", failure_class="FAILED_DETERMINISTIC_CHECK")
        self.expect(audit_id, "event", WORDING["step_stopped"].format(objective="Update the docs", attempt=1, limit=3), refs=self.stopped_refs())
        self.assertNotIn("used up", WORDING["step_stopped"])

    def test_a_runner_that_ended_with_no_result_says_so_and_that_there_is_nothing_to_review(self) -> None:
        self.raw("UPDATE tasks SET current_attempt=1, attempt_limit=3 WHERE task_id=?", self.task)
        audit_id = self.audit_row("RETRY_DECISION_RECORDED", task=self.task, action="FAIL", failure_class="MISSING_RESULT")
        self.expect(audit_id, "event", "The agent stopped without returning a result (attempt 1 of 3), so there is nothing to review: Update the docs. Retry it with direction or cancel it.", refs=self.stopped_refs())

    def test_a_runner_with_no_result_and_no_attempts_left_says_the_attempts_are_gone(self) -> None:
        self.raw("UPDATE tasks SET current_attempt=3, attempt_limit=3 WHERE task_id=?", self.task)
        audit_id = self.audit_row("RETRY_DECISION_RECORDED", task=self.task, action="FAIL", failure_class="MISSING_RESULT")
        self.expect(audit_id, "event", WORDING["step_no_result_spent"].format(objective="Update the docs", attempt=3, limit=3), refs=self.stopped_refs())

    def test_the_stopped_step_line_carries_its_buttons_in_the_dashboard(self) -> None:
        script = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "dashboard.js").read_text(encoding="utf-8")
        block = script[script.index("refs.stopped_step==='yes'"):]
        block = block[:block.index("kind==='decision'")]
        for intent in ("task.retry_with_directions", "task.cancel"):
            self.assertIn(f"intent:'{intent}'", block)
        self.assertEqual(STOPPED_STEP_REF, "stopped_step")

    def test_a_spent_retry_budget_says_the_step_waits_for_a_person(self) -> None:
        self.raw("UPDATE tasks SET current_attempt=3, attempt_limit=3 WHERE task_id=?", self.task)
        audit_id = self.audit_row("RETRY_DECISION_RECORDED", task=self.task, action="FAIL", failure_class="FAILED_DETERMINISTIC_CHECK")
        self.expect(audit_id, "event", WORDING["step_budget_spent"].format(objective="Update the docs"), refs=self.stopped_refs())
        before = len(self.messages())
        self.audit_row("RETRY_DECISION_RECORDED", task=self.task, action="RETRY", failure_class="TIMEOUT")      # (a retry that is coming says nothing new)
        self.projector.run_once()
        self.assertEqual(before, len(self.messages()))

    def test_a_direction_is_an_operator_message_with_its_full_text(self) -> None:
        note = "Please also update the README.\n" + "More detail. " * 400
        self.raw("INSERT INTO request_directions(direction_id,request_id,sequence,principal_id,note,interrupt_requested,created_at) VALUES('dir-0123456789abcdef',?,1,'alice-phone',?,0,?)", self.request_id, note, NOW)
        self.projector.run_once()
        message = self.by_source("direction:dir-0123456789abcdef")
        self.assertEqual(("operator", f"person:{self.alice}", note), (message["kind"], message["author"], message["body"]))
        self.assertEqual({"request": self.request_id, "direction": "dir-0123456789abcdef"}, json.loads(message["refs_json"]))

    def test_a_hold_and_a_release_are_events_with_the_reason(self) -> None:
        for kind, mode, reason, key in (("HOLD", "FINISH_STEP", "wait for the review", "hold_finish"), ("HOLD", "INTERRUPT", "stop now", "hold_interrupt"), ("RELEASE", None, "go on", "hold_release")):
            with self.subTest(kind=kind, mode=mode):
                self.raw("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,?,?,?,'alice-phone','intent-1',?)", self.task, kind, mode, reason, NOW)
                event_id = self.sql("SELECT MAX(event_id) FROM task_hold_events")[0][0]
                self.projector.run_once()
                message = self.by_source(f"hold:{event_id}")
                self.assertEqual(("event", "controller", WORDING[key].format(reason=reason)), (message["kind"], message["author"], message["body"]))
                self.assertEqual({"request": self.request_id, "task": self.task}, json.loads(message["refs_json"]))

    def review_row(self, number: int, decision: str, findings: list[str]) -> int:
        """A review decision as the controller writes it (its payload is replayed when the database is opened, so the digest must be right)."""
        from forgecommand.environment_contracts import canonical_json_bytes, payload_sha256
        fields = ("decision_id", "plan_id", "task_id", "attempt_id", "policy_id", "policy_digest", "rule_id", "mode", "independence_basis", "reviewer_capability_id", "reviewer_endpoint_id",
                  "reviewer_url_digest", "reviewer_adapter_id", "reviewer_adapter_digest", "reviewer_provider", "reviewer_served_model_id", "reviewer_machine_id", "reviewer_session_id",
                  "executor_session_id", "executor_identity_digest", "reviewer_identity_digest", "request_digest", "output_digest", "evidence_digest", "decision", "failure_class", "escalated", "human_gated")
        body = {name: None for name in fields}
        body.update(decision_id=f"rd-{number}", plan_id="plan", task_id=self.task, attempt_id=f"attempt-{number}", policy_id="policy", policy_digest="b" * 64, rule_id="rule", mode="CROSS_MODEL",
                    independence_basis="LEGACY_IDENTITY", reviewer_served_model_id="reviewer-model-x", request_digest="c" * 64, evidence_digest="d" * 64, decision=decision,
                    escalated=1 if decision == "ESCALATE" else 0, human_gated=1 if decision == "ESCALATE" else 0, findings=findings, created_at=NOW)
        columns = [*fields, "created_at"]
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute(f"INSERT INTO review_decisions(payload_sha256,payload_json,findings_json,{','.join(columns)}) VALUES(?,?,?,{','.join('?' for _ in columns)})",
                               (payload_sha256(body), canonical_json_bytes(body).decode("utf-8"), json.dumps(findings, sort_keys=True, separators=(",", ":")), *(body[name] for name in columns)))
            connection.commit()
        return int(self.sql("SELECT MAX(sequence_id) FROM review_decisions")[0][0])

    def test_an_automated_review_is_a_controller_message_with_the_first_finding(self) -> None:
        for number, (decision, findings, text) in enumerate((("PASS", [], WORDING["review_pass"]),
                                                              ("REWORK", ["The change misses a test.", "second"], WORDING["review_rework"].format(finding="The change misses a test.")),
                                                              ("ESCALATE", [], WORDING["review_escalate"].format(finding="no detail was recorded."))), 1):
            with self.subTest(decision=decision):
                sequence = self.review_row(number, decision, findings)
                self.projector.run_once()
                message = self.by_source(f"review:{sequence}")
                self.assertEqual(("controller", "controller", text), (message["kind"], message["author"], message["body"]))
                self.assertEqual({"request": self.request_id, "task": self.task, "attempt": f"attempt-{number}"}, json.loads(message["refs_json"]))

    def test_an_agents_question_is_model_text_and_redacted_and_the_answer_is_an_event(self) -> None:
        question_id = "question-" + "a" * 40
        self.raw("INSERT INTO runtime_questions(question_id,runner_id,task_id,attempt_id,dispatch_id,session_id,callback_id,question,state,answer,created_at,expires_at,replied_at,replied_by) "
                 "VALUES(?,'runner-1',?,'attempt-q','dispatch-q','session-q','callback-q',?,'ANSWERED','Use the staging key',?,?,?,'alice-phone')", question_id, self.task,
                 f"Which key should I use? I found {SECRET} in the file.", NOW, NOW, NOW)
        asked = self.audit_row("AGENT_QUESTION_ASKED", task=self.task, question_id=question_id)
        answered = self.audit_row("AGENT_QUESTION_ANSWERED", task=self.task, question_id=question_id)
        self.projector.run_once()
        question = self.by_source(f"question:{question_id}:asked")
        self.assertEqual(("event", f"agent:{self.task}", 1, "Which key should I use? I found [redacted] in the file."), (question["kind"], question["author"], question["model_text"], question["body"]))
        self.assertNotIn(SECRET, json.dumps(self.messages()))
        reply = self.by_source(f"question:{question_id}:answered")
        self.assertEqual(("event", f"person:{self.alice}", 0, WORDING["agent_answered"].format(answer="Use the staging key")), (reply["kind"], reply["author"], reply["model_text"], reply["body"]))
        self.assertTrue(asked < answered)

    def test_a_rename_is_a_controller_message_from_the_project_event(self) -> None:
        self.assertEqual(200, self.intent("alice-phone", "work_project.rename", self.project, name="Docs cleanup")[0])
        event_id = self.sql("SELECT event_id FROM work_project_events WHERE kind='RENAMED'")[0][0]
        message = self.by_source(f"project_event:{event_id}")
        self.assertEqual(("controller", "controller", WORDING["renamed"].format(old="Tidy the docs", new="Docs cleanup")), (message["kind"], message["author"], message["body"]))

    def test_every_sentence_of_the_wording_table_is_covered_and_free_of_names(self) -> None:
        exercised = {"sorted_work", "sorted_question", "sort_unavailable", "answered", "answer_failed", "cancelled", "switched_work", "switched_question", "cloud_allowed", "cloud_revoked",
                     "analysis_skipped", "clarification_answered", "confirmed", "replanned", "replan_confirmed", "step_running", "step_review", "step_accepted", "step_publish", "step_failed", "step_cancelled",
                     "step_rework", "step_sent_back", "step_budget_spent", "agent_answered", "hold_finish", "hold_interrupt", "hold_release", "review_pass", "review_rework", "review_escalate", "renamed",
                     "instruction_started", "instruction_applied", "instruction_withdrawn", "instruction_access_lost", "instruction_project_inactive", "instruction_refused",
                     "instruction_hold_prompt", "instruction_hold_prompt_one", "instruction_hold_queued",      # (tested in test_project_instructions)
                     "decision_answered", "decision_superseded", "decision_expired", "plan_prompt", "clarification_prompt", "agent_prompt", "recommended_label", "alternative_label", "recommended_description", "alternative_description",      # (tested in test_decisions)
                     "project_paused", "project_resumed", "project_ended", "project_continued",      # (tested in test_work_project_controls)
                     "project_archived", "project_unarchived", "project_deleted", "project_recovered",      # (tested in test_work_project_lifecycle)
                     "group_joined", "group_left", "group_gone", "group_links_capped",      # (tested in test_work_project_subjects)
                     "group_follow_backfill",      # (tested in test_group_follow_backfill)
                     "step_approved_shadow", "approved_with_direction", "approval_direction_failed",      # (tested in test_approve_with_direction)
                     "decision_ended",      # (tested in test_end_then_archive)
                     "step_stopped", "step_no_result", "step_no_result_spent",      # (tested above: test_a_step_that_stopped_with_attempts_left..., test_a_runner_that_ended_with_no_result...)
                     "agent_answer_unused", "decision_answered_above",      # (tested in test_answer_from_chat)
                     "planning_not_started", "planning_not_started_discarded", "planning_not_started_left_ready", "planning_not_started_left_planning", "planning_not_started_left_confirmed",
                     "planning_not_started_left_unknown", "decision_unused"}      # (tested in test_planning_recovery, and all but the last in the mapping table here)
        self.assertEqual(exercised, set(WORDING), "a sentence was added or removed: add or remove its test row")
        text = " ".join(WORDING.values()).lower()
        for word in ("claude", "codex", "opus", "sonnet", "haiku", "gpt", "openai", "anthropic", "colour", "behaviour", "cancelled", "organisation", "recognise"):
            self.assertNotIn(word, text)      # (neutral wording; American English)


class ProjectorStopTests(ProjectorWorld):
    def test_stop_waits_for_a_pass_recorded_but_not_yet_started(self) -> None:
        """STATE-TEARDOWN repair: a stop() between start_sweep() recording the pass thread and starting it neither raises nor leaves the pass running; nothing is started afterwards."""
        def begin() -> None:
            self.assertTrue(self.projector.start_sweep())

        self.assertTrue(stop_between_record_and_start(self, begin, self.projector.stop, self.projector, "_gate", "forgecommand-project-projector"))
        self.assertFalse(self.projector.start_sweep())


class RedactionTests(ProjectorWorld):
    def test_quoted_free_text_is_redacted_in_a_hold_reason_and_a_finding(self) -> None:
        self.raw("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,'HOLD','FINISH_STEP',?,'alice-phone','i',?)", self.task, f"the key is {SECRET}", NOW)
        self.projector.run_once()
        self.assertNotIn(SECRET, json.dumps(self.messages()))
        self.assertIn("[redacted]", " ".join(item["body"] for item in self.messages()))

    def test_a_request_text_and_a_direction_are_redacted_too(self) -> None:
        self.raw("INSERT INTO request_directions(direction_id,request_id,sequence,principal_id,note,interrupt_requested,created_at) VALUES('dir-1111111111111111',?,1,'alice-phone',?,0,?)", self.request_id, f"use {SECRET}", NOW)
        self.projector.run_once()
        self.assertNotIn(SECRET, json.dumps(self.messages()))


class PlacementTests(ProjectorWorld):
    def test_an_event_for_a_request_not_linked_yet_waits_and_is_placed_when_it_is(self) -> None:
        other = "rq-" + "b" * 16
        audit_id = self.audit_row("REQUEST_CANCELLED", request_id=other)
        self.projector.run_once()
        self.assertEqual(0, pm.unplaced_count(self.db))
        self.assertEqual(audit_id - 1, self.sql("SELECT position FROM project_projector_cursors WHERE source='audit:floor'")[0][0], "the cursor stays just before the row that waits")
        later = self.audit_row("REQUEST_CANCELLED", request_id=self.request_id)
        self.projector.run_once()
        self.by_source(f"audit:{later}")      # (rows after the waiting one are still projected)
        WorkProjects(self.db).register_submitted(other, self.project, "Another request", self.alice, "test")
        self.projector.run_once()
        self.by_source(f"audit:{audit_id}")
        self.assertEqual(self.sql("SELECT position FROM project_projector_cursors WHERE source='audit'")[0][0], self.sql("SELECT position FROM project_projector_cursors WHERE source='audit:floor'")[0][0])
        self.assertEqual(0, pm.unplaced_count(self.db))

    def test_a_row_that_cannot_be_placed_after_1000_newer_rows_is_skipped_and_counted(self) -> None:
        stuck = self.audit_row("REQUEST_CANCELLED", request_id="rq-" + "c" * 16)
        self.projector.run_once()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.executemany("INSERT INTO audit_events(occurred_at,actor,event_type,reason,policy_version,controller_version,details_json) VALUES('2026-10-26T00:00:00+00:00','x','NOISE','n','p','c','{}')",
                                   [() for _ in range(1001)])
            connection.commit()
        for _ in range(8):      # (each pass reads at most 500 rows of a source, so catching up takes a few)
            self.projector.run_once()
        self.assertEqual(1, pm.unplaced_count(self.db))
        self.assertEqual(self.sql("SELECT position FROM project_projector_cursors WHERE source='audit'")[0][0], self.sql("SELECT position FROM project_projector_cursors WHERE source='audit:floor'")[0][0])
        count = len(self.messages())
        self.projector.run_once()
        self.assertEqual((1, count), (pm.unplaced_count(self.db), len(self.messages())), "it is skipped once, not counted again")
        self.assertGreater(stuck, 0)

    def test_a_task_that_is_in_no_plan_is_ignored_not_counted(self) -> None:
        self.controller.add_task(task_id="T-loose", repository_id=REPOSITORY, objective="a task added from the command line", risk_class="LOW")
        self.audit_row("TASK_STATE_CHANGED", task="T-loose", **{"from": "QUEUED", "to": "RUNNING"})
        self.projector.run_once()
        self.assertEqual(0, pm.unplaced_count(self.db))
        self.assertEqual(self.sql("SELECT position FROM project_projector_cursors WHERE source='audit'")[0][0], self.sql("SELECT position FROM project_projector_cursors WHERE source='audit:floor'")[0][0])

    def test_a_task_of_a_plan_is_placed_through_the_request_plan_link_before_the_confirmed_event_is_seen(self) -> None:
        self.assertEqual([], self.sql("SELECT 1 FROM work_project_plans"), "nothing has been projected yet")
        with self.db.transaction() as connection:
            self.assertEqual((self.project, self.request_id), self.projector._task_project(connection, self.task))
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_project_plans")[0][0], "placing a task records its plan")

    def test_events_of_another_project_do_not_land_in_this_one(self) -> None:
        second = self.ask("alice-phone", "A different piece of work")
        other_project = self.sql("SELECT work_project_id FROM work_project_requests WHERE request_id=?", second["request_id"])[0][0]
        self.assertNotEqual(self.project, other_project)
        audit_id = self.audit_row("REQUEST_CANCELLED", request_id=second["request_id"])
        self.projector.run_once()
        self.by_source(f"audit:{audit_id}", other_project)
        self.assertNotIn(f"audit:{audit_id}", [item["source_event"] for item in self.messages()])


class IdempotenceTests(ProjectorWorld):
    def snapshot(self) -> tuple:
        with closing(sqlite3.connect(self.db.path)) as connection:
            return tuple(tuple(connection.execute(f"SELECT * FROM {table} ORDER BY 1,2").fetchall()) for table in ("project_messages", "work_project_plans", "work_project_repositories", "work_project_requests", "work_projects"))

    def test_running_again_adds_nothing(self) -> None:
        self.audit_row("TASK_STATE_CHANGED", task=self.task, **{"from": "QUEUED", "to": "RUNNING"})
        self.raw("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,'HOLD','FINISH_STEP','pause','alice-phone','i',?)", self.task, NOW)
        first = self.projector.run_once()
        self.assertGreater(first["messages"], 0)
        state = self.snapshot()
        cursors = self.sql("SELECT source,position FROM project_projector_cursors ORDER BY source")
        for _ in range(3):
            again = self.projector.run_once()
            self.assertEqual((0, 0), (again["messages"], again["linked"]))
        self.assertEqual(state, self.snapshot())
        self.assertEqual(cursors, self.sql("SELECT source,position FROM project_projector_cursors ORDER BY source"))

    def test_emptying_the_message_tables_and_running_again_gives_the_same_messages(self) -> None:
        self.audit_row("TASK_STATE_CHANGED", task=self.task, **{"from": "QUEUED", "to": "RUNNING"})
        self.audit_row("REQUEST_ANSWERED", request_id=self.request_id)
        self.raw("INSERT INTO request_directions(direction_id,request_id,sequence,principal_id,note,interrupt_requested,created_at) VALUES('dir-2222222222222222',?,1,'alice-phone','Also the README',0,?)", self.request_id, NOW)
        self.raw("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,'HOLD','FINISH_STEP','pause','alice-phone','i',?)", self.task, NOW)
        self.assertEqual(200, self.intent("alice-phone", "work_project.rename", self.project, name="Renamed")[0])
        self.projector.run_once()

        def content() -> dict:
            return {(item["source_event"], item["kind"], item["author"], item["body"], item["refs_json"]) for item in self.messages()}
        before = content()
        self.assertGreaterEqual(len(before), 6)
        with closing(sqlite3.connect(self.db.path)) as connection:      # empty the message tables: the immutability trigger is lifted for this test and put back exactly as it was
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE name='project_messages_no_delete'").fetchone()[0]
            connection.execute("DROP TRIGGER project_messages_no_delete")
            connection.execute("DELETE FROM project_messages")
            connection.execute("DELETE FROM project_projector_cursors")
            connection.execute(trigger)
            connection.commit()
        self.assertEqual(set(), content())
        self.projector.run_once()
        self.assertEqual(before, content())


class LinkerTests(ProjectorWorld):
    def test_a_request_from_before_work_projects_gets_a_project_of_its_own_owned_by_its_asker(self) -> None:
        request_id = self.write_request(text="Old work\nwith detail", repository_id=REPOSITORY)
        self.assertEqual({"linked": 1}, {"linked": self.projector.run_once()["linked"]})
        project, source = self.sql("SELECT work_project_id,source FROM work_project_requests WHERE request_id=?", request_id)[0]
        self.assertEqual("backfill", source)
        self.assertEqual(("Old work", self.alice, "2026-01-01T00:00:00+00:00"), self.sql("SELECT name,owner_id,created_at FROM work_projects WHERE work_project_id=?", project)[0])
        self.assertEqual([(REPOSITORY, "backfill")], self.sql("SELECT repository_id,source FROM work_project_repositories WHERE work_project_id=?", project))
        first = self.messages(project)[0]
        self.assertEqual(("operator", f"person:{self.alice}", "Old work\nwith detail"), (first["kind"], first["author"], first["body"]))

    def test_a_group_request_links_every_member_repository(self) -> None:
        request_id = self.write_request(group={"group_id": "g", "created_event": 1, "members": [REPOSITORY, "acme/second"]})
        self.projector.run_once()
        project = self.sql("SELECT work_project_id FROM work_project_requests WHERE request_id=?", request_id)[0][0]
        self.assertEqual(sorted([REPOSITORY, "acme/second"]), WorkProjects(self.db).current_repositories(project))

    def test_an_interrupted_submit_is_repaired_into_the_project_the_file_names(self) -> None:
        named = new_id()
        request_id = self.write_request(work_project_id=named, text="Half-submitted")
        self.assertEqual([], self.sql("SELECT 1 FROM work_project_requests WHERE request_id=?", request_id))
        self.projector.run_once()
        self.assertEqual([(named, "submit")], self.sql("SELECT work_project_id,source FROM work_project_requests WHERE request_id=?", request_id))
        self.assertEqual(("Half-submitted", self.alice), self.sql("SELECT name,owner_id FROM work_projects WHERE work_project_id=?", named)[0])
        self.assertEqual([], self.sql("SELECT 1 FROM work_project_repositories WHERE work_project_id=?", named), "a repair adds no repository: the confirmed plan does")
        second = self.write_request(work_project_id=named, text="Second half-submitted")      # (an existing project is joined, not recreated)
        self.projector.run_once()
        self.assertEqual(named, self.sql("SELECT work_project_id FROM work_project_requests WHERE request_id=?", second)[0][0])
        self.assertEqual(1, self.sql("SELECT COUNT(*) FROM work_projects WHERE work_project_id=?", named)[0][0])

    def test_250_existing_requests_each_get_exactly_one_project_in_two_passes_and_it_is_idempotent(self) -> None:
        ids = [self.write_request(text=f"Old request {number}") for number in range(250)]
        known = self.sql("SELECT COUNT(*) FROM work_project_requests")[0][0]
        first = self.projector.run_once()["linked"]
        second = self.projector.run_once()["linked"]
        self.assertEqual((pm.LINKS_PER_PASS, 250 - pm.LINKS_PER_PASS), (first, second))
        third = self.projector.run_once()["linked"]
        self.assertEqual(0, third)
        rows = self.sql("SELECT request_id,work_project_id FROM work_project_requests")
        self.assertEqual(known + 250, len(rows))
        mapped = {request: project for request, project in rows if request in ids}
        self.assertEqual(250, len(mapped))
        self.assertEqual(250, len(set(mapped.values())), "one work project for each request, not one per repository")
        self.assertEqual(250, self.sql("SELECT COUNT(*) FROM work_projects WHERE work_project_id IN (%s)" % ",".join("?" * 250), *mapped.values())[0][0])
        before = self.sql("SELECT COUNT(*) FROM work_projects")[0][0]
        self.projector.run_once()
        self.assertEqual(before, self.sql("SELECT COUNT(*) FROM work_projects")[0][0])

    def test_an_unreadable_request_file_is_skipped_and_the_rest_are_linked(self) -> None:
        good = self.write_request(text="Readable")
        flow = self.service._requests()
        (flow._directory() / ("rq-" + "e" * 16 + ".json")).write_text("not json", encoding="utf-8")
        self.projector.run_once()
        self.assertEqual(1, len(self.sql("SELECT 1 FROM work_project_requests WHERE request_id=?", good)))
        self.assertEqual([], self.sql("SELECT 1 FROM work_project_requests WHERE request_id=?", "rq-" + "e" * 16))


class NoModelTests(ProjectorWorld):
    def test_projection_calls_no_model(self) -> None:
        calls = self.codex.complete.call_count + self.local_planner.complete.call_count
        self.audit_row("REQUEST_ANSWERED", request_id=self.request_id)
        self.write_request(text="old")
        self.projector.run_once()
        self.assertEqual(calls, self.codex.complete.call_count + self.local_planner.complete.call_count)


if __name__ == "__main__":
    unittest.main()
