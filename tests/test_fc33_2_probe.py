"""FC-33.2 tester probe: tries to break task names, approve with direction, Status thread links, migration 078 and the docs.

A test named ``test_defect_*`` demonstrates a suspected defect; the others are checks that should hold.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module
from forgecommand import task_names
from forgecommand.database import Database
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests import test_approve_with_direction as approvals
from forgecommand import project_messages as pm
from tests.account_world import LevelWorld
from tests.group_world import GroupWorld
from tests.schema_downgrade import drop_schema78_objects
from tests.intent_world import REPOSITORY
from tests.test_plan_checks import PlanningWorld
from tests.test_request_flow import sorted_as
from tests.test_work_project_purge import open_purge

REPO = Path(__file__).resolve().parent.parent
TEMPLATES = REPO / "src" / "forgecommand" / "templates"
NOW = "2026-10-29T10:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def pj(number: int) -> str:
    return f"pj-{number:016x}"


def rq(number: int) -> str:
    return f"rq-{number:016x}"


DELETED = "2026-01-01T00:00:00+00:00"
DUE = "2026-01-02T00:00:00+00:00"      # the deletion plus one day of retention


def delete_and_open_purge(connection: sqlite3.Connection, project: str) -> None:
    """A project deleted long ago (no recovery days left) with its purge recorded: the state migration 074's guard requires."""
    connection.execute("UPDATE work_projects SET state='DELETED', deleted_at=?, retention_days=1 WHERE work_project_id=?", (DELETED, project))
    open_purge(connection, project, due=DUE, started=NOW)


class ClaimProbe(unittest.TestCase):
    """Names claimed directly through ``task_names.allocate`` on a real schema-78 database."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        self.database = Database(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            for project in (1, 2):
                connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,?,?,?)",
                                   (pj(project), f"p{project}", "owner", "ACTIVE", NOW, NOW))
            for request, project in ((1, 1), (2, 1), (3, 2)):
                connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,?)", (rq(request), pj(project), NOW, "submit"))
            connection.commit()
        self.counter = 0

    def claim(self, request: int, title: str | None, objective: str = "objective") -> str:
        self.counter += 1
        with self.database.transaction() as connection:
            return task_names.allocate(connection, f"T-{self.counter:04d}", rq(request), title, objective)

    def allocations(self, project: int) -> list[str]:
        with closing(sqlite3.connect(self.path)) as connection:
            return sorted(str(row[0]) for row in connection.execute("SELECT display_name FROM task_name_allocations WHERE work_project_id=?", (pj(project),)))

    def test_three_same_titles_across_two_requests_of_one_project_are_told_apart(self) -> None:
        got = [self.claim(1, "Same"), self.claim(2, "Same"), self.claim(1, "Same")]
        self.assertEqual(["Same", "Same (2)", "Same (3)"], got)
        self.assertEqual(["Same", "Same (2)", "Same (3)"], self.allocations(1))

    def test_the_same_title_in_another_project_stays_plain_in_each(self) -> None:
        self.assertEqual("Same", self.claim(1, "Same"))
        self.assertEqual("Same", self.claim(3, "Same"))
        self.assertEqual("Same (2)", self.claim(2, "Same"))
        self.assertEqual(["Same"], self.allocations(2))

    def test_a_title_that_already_ends_in_2_in_brackets_never_collides_with_a_suffix(self) -> None:
        self.assertEqual("Foo (2)", self.claim(1, "Foo (2)"))          # a literal "(2)" title first
        self.assertEqual("Foo", self.claim(1, "Foo"))
        self.assertEqual("Foo (3)", self.claim(2, "Foo"))              # the literal "(2)" is taken, so the next number
        self.assertEqual("Foo (2) (2)", self.claim(1, "Foo (2)"))      # the title itself, taken, gets its own suffix
        self.assertEqual(sorted(["Foo", "Foo (2)", "Foo (2) (2)", "Foo (3)"]), self.allocations(1))

    def test_a_title_that_is_taken_only_as_a_suffix_pattern_is_not_confused_with_a_similar_title(self) -> None:
        self.assertEqual("Foo", self.claim(1, "Foo"))
        self.assertEqual("Foo bar", self.claim(1, "Foo bar"))            # a different title that starts the same
        self.assertEqual("Foo (2)", self.claim(1, "Foo"))
        self.assertEqual("Foo bar (2)", self.claim(1, "Foo bar"))

    def test_names_at_the_200_character_limit_fit_with_a_suffix(self) -> None:
        long_title = "x" * 500
        first = self.claim(1, long_title)
        second = self.claim(1, long_title)
        third = self.claim(1, long_title)
        self.assertEqual(["x" * 120, "x" * 120 + " (2)", "x" * 120 + " (3)"], [first, second, third])
        self.assertTrue(all(len(name) <= 200 for name in (first, second, third)))

    def test_a_title_cut_at_the_limit_with_trailing_space_is_trimmed_before_the_suffix(self) -> None:
        cut = "a" * 119 + " " + "b" * 30
        first = self.claim(1, cut)
        second = self.claim(1, cut)
        self.assertEqual("a" * 119, first)
        self.assertEqual("a" * 119 + " (2)", second)

    def test_a_multibyte_title_at_the_limit_is_cut_by_characters_not_bytes(self) -> None:
        name = self.claim(1, "é" * 300)
        self.assertEqual("é" * 120, name)
        self.assertEqual(120, len(name))

    def test_the_database_refuses_a_name_over_200_characters_even_when_written_by_hand(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES(?,?,?)", (pj(1), "y" * 201, "T-long"))

    def test_purge_of_a_project_removes_its_allocations_and_the_name_is_free_again(self) -> None:
        self.assertEqual("Keep", self.claim(1, "Keep"))
        self.assertEqual("Keep", self.claim(3, "Keep"))
        self.assertEqual("Keep (2)", self.claim(2, "Keep"))
        with self.database.transaction() as connection:
            delete_and_open_purge(connection, pj(1))
        with self.database.transaction() as connection:
            connection.execute("DELETE FROM task_name_allocations WHERE work_project_id=?", (pj(1),))
        self.assertEqual([], self.allocations(1))
        self.assertEqual(["Keep"], self.allocations(2), "another project's claims are not touched by a purge")
        self.assertEqual("Keep", self.claim(1, "Keep"), "a fresh project name starts plain again")

    def test_a_purge_guard_refuses_deleting_an_allocation_of_a_project_not_being_purged(self) -> None:
        self.claim(1, "Keep")
        with closing(sqlite3.connect(self.path)) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM task_name_allocations WHERE work_project_id=?", (pj(1),))
            connection.rollback()
            delete_and_open_purge(connection, pj(2))                   # a purge of ANOTHER project does not open this one's rows
            connection.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM task_name_allocations WHERE work_project_id=?", (pj(1),))

    def test_nothing_deletes_a_task_row_outside_a_purge_so_a_deleted_task_cannot_leave_a_stale_name(self) -> None:
        sources = "\n".join(path.read_text() for path in (REPO / "src" / "forgecommand").glob("*.py"))
        self.assertIsNone(re.search(r"DELETE\s+FROM\s+tasks\b", sources), "a task row is deleted somewhere: its allocation would then keep the name reserved")

    def test_six_threads_claiming_at_once_get_six_distinct_names_and_no_error(self) -> None:
        barrier = threading.Barrier(6)
        got: list[str] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def create(number: int) -> None:
            try:
                barrier.wait(timeout=20)
                with self.database.transaction() as connection:
                    name = task_names.allocate(connection, f"T-thread-{number}", rq(1 + number % 2), "Race", "o")
                with lock:
                    got.append(name)
            except BaseException as exc:  # noqa: BLE001
                with lock:
                    errors.append(exc)
        threads = [threading.Thread(target=create, args=(number,)) for number in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual([], errors)
        self.assertEqual(sorted(["Race"] + [f"Race ({n})" for n in range(2, 7)]), sorted(got))
        self.assertEqual(6, len(self.allocations(1)))


class PlanWorld(PlanningWorld):
    """Real confirmed plans (as the planner names them), so the upgrade has real tasks and plan steps to name."""

    def confirmed_in(self, text: str, project: str | None = None) -> tuple[str, dict]:
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        extra = {"work_project_id": project} if project else {}
        request_id = self.ask(text, risk="LOW", **extra)["request_id"]
        view = self.view(request_id)
        self.assertEqual("PLAN_READY", view["state"], view)
        status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return request_id, self.view(request_id)

    def project_of(self, request_id: str) -> str:
        return str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))[0][0])


class BackfillProbe(PlanWorld):
    """Schema-77 databases with many tied creation times: two upgrades of the same data name every task identically, in (created_at, task_id) order."""

    def task_of(self, request_id: str) -> str:
        return str(self.db.query("SELECT pn.task_id FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id WHERE l.request_id=? "
                                 "UNION SELECT pn.task_id FROM plan_nodes pn JOIN work_project_plans p ON p.plan_id=pn.plan_id WHERE p.request_id=? LIMIT 1", (request_id, request_id))[0][0])

    def upgrade_copy(self, label: str) -> dict[str, str]:
        copy = Path(self.temp.name) / f"{label}.sqlite3"
        with closing(sqlite3.connect(self.db._logical_path)) as source, closing(sqlite3.connect(copy)) as target:
            source.backup(target)
        with closing(sqlite3.connect(copy)) as connection:
            drop_schema78_objects(connection)
            connection.execute("PRAGMA user_version=77")
            connection.commit()
        Database(copy).migrate()
        with closing(sqlite3.connect(copy)) as connection:
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM tasks WHERE display_name IS NULL").fetchone()[0])
            return {row[0]: row[1] for row in connection.execute("SELECT task_id,display_name FROM tasks")}

    def test_many_tied_timestamps_name_identically_across_two_upgrades_in_task_id_order(self) -> None:
        first_id, _first = self.confirmed_in("Tidy the docs")
        project = self.project_of(first_id)
        request_ids = [first_id] + [self.confirmed_in("Tidy the docs again", project)[0] for _ in range(5)]
        other_id, _other = self.confirmed_in("Tidy the docs in another project")
        untitled_id, _untitled = self.confirmed_in("Tidy the docs with no title", project)
        ids_by_project: dict[str, list[str]] = {}
        for rid in request_ids + [untitled_id]:
            ids_by_project.setdefault(project, []).append(self.task_of(rid))
        other_task = self.task_of(other_id)
        every = [task for tasks in ids_by_project.values() for task in tasks] + [other_task]
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET created_at='2026-10-29T09:00:00+00:00' WHERE task_id IN (%s)" % ",".join("?" for _ in every), tuple(every))
            connection.execute("UPDATE plan_nodes SET title='' WHERE task_id=?", (ids_by_project[project][-1],))
        # the oracle: per work project, the plan title (else the objective's first line) in task_id order, made unique the same way
        expected: dict[str, str] = {}
        taken: set[str] = set()
        for task in sorted(ids_by_project[project]):
            title, objective = self.db.query("SELECT pn.title,t.objective FROM tasks t JOIN plan_nodes pn ON pn.task_id=t.task_id WHERE t.task_id=?", (task,))[0]
            base = (title or "").strip() or str(objective).split("\n")[0].strip()
            name = base if base not in taken else next(f"{base} ({n})" for n in range(2, 100) if f"{base} ({n})" not in taken)
            taken.add(name)
            expected[task] = name
        one = self.upgrade_copy("one")
        two = self.upgrade_copy("two")
        self.assertEqual(one, two, "two upgrades of the same data must name every task the same way")
        for task, name in expected.items():
            self.assertEqual(name, one[task], task)
        self.assertEqual(len(expected), len(set(expected.values())), "names within the project are unique")
        self.assertTrue(one[other_task])

    def test_the_backfill_orders_by_created_at_then_task_id_regardless_of_insertion_order(self) -> None:
        first_id, _first = self.confirmed_in("Tidy the docs")
        project = self.project_of(first_id)
        second_id, _second = self.confirmed_in("Tidy the docs", project)
        tasks = [self.task_of(rid) for rid in (first_id, second_id)]
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET created_at=? WHERE task_id IN (?,?)", (NOW, tasks[0], tasks[1]))
        names = self.upgrade_copy("tied")
        low, high = sorted(tasks)
        self.assertEqual(names[low], self.upgrade_copy("again")[low])
        self.assertNotEqual(names[low], names[high])


class ApprovalProbe(approvals.ApprovalWorld):
    def test_a_direction_of_exactly_1000_characters_is_accepted_and_1001_refused_on_the_step_route(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        status, body = self.approve(task_id, "z" * 1001)
        self.assertEqual(400, status, body)
        status, body = self.approve(task_id, "z" * 1000)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_a_replay_with_the_same_key_but_other_words_writes_no_second_direction(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        key = "probe-replay-key-1"
        status, first = self.approve(task_id, approvals.WORDS, key=key)
        self.assertEqual((200, "SUCCEEDED"), (status, first["outcome"]), first)
        status, second = self.approve(task_id, "Different words entirely", key=key)
        self.assertNotEqual(200, status, second)
        self.assertEqual([approvals.WORDS], [row["note"] for row in self.directions(request_id)])
        thread = self.thread(self.project_of(request_id))
        self.assertEqual(1, len([m for m in thread if m["body"].startswith("Approved with direction:")]))

    def test_an_exact_replay_applies_once_and_the_thread_has_one_message(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        key = "probe-replay-key-2"
        self.approve(task_id, approvals.WORDS, key=key)
        status, again = self.approve(task_id, approvals.WORDS, key=key)
        self.assertEqual(200, status, again)
        self.assertEqual(1, len(self.directions(request_id)))
        self.assertEqual(1, len(self.approvals_logged(task_id)))

    def test_a_stale_digest_is_412_and_neither_the_approval_nor_the_direction_happens(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        query = f"/api/v1/intents/precondition?type=task.approve&target={task_id}"
        status, _h, reading = self.get(query)
        self.assertEqual(200, status, reading)
        self.set_state(task_id, "CANCELED")                      # the step changed after the person looked
        envelope = self.service.new_envelope("task.approve", task_id, {"reason": "Reviewed", "directions": approvals.WORDS}, idempotency_key="probe-412-key",
                                             precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope)
        self.assertEqual(412, status, body)
        self.assertEqual([], self.approvals_logged(task_id))
        self.assertEqual([], self.directions(request_id))

    def test_a_script_token_with_submit_and_review_scopes_but_not_a_person_is_refused_with_nothing_changed(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        token, _principal = self.token_principal("bot", "automation", "read", "task:review", "work:submit")
        status, body = self.approve(task_id, approvals.WORDS, token)
        self.assertNotEqual(200, status, body)
        self.assertEqual([], self.approvals_logged(task_id))
        self.assertEqual([], self.directions(request_id))
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state_of(task_id))

    def test_the_request_finishing_before_the_send_for_a_person_who_may_queue_queues_the_words_instead(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        real = self.service._approval_direction_plan
        calls: list[int] = []

        def finishing(intent_type: str, target: str) -> dict:
            calls.append(1)
            if len(calls) == 2:
                self.set_state("T-second", "CANCELED")
            return real(intent_type, target)
        self.service._approval_direction_plan = finishing                     # type: ignore[method-assign]
        try:
            status, body = self.approve(task_id, approvals.WORDS)
        finally:
            self.service._approval_direction_plan = real                      # type: ignore[method-assign]
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("queue", body["result"]["direction"]["route"])
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM project_instructions WHERE work_project_id=?", (self.project_of(request_id),))))

    def test_defect_the_queued_words_message_carries_refs_instruction_as_the_docs_say(self) -> None:
        request_id, task_id = self.awaiting()
        project = self.project_of(request_id)
        status, body = self.approve(task_id, approvals.WORDS)
        self.assertEqual(200, status, body)
        (queued,) = self.db.query("SELECT instruction_id FROM project_instructions WHERE work_project_id=?", (project,))
        message = [m for m in self.thread(project) if m["source_event"] == f"instruction:{queued['instruction_id']}:queued"]
        refs = json.loads(message[0]["refs_json"]) if message else {}
        self.assertIn("instruction", refs, "docs/contracts/work-projects-v1.md section 15 says refs.instruction")

    def test_the_approval_with_words_is_recorded_on_the_audit_row_as_with_direction(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        self.approve(task_id, approvals.WORDS)
        (approved,) = self.approvals_logged(task_id)
        self.assertTrue(json.loads(approved["details_json"]).get("with_direction"))

    def test_a_plain_approve_writes_no_direction_and_no_direction_message(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        status, body = self.approve(task_id, None)
        self.assertEqual(200, status, body)
        self.assertNotIn("direction", body["result"])
        self.assertEqual([], self.directions(request_id))
        self.assertEqual([], [m for m in self.thread(self.project_of(request_id)) if "direction" in m["body"].lower()])

    def test_a_newline_in_the_words_stays_in_one_message(self) -> None:
        request_id, task_id = self.awaiting()
        self.second_step(request_id)
        status, body = self.approve(task_id, "First line\nSecond line")
        self.assertEqual(200, status, body)
        thread = self.thread(self.project_of(request_id))
        bodies = [m["body"] for m in thread if m["body"].startswith("Approved with direction:")]
        self.assertEqual(["Approved with direction: First line\nSecond line"], bodies)


class SetWorld(GroupWorld):
    def ready_set(self) -> dict:
        made = self.confirmed_set()
        for task in made["tasks"]:
            self.waiting_for_decision(task["task_id"])
        return made


class SetProbe(SetWorld):
    def test_the_set_words_are_refused_when_empty_and_over_1000_and_markup_stays_text(self) -> None:
        made = self.ready_set()
        set_id = made["set_id"]
        request_id = str(self.db.query("SELECT request_id FROM work_sets WHERE set_id=?", (set_id,))[0][0])
        project = str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,))[0][0])
        self.service.work_projects.set_member(project, "Dana", "collaborator", "test")
        for value in ("", "   ", "q" * 1001):
            status, body = self.decide("dana-phone", "changeset.approve", set_id, {"directions": value})
            self.assertEqual(400, status, (value[:5], body))
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_APPROVED'"))
        status, body = self.decide("dana-phone", "changeset.approve", set_id, {"directions": "<i>keep</i> & go"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.service.project_projector.run_once()
        told = [row["body"] for row in self.db.query("SELECT body FROM project_messages WHERE work_project_id=?", (project,))]
        self.assertIn("Approved with direction: <i>keep</i> & go", told)


DECISION_SCENARIOS = """
const scenarios = {
  not_ok: async () => ({ ok: false }),
  throws: async () => { throw new Error('network'); },
  bad_json: async () => ({ ok: true, json: async () => { throw new Error('json'); } }),
  not_array: async () => ({ ok: true, json: async () => ({ decisions: 'x' }) }),
  no_message: async () => ({ ok: true, json: async () => ({ decisions: [{ work_project_id: 'pj-0123456789abcdef', message_id: null }] }) }),
  uppercase: async () => ({ ok: true, json: async () => ({ decisions: [{ work_project_id: 'pj-0123456789abcdef', message_id: 'm-0123456789ABCDEF' }] }) }),
  slash_in_project: async () => ({ ok: true, json: async () => ({ decisions: [{ work_project_id: 'pj-0123456789abcdef/../x', message_id: 'm-0123456789abcdef' }] }) }),
  good: async () => ({ ok: true, json: async () => ({ decisions: [{ work_project_id: 'pj-0123456789abcdef', message_id: 'm-0123456789abcdef' }] }) }),
};
// stand in for what pointAtNewestDecision reads from the page (FC-31.6a: it takes the count; the card and the exact links are page state)
let decisionSeq = 0;
let exactDecisionLinks = [];
const NEEDS_YOU_PATH = '/work#needs-heading';
const card = { attrs: { href: 'START' }, setAttribute(k, v) { this.attrs[k] = v; } };
const $ = (id) => (id === 'count-link-HUMAN_APPROVAL_REQUIRED' ? card : null);
(async () => {
  const out = {};
  for (const [name, stub] of Object.entries(scenarios)) {
    globalThis.apiGet = stub;
    card.attrs = { href: 'START' };
    const link = { textContent: '3', attrs: { href: 'START' }, setAttribute(k, v) { this.attrs[k] = v; } };
    exactDecisionLinks = [link];
    await pointAtNewestDecision(3);
    out[name] = { card: card.attrs.href, link: link.attrs.href, label: link.attrs['aria-label'] || null };
  }
  // no decision waiting: the card leads to the Work page again and no read is made
  let reads = 0;
  globalThis.apiGet = async () => { reads++; return { ok: false }; };
  card.attrs = { href: 'START' };
  await pointAtNewestDecision(0);
  out.none_waiting = { card: card.attrs.href, reads };
  // a read that ends after a newer call began moves nothing
  card.attrs = { href: 'START' };
  const late = { textContent: '3', attrs: { href: 'START' }, setAttribute(k, v) { this.attrs[k] = v; } };
  exactDecisionLinks = [late];
  let release;
  globalThis.apiGet = () => new Promise((resolve) => { release = () => resolve({ ok: true, json: async () => ({ decisions: [{ work_project_id: 'pj-0123456789abcdef', message_id: 'm-0123456789abcdef' }] }) }); });
  const first = pointAtNewestDecision(3);
  globalThis.apiGet = async () => ({ ok: false });
  await pointAtNewestDecision(3);
  release();
  await first;
  out.superseded = { card: card.attrs.href, link: late.attrs.href };
  console.log(JSON.stringify(out));
})();
"""


class LinkWorld(LevelWorld):
    """Alice is a collaborator of the work project; Dana has repository access only (as in the Status link tests)."""

    def setUp(self) -> None:
        super().setUp()
        self.task = self.tasks[0]
        self.request_id = self.running["request_id"]
        self.project = str(self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (self.request_id,))[0][0])
        self.service.work_projects.set_member(self.project, "Alice", "collaborator", "test")
        self.grant("Dana", "approve")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='RUNNING' WHERE task_id=?", (self.task,))
            pm.append(connection, self.project, "event", "controller", "A step started", "audit:probe-1", refs={"request": self.request_id, "task": self.task})
        self.newest = str(self.db.query("SELECT message_id FROM project_messages WHERE work_project_id=? AND json_extract(refs_json,'$.task')=? ORDER BY seq DESC LIMIT 1",
                                        (self.project, self.task))[0][0])

    def row(self, device: str) -> dict:
        status, body = self.read(device, "/api/v1/dashboard?limit=50")
        self.assertEqual(200, status, body)
        return next(row for row in body["data"]["active_tasks"] if row["task_id"] == self.task)


class LinkProbe(LinkWorld):
    def test_an_anonymous_reader_gets_no_thread_link_anywhere_in_the_dashboard(self) -> None:
        status, _h, body = self.get("/api/v1/dashboard?limit=50")
        self.assertEqual(200, status, body)
        self.assertNotIn("/work/pj-", json.dumps(body))
        self.assertNotIn("thread_link", json.dumps(body))

    def test_an_archived_project_is_linked_for_a_member_and_not_for_a_non_member(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", (self.project,))
        self.assertEqual(f"/work/{self.project}/{self.newest}", self.row("alice-phone").get("thread_link"), "a member of an archived project may still read its thread")
        self.assertNotIn("thread_link", self.row("dana-phone"), "a non-member of an archived project gets no link")

    def test_a_deleted_project_gives_no_link_to_a_collaborator_who_is_a_member(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE work_projects SET state='DELETED' WHERE work_project_id=?", (self.project,))
        self.assertNotIn("thread_link", self.row("alice-phone"))

    def test_the_decision_count_still_leads_somewhere_when_the_decisions_read_fails(self) -> None:
        if shutil.which("node") is None:
            self.skipTest("node is not installed")
        script = (TEMPLATES / "status.js").read_text()
        match = re.search(r"const SAFE_LINK=(/.*/);", script)
        self.assertIsNotNone(match)
        body = re.search(r"async function pointAtNewestDecision\(count\)\{.*?\n\}\n", script, re.S)
        self.assertIsNotNone(body, "pointAtNewestDecision not found")
        node_source = (
            "const window={};\n"   # no shell here: a page that has not been told its listener has no sign-in (FC-37.5b)
            + "const SAFE_LINK=" + match.group(1) + ";\n"
            + body.group(0).replace("apiGet(", "globalThis.apiGet(") + "\n"
            + DECISION_SCENARIOS
        )
        done = subprocess.run(["node", "-e", node_source], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr)
        seen = json.loads(done.stdout)
        for name in ("not_ok", "throws", "bad_json", "not_array", "no_message", "uppercase", "slash_in_project"):
            self.assertEqual({"card": "START", "link": "START", "label": None}, seen[name], (name, seen))
        path = "/work/pj-0123456789abcdef/m-0123456789abcdef"
        self.assertEqual(path, seen["good"]["card"])
        self.assertEqual(path, seen["good"]["link"])
        self.assertEqual("3 waiting for your decision: open the newest question", seen["good"]["label"])
        self.assertEqual({"card": "/work#needs-heading", "reads": 0}, seen["none_waiting"])
        self.assertEqual({"card": "START", "link": "START"}, seen["superseded"])


class SafeLinkProbe(unittest.TestCase):
    def regex(self, name: str) -> str:
        return re.search(r"const SAFE_LINK=(/.*/);", (TEMPLATES / name).read_text()).group(1)

    def test_lookalikes_are_refused_by_both_pages_in_node(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        samples = [
            "/work/pj-0123456789ABCDEF/m-0123456789abcdef",          # uppercase hex
            "/work/pj-0123456789abcdef/m-0123456789ABCDEF",
            "/work/pj-0123456789abcdef/m-0123456789abcdef/extra",    # extra segment
            "/work/pj-0123456789abcdef/m-0123456789abcdef/",
            "/work/pj-0123456789abcdef/m-0123456789abcdef?x=1",       # query string
            "/work/pj-0123456789abcdef/m-0123456789abcdef?",
            "//work/pj-0123456789abcdef/m-0123456789abcdef",         # protocol-relative
            "/work//pj-0123456789abcdef/m-0123456789abcdef",
            "/work/pj-0123456789abcdef%2Fm-0123456789abcdef",        # encoded slash
            "/work%2Fpj-0123456789abcdef/m-0123456789abcdef",
            "/work/pj-0123456789abcdef/m-0123456789abcdef%0A",
            "/work/pj-0123456789abcdef/m-0123456789abcdef\n",       # trailing newline
            " /work/pj-0123456789abcdef/m-0123456789abcdef",
            "/work/pj-0123456789abcdef/m-0123456789abcdef#frag",
            "/work/pj-0123456789abcdef/m-0123456789abcdef/../m-0123456789abcdef",
            "/work/pj-0123456789abcdef/msg-0123456789abcdef",
            "/work/pj-0123456789abcdef/m-0123456789abcdef0",
            "/work/pj-0123456789abcde/m-0123456789abcdef",
        ]
        program = ("const SAFE_LINK=%s; const v=%s; console.log(JSON.stringify(v.map(x=>SAFE_LINK.test(x))));")
        for name in ("status.js", "agent-map.js"):
            done = subprocess.run([node, "-e", program % (self.regex(name), json.dumps(samples))], capture_output=True, text=True, timeout=60)
            self.assertEqual(0, done.returncode, done.stderr)
            self.assertEqual([False] * len(samples), json.loads(done.stdout), name)

    def test_the_decision_and_thread_links_are_only_ever_built_from_the_checked_form(self) -> None:
        script = (TEMPLATES / "status.js").read_text()
        self.assertNotIn("setAttribute('href',row.link", script)
        self.assertNotIn("href',row.thread_link", script)


class MigrationProbe(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def test_the_fresh_install_and_an_upgrade_have_the_same_columns_indexes_and_triggers(self) -> None:
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema78_objects(connection)
            connection.execute("PRAGMA user_version=77")
            connection.commit()
        Database(self.path).migrate()

        def shape(path: Path) -> dict:
            with closing(sqlite3.connect(path)) as connection:
                tables = {}
                for (table,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
                    tables[table] = [tuple(row[1:4]) + (row[5],) for row in connection.execute(f"PRAGMA table_info({table})")]
                objects = sorted((row[0], row[1], row[2]) for row in connection.execute("SELECT type,name,tbl_name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                return {"tables": tables, "objects": objects, "version": version}
        self.assertEqual(shape(fresh), shape(self.path))

    def test_the_allocation_delete_guard_opens_only_for_its_own_unfinished_purge(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at,deleted_at,retention_days) VALUES('pj-" + "1" * 16 + "','p','o','DELETED',?,?,?,1)", (NOW, NOW, DELETED))
            connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES(?,?,?)", ("pj-" + "1" * 16, "A", "T-1"))
            connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES(?,?,?)", ("pj-" + "2" * 16, "A", "T-2"))
            connection.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            with closing(sqlite3.connect(self.path)) as connection:
                connection.execute("DELETE FROM task_name_allocations")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("UPDATE work_projects SET state='DELETED', deleted_at=?, retention_days=1 WHERE work_project_id=?", (DELETED, "pj-" + "1" * 16))
            connection.execute("INSERT INTO work_project_purges(purge_id,work_project_id,due_at,planned_digest,actor,started_at) VALUES(?,?,?,?,?,?)",
                               ("pg-" + "3" * 16, "pj-" + "1" * 16, DUE, "d" * 64, "admin", NOW))
            connection.commit()
            connection.execute("DELETE FROM task_name_allocations WHERE work_project_id='pj-" + "1" * 16 + "'")      # the unfinished purge of this project opens its rows
            connection.rollback()
            self.assertEqual(2, connection.execute("SELECT COUNT(*) FROM task_name_allocations").fetchone()[0])
        with closing(sqlite3.connect(self.path)) as connection:
            with self.assertRaises(sqlite3.IntegrityError):      # no purge of that project is open, so its claims stay
                connection.execute("DELETE FROM task_name_allocations WHERE work_project_id='pj-" + "2" * 16 + "'")

    def test_the_migration_script_pin_is_the_checked_in_file(self) -> None:
        script = Path(database_module.__file__).parent / "migrations" / "078_task_display_names.sql"
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[78])
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)

    def test_the_lookup_index_serves_the_newest_message_query(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            plan = " ".join(str(row) for row in connection.execute(
                "EXPLAIN QUERY PLAN SELECT message_id FROM project_messages WHERE json_extract(refs_json,'$.task')=? ORDER BY seq DESC LIMIT 1", ("T-x",)))
        self.assertIn("project_messages_task_ref_idx", plan)


class DocsProbe(unittest.TestCase):
    def test_the_documented_limit_is_the_code_limit(self) -> None:
        self.assertIn("1 to 1,000 characters", (REPO / "docs" / "agent-map-api.md").read_text())
        self.assertIn("`--directions` adds words for the rest of the request's work.", (REPO / "docs" / "guides" / "review-page.md").read_text())
        cli = (REPO / "src" / "forgecommand" / "cli.py").read_text()
        self.assertIn('review.add_argument("--directions"', cli)
        self.assertIn('changeset_approve.add_argument("--directions"', cli)
        intents = (REPO / "src" / "forgecommand" / "intents.py").read_text()
        self.assertIn('_clean_text(params, "directions", required=False, limit=1000)', intents)

    def test_the_contract_doc_names_the_same_wording_the_code_writes(self) -> None:
        doc = (REPO / "docs" / "contracts" / "work-projects-v1.md").read_text()
        code = (REPO / "src" / "forgecommand" / "project_messages.py").read_text()
        self.assertIn('"approved_with_direction": "Approved with direction: {direction}"', code)
        self.assertIn("Approved with direction: {direction}", doc)
        self.assertIn("ForgeCommand is in SHADOW mode, so nothing was merged, pushed or published.", doc)

    def test_the_added_lines_carry_no_workstation_or_development_model_names(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        diff = subprocess.run(["git", "-C", str(REPO), "diff", "-U0"], capture_output=True, text=True, timeout=120).stdout
        added = "\n".join(line for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++"))
        untracked = subprocess.run(["git", "-C", str(REPO), "ls-files", "--others", "--exclude-standard"], capture_output=True, text=True, timeout=60).stdout.split()
        for name in untracked:
            if name.endswith((".py", ".md", ".js", ".sql")) and name != "tests/test_fc33_2_probe.py":      # (this probe holds the pattern itself)
                added += "\n" + (REPO / name).read_text(errors="replace")
        pattern = re.compile(r"example-corp|" + "her" + "dr" + r"|chainfire|\bOpus\b|\bSonnet\b|\bHaiku\b|\bClaude\b|8765|127\.0\.0\.1:8|192\.168\.|\bsol\b|\bterra\b|\bluna\b", re.I)
        hits = sorted({match.group(0) for match in pattern.finditer(added)})
        self.assertEqual([], hits)


if __name__ == "__main__":
    unittest.main()
