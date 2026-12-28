"""FC-31.3 (D-091), slice A: ``GET /api/v1/work-projects/pj-.../activity``, the agents working on a project's tasks.

* Who may ask: a member (a non-member reads the project as missing, a blocked viewer is refused, a hub token and a read-only caller are shut out).
* Who is listed and in which state: a worker with a live lease on a task of the project's requests; ``working``, ``waiting`` (a task hold, a paused project, a suspended lease) and ``blocked`` (a pending question).
* What a reader may not read is only counted (``hidden_tasks``): no id, title, worker, event or summary of it appears anywhere in the answer.
* Bounds, ``detail`` and the plain refusal of any other option; the newest event as a sentence of at most 200 characters; nothing is written.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch

from forgecommand import project_activity
from forgecommand.project_activity import summarize
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.account_world import SECOND
from tests.test_work_projects import ProjectWorld

NOW = "2026-10-27T10:00:00+00:00"
REQUIREMENT = json.dumps({"repository_id": REPOSITORY, "model_role": "implementation", "required_tools": [], "minimum_context": 1000, "risk_class": "LOW"})
SECRET_TITLE = "secret objective of the hidden task"
WATCHED = ("tasks", "attempts", "leases", "workers", "activity_events", "audit_events", "controller_intents", "work_project_holds", "task_hold_events", "runtime_questions")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ActivityWorld(ProjectWorld):
    """Alice owns a project; Bob and Dana may be added as members.  ``agent`` adds a task with a live lease to the project's request."""

    def setUp(self) -> None:
        super().setUp()
        started = self.begin()
        self.project, self.request = started["work_project_id"], started["request_id"]
        self.plan = "plan-activity"
        self.sql_write("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES(?,?,?)", self.plan, self.request, NOW)
        self.count = 0

    def sql_write(self, statement: str, *args: object) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:      # (a plain connection: foreign keys are off, so a fixture need not build the whole chain of records)
            connection.execute(statement, args)
            connection.commit()

    def agent(self, worker: str, *, repository: str = REPOSITORY, objective: str | None = None, lease: str = "ACTIVE", status: str = "RUNNING", events: list[tuple[str, dict]] = ()) -> tuple[str, str]:
        """A task of the project with an attempt, a worker and a lease; returns (task id, attempt id)."""
        self.count += 1
        task, attempt = f"ACT-T{self.count}", f"att-act-{self.count}"
        self.controller.add_task(task_id=task, repository_id=repository, objective=objective or f"objective of {task}", risk_class="LOW")
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status) VALUES(?,?,?,?,'[]',?,'READY')",
                               (self.plan, f"n-{task}", task, self.count, REQUIREMENT))
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
                               "VALUES(?,?,1,?,'b','r','{}','c','p','t',?,?)", (attempt, task, f"dsp-{attempt}", status, NOW))
            if not connection.execute("SELECT 1 FROM workers WHERE worker_id=?", (worker,)).fetchone():
                connection.execute("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at) VALUES(?,'omp-acp','local-model','{}','LEASED',?)", (worker, NOW))
            connection.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES(?,?,?,?,?,?,?,?,?)",
                               (f"lease-{attempt}", worker, task, attempt, f"wt-{attempt}", NOW, NOW, NOW, lease))
            for seq, (kind, body) in enumerate(events, start=1):
                connection.execute("INSERT INTO activity_events(attempt_id,seq,event_type,recorded_at,body_json) VALUES(?,?,?,?,?)", (attempt, seq, kind, f"2026-10-27T10:00:{seq:02d}+00:00", json.dumps(body)))
            connection.commit()
        return task, attempt

    def activity(self, device: str = "alice-phone", query: str = "", project: str | None = None) -> tuple[int, dict]:
        return self.read(device, f"/api/v1/work-projects/{project or self.project}/activity{query}")

    def counts(self) -> dict:
        with closing(sqlite3.connect(self.db.path)) as connection:
            return {table: connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in WATCHED}


class WhoMayAskTests(ActivityWorld):
    def test_a_member_reads_the_agents_with_their_states_and_newest_activity(self) -> None:
        self.agent("worker-a", events=[("message", {"text": "Reading the docs"}), ("file_changed", {"path": "docs/guide.md"})])
        self.agent("worker-b")
        status, body = self.activity()
        self.assertEqual(200, status, body)
        self.assertEqual((self.project, "1.0", False), (body["work_project_id"], body["schema_version"], body["truncated"]))
        self.assertEqual({"agents": 2, "working": 2, "waiting": 0, "blocked": 0, "hidden_tasks": 0}, body["summary"])
        by_key = {item["agent_key"]: item for item in body["agents"]}
        self.assertEqual({"worker-a", "worker-b"}, set(by_key))
        first = by_key["worker-a"]
        self.assertEqual(("worker-a", "working"), (first["label"], first["state"]))
        task, = first["tasks"]
        self.assertEqual(("ACT-T1", "objective of ACT-T1", "att-act-1", NOW), (task["task_id"], task["title"], task["attempt_id"], task["started_at"]))
        self.assertEqual({"type": "file_changed", "at": "2026-10-27T10:00:02+00:00", "summary": "Changed a file: docs/guide.md"}, task["latest"])
        self.assertIsNone(by_key["worker-b"]["tasks"][0]["latest"], "an agent that has recorded nothing yet has no newest activity")
        self.assertNotIn("detail", body)

    def test_nobody_working_is_an_empty_list_and_not_an_error(self) -> None:
        status, body = self.activity()
        self.assertEqual((200, [], {"agents": 0, "working": 0, "waiting": 0, "blocked": 0, "hidden_tasks": 0}), (status, body["agents"], body["summary"]))

    def test_a_non_member_reads_exactly_what_a_missing_project_reads(self) -> None:
        self.agent("worker-a")
        status, body = self.activity("dana-phone")
        missing_status, missing = self.activity("dana-phone", project="pj-" + "0" * 16)
        self.assertEqual((404, 404), (status, missing_status))
        self.assertEqual(missing, body)
        self.assertEqual((404, 404), (self.activity("alice-phone", project="pj-" + "0" * 16)[0], self.read("alice-phone", "/api/v1/work-projects/pj-nope/activity")[0]))

    def test_a_hub_token_and_a_blocked_viewer_are_refused(self) -> None:
        hub, _ = self.token_principal("hub-poller", "automation", "hub:read")
        status, _headers, _body = self.get(f"/api/v1/work-projects/{self.project}/activity", hub)
        self.assertIn(status, (401, 403))
        status, _headers, _body = self.get(f"/api/v1/work-projects/{self.project}/activity", self.people["carol-phone"])      # (a device that belongs to nobody)
        self.assertIn(status, (401, 403, 404))
        with patch("forgecommand.request_authority.Viewer.blocked", new=True):
            status, _body = self.activity()
        self.assertEqual(403, status)

    def test_a_viewer_member_reads_it_too(self) -> None:
        self.agent("worker-a")
        self.share(self.project, "Dana", "viewer")
        status, body = self.activity("dana-phone")
        self.assertEqual(200, status, body)
        self.assertEqual(0, len(body["agents"]), "Dana may not read the repository's tasks, so nothing of them is described")
        self.assertEqual(1, body["summary"]["hidden_tasks"])


class StateTests(ActivityWorld):
    def test_a_held_task_a_paused_project_and_a_suspended_lease_are_waiting_and_a_question_is_blocked(self) -> None:
        held, _ = self.agent("worker-held")
        _, asking = self.agent("worker-asking")
        self.agent("worker-suspended", lease="SUSPENDED")
        self.sql_write("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,'HOLD','FINISH_STEP','','person','i-1',?)", held, NOW)
        self.sql_write("INSERT INTO runtime_questions(question_id,runner_id,task_id,attempt_id,dispatch_id,session_id,callback_id,question,state,created_at,expires_at) VALUES('q1','r',?,?,'d','s','c','Which one?','PENDING',?,?)",
                       "ACT-T2", asking, NOW, NOW)
        _, body = self.activity()
        states = {item["agent_key"]: item["state"] for item in body["agents"]}
        self.assertEqual({"worker-held": "waiting", "worker-asking": "blocked", "worker-suspended": "waiting"}, states)
        self.assertEqual({"agents": 3, "working": 0, "waiting": 2, "blocked": 1, "hidden_tasks": 0}, body["summary"])
        self.sql_write("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,'RELEASE',NULL,'','person','i-2',?)", held, NOW)
        self.assertEqual("working", {item["agent_key"]: item["state"] for item in self.activity()[1]["agents"]}["worker-held"], "a released hold is working again")

    def test_a_paused_project_makes_every_agent_wait_but_a_question_still_blocks(self) -> None:
        self.agent("worker-a")
        _, asking = self.agent("worker-b")
        self.sql_write("INSERT INTO runtime_questions(question_id,runner_id,task_id,attempt_id,dispatch_id,session_id,callback_id,question,state,created_at,expires_at) VALUES('q2','r','ACT-T2',?,'d','s','c','Which one?','PENDING',?,?)",
                       asking, NOW, NOW)
        self.sql_write("INSERT INTO work_project_holds(work_project_id,kind,reason,actor,intent_id,created_at) VALUES(?,'HOLD','','person','i-3',?)", self.project, NOW)
        _, body = self.activity()
        self.assertEqual({"worker-a": "waiting", "worker-b": "blocked"}, {item["agent_key"]: item["state"] for item in body["agents"]})
        self.sql_write("INSERT INTO work_project_holds(work_project_id,kind,reason,actor,intent_id,created_at) VALUES(?,'RELEASE','','person','i-4',?)", self.project, NOW)
        self.assertEqual("working", {item["agent_key"]: item["state"] for item in self.activity()[1]["agents"]}["worker-a"])

    def test_an_answered_question_does_not_block_and_a_finished_attempt_or_released_lease_is_not_listed(self) -> None:
        _, answered = self.agent("worker-a")
        self.sql_write("INSERT INTO runtime_questions(question_id,runner_id,task_id,attempt_id,dispatch_id,session_id,callback_id,question,state,created_at,expires_at) VALUES('q3','r','ACT-T1',?,'d','s','c','Which one?','ANSWERED',?,?)",
                       answered, NOW, NOW)
        self.agent("worker-b", lease="RELEASED")
        self.agent("worker-c", status="CANCELED")
        _, body = self.activity()
        self.assertEqual([("worker-a", "working")], [(item["agent_key"], item["state"]) for item in body["agents"]])

    def test_one_worker_with_two_tasks_shows_its_most_pressing_state(self) -> None:
        held, _ = self.agent("worker-a")
        self.agent("worker-a")
        self.sql_write("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,'HOLD','FINISH_STEP','','person','i-1',?)", held, NOW)
        _, body = self.activity()
        agent, = body["agents"]
        self.assertEqual(("working", ["waiting", "working"]), (agent["state"], sorted(task["state"] for task in agent["tasks"])))
        self.assertEqual({"agents": 1, "working": 1, "waiting": 0, "blocked": 0, "hidden_tasks": 0}, body["summary"])

    def test_another_projects_agents_are_not_listed(self) -> None:
        self.agent("worker-a")
        other = self.begin(text="A different project")["work_project_id"]
        self.assertNotEqual(self.project, other)
        self.assertEqual([], self.activity(project=other)[1]["agents"])


class HiddenTaskTests(ActivityWorld):
    def test_a_task_the_reader_may_not_read_is_only_counted_and_leaks_nothing(self) -> None:
        self.share(self.project, "Bob", "viewer")      # (Bob may edit REPOSITORY but has no access to SECOND)
        self.agent("worker-visible", events=[("message", {"text": "visible work"})])
        self.agent("worker-secret", repository=SECOND, objective=SECRET_TITLE, events=[("message", {"text": "secret words of the hidden agent"})])
        self.agent("worker-visible", repository=SECOND, objective=SECRET_TITLE)
        status, body = self.activity("bob-phone", "?detail=1")
        self.assertEqual(200, status, body)
        self.assertEqual([("worker-visible", "working", 1)], [(item["agent_key"], item["state"], len(item["tasks"])) for item in body["agents"]])
        self.assertEqual({"agents": 1, "working": 1, "waiting": 0, "blocked": 0, "hidden_tasks": 2}, body["summary"])
        text = json.dumps(body)
        for leaked in ("worker-secret", SECRET_TITLE, "secret words", "ACT-T2", "ACT-T3", "att-act-2", "att-act-3"):
            self.assertNotIn(leaked, text)
        self.assertEqual({"att-act-1"}, set(body["detail"]))

    def test_an_administrator_and_the_owner_see_every_task(self) -> None:
        self.agent("worker-visible")
        self.agent("worker-other", repository=SECOND, objective=SECRET_TITLE)
        for device in ("alice-phone", "root-phone"):
            with self.subTest(device=device):
                _, body = self.activity(device)
                self.assertEqual((2, 0), (len(body["agents"]), body["summary"]["hidden_tasks"]))
        self.assertIn(SECRET_TITLE, json.dumps(self.activity("root-phone")[1]))


class OptionAndBoundTests(ActivityWorld):
    def test_detail_adds_at_most_ten_events_for_each_listed_attempt_newest_first(self) -> None:
        events = [("message", {"text": f"step {number}"}) for number in range(1, 16)]
        self.agent("worker-a", events=events)
        self.agent("worker-b", events=[("command_started", {"command_id": "c1", "command": "run the checks"})])
        _, plain = self.activity()
        self.assertNotIn("detail", plain)
        self.assertEqual("step 15", plain["agents"][0]["tasks"][0]["latest"]["summary"] if plain["agents"][0]["agent_key"] == "worker-a" else plain["agents"][1]["tasks"][0]["latest"]["summary"])
        status, body = self.activity(query="?detail=1")
        self.assertEqual(200, status, body)
        self.assertEqual({"att-act-1", "att-act-2"}, set(body["detail"]))
        newest = body["detail"]["att-act-1"]
        self.assertEqual(10, len(newest))
        self.assertEqual(["step 15", "step 14"], [item["summary"] for item in newest[:2]])
        self.assertEqual(list(range(15, 5, -1)), [item["seq"] for item in newest])
        self.assertEqual("Started a command: run the checks", body["detail"]["att-act-2"][0]["summary"])

    def test_any_other_option_or_value_is_refused_in_plain_words(self) -> None:
        for query in ("?limit=5", "?detail=1&after=3", "?after=2", "?detail=yes", "?detail=0", "?detail="):
            with self.subTest(query=query):
                status, body = self.activity(query=query)
                self.assertEqual(400, status, body)
                self.assertRegex(json.dumps(body), r"takes only: detail|takes only the value 1")
        status, body = self.read("alice-phone", f"/api/v1/work-projects/{self.project}/activity?detail=1&detail=1")
        self.assertEqual(400, status, body)

    def test_the_agent_bound_is_fifty_and_the_answer_says_truncated(self) -> None:
        for number in range(52):
            self.agent(f"worker-{number:02d}")
        _, body = self.activity()
        self.assertEqual((50, True), (len(body["agents"]), body["truncated"]))
        self.assertEqual(50, body["summary"]["agents"])

    def test_the_task_bound_is_two_hundred_and_the_answer_says_truncated(self) -> None:
        with patch.object(project_activity, "MAX_TASKS", 3):
            for number in range(5):
                self.agent(f"worker-{number}")
            _, body = self.activity()
        self.assertEqual((3, True), (len(body["agents"]), body["truncated"]))

    def test_a_summary_is_a_sentence_of_at_most_two_hundred_characters_and_redacted(self) -> None:
        secret = "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD"
        self.agent("worker-a", events=[("message", {"text": "x" * 900 + secret}), ])
        self.agent("worker-b", events=[("message", {"text": f"Call https://private.example.test/path?token=1 with {secret}"})])
        text = json.dumps(self.activity("alice-phone", "?detail=1")[1])
        self.assertNotIn(secret, text)
        self.assertNotIn("private.example.test", text)
        for item in self.activity()[1]["agents"]:
            self.assertLessEqual(len(item["tasks"][0]["latest"]["summary"]), 200)

    def test_every_event_kind_has_a_plain_sentence(self) -> None:
        self.assertEqual("Started a command: ls", summarize("command_started", {"command": "ls"}))
        self.assertEqual("A command finished with exit code 2", summarize("command_finished", {"exit_code": 2}))
        self.assertEqual("A command finished", summarize("command_finished", {"exit_code": None}))
        self.assertEqual("A check passed: unit tests", summarize("check_result", {"command": "unit tests", "exit_code": 0}))
        self.assertEqual("A check did not pass: unit tests", summarize("check_result", {"command": "unit tests", "exit_code": 1}))
        self.assertEqual("Changed a file", summarize("file_changed", {}))
        self.assertIn("reached its limit", summarize("truncated", {"reason": "event limit"}))
        self.assertEqual("", summarize("something_new", {"text": "ignored"}))


class ReadOnlyTests(ActivityWorld):
    def test_asking_writes_nothing(self) -> None:
        self.agent("worker-a", events=[("message", {"text": "hello"})])
        held, _ = self.agent("worker-b")
        self.sql_write("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,'HOLD','FINISH_STEP','','person','i-1',?)", held, NOW)
        self.assertEqual(200, self.activity()[0])      # (the first request of a device may count the visit; that is not the read)
        with closing(sqlite3.connect(self.db.path)) as watcher:      # (data_version moves whenever another connection commits a change)
            version, rows = watcher.execute("PRAGMA data_version").fetchone()[0], self.counts()
            for query in ("", "?detail=1"):
                self.assertEqual(200, self.activity(query=query)[0])
            self.assertEqual((version, rows), (watcher.execute("PRAGMA data_version").fetchone()[0], self.counts()))


class VerifierProbeTests(ActivityWorld):
    """Extra checks added by the FC-31.3 tester: the 404 bodies, the option refusal on the sibling routes, redaction of every event kind, and the real task bound."""

    def test_a_non_member_and_a_missing_project_get_identical_bodies_with_detail_and_with_a_refused_option(self) -> None:
        self.agent("worker-a", events=[("message", {"text": "visible"})])
        missing = "pj-" + "0" * 16
        for query in ("?detail=1", "?limit=1"):
            with self.subTest(query=query):
                non_member = self.activity("dana-phone", query=query)
                absent = self.activity("dana-phone", query=query, project=missing)
                self.assertEqual(non_member, absent)

    def test_the_messages_route_does_not_take_the_detail_option(self) -> None:
        status, body = self.read("alice-phone", f"/api/v1/work-projects/{self.project}/messages?detail=1")
        self.assertEqual(400, status, body)

    def test_secrets_and_addresses_in_every_event_kind_are_redacted_in_the_summary_and_the_detail(self) -> None:
        github = "ghp_" + "a" * 36
        self.agent("worker-a", events=[
            ("command_started", {"command": "curl -H 'Authorization: Bearer abcdef123456' https://internal.example.test/x?token=SECRETVALUE123"}),
            ("check_result", {"command": "password=hunter2-secret-value", "exit_code": 1}),
            ("message", {"text": f"my key is {github} and see https://private.example.test/a"}),
            ("file_changed", {"path": "config/settings.env"}),
        ])
        status, body = self.activity(query="?detail=1")
        self.assertEqual(200, status, body)
        text = json.dumps(body)
        for leaked in (github, "abcdef123456", "internal.example.test", "SECRETVALUE123", "hunter2-secret-value", "private.example.test"):
            self.assertNotIn(leaked, text)
        self.assertIn("Changed a file: config/settings.env", text)

    def test_two_hundred_and_one_live_tasks_say_truncated_and_list_at_most_two_hundred(self) -> None:
        for _ in range(201):
            self.agent("worker-bulk")
        _, body = self.activity()
        self.assertEqual(200, len(body["agents"][0]["tasks"]))
        self.assertEqual({"agents": 1, "working": 1, "waiting": 0, "blocked": 0, "hidden_tasks": 0}, body["summary"])
        self.assertTrue(body["truncated"])


if __name__ == "__main__":
    unittest.main()
