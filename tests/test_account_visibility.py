"""Stage 17a.1 (D-033, D-028 addendum): what each reader sees, the anonymised Status page and timeline, and sign-in activity.

The leak test is the point of the first half: whatever the Status page, the capacity view and the timeline say about work a reader may not read
must contain no name, text, identifier or result of that work.
"""
from __future__ import annotations

import json
import re
import unittest
from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand import task_names, timeline, visibility
from tests import fast_fixtures
from tests.account_world import LevelWorld, SECOND
from tests.intent_world import REPOSITORY
from tests.zone_pin import pin_zone

MARKER = "a task in a project not shared with you"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def normalised(message: str) -> str:
    return re.sub(r"(rq|wp|T)-[0-9a-f-]+|(?i:task)\s+\S+", "ID", message)


class ReadSurfaceTests(LevelWorld):
    def review_state(self) -> None:
        self.set_state(self.tasks[0], "HUMAN_APPROVAL_REQUIRED")

    def test_a_stranger_sees_nothing_of_the_work_on_any_surface_and_cannot_tell_it_exists(self) -> None:
        self.review_state()
        running, waiting, task = self.running["request_id"], self.waiting["plan"]["plan_id"], self.tasks[0]
        missing = {"request": "rq-0000000000000000", "plan": "wp-0000000000000000", "task": "T-NONE"}
        listing = self.read("dana-phone", "/api/v1/requests")[1]["requests"]
        self.assertEqual([], listing)
        self.assertEqual([], self.read("dana-phone", "/api/v1/requests?cleared=1")[1]["requests"])
        self.assertEqual([], self.read("dana-phone", "/api/v1/work-plans")[1]["plans"])
        attention = self.read("dana-phone", "/api/v1/attention")[1]
        self.assertNotIn(task, json.dumps(attention))
        self.assertNotIn(waiting, json.dumps(attention))
        # The same answer for work that exists and work that does not: a hidden request is "not known", not "forbidden".
        pairs = [(f"/api/v1/requests/{running}", f"/api/v1/requests/{missing['request']}"),
                 (f"/api/v1/requests/{running}/review", f"/api/v1/requests/{missing['request']}/review"),
                 (f"/api/v1/requests/{running}/diff?task={task}", f"/api/v1/requests/{missing['request']}/diff?task={task}"),
                 (f"/api/v1/work-plans/{waiting}", f"/api/v1/work-plans/{missing['plan']}"),
                 (f"/api/v1/tasks/{task}/diff", f"/api/v1/tasks/{missing['task']}/diff")]
        for hidden, absent in pairs:
            with self.subTest(hidden):
                shown, nothing = self.read("dana-phone", hidden), self.read("dana-phone", absent)
                self.assertEqual(404, shown[0])
                self.assertEqual((nothing[0], normalised(nothing[1]["message"])), (shown[0], normalised(shown[1]["message"])))
        for intent, target in (("request.cancel", running), ("work.confirm", waiting), ("task.approve", task)):
            with self.subTest(intent):
                status, body = self.read("dana-phone", f"/api/v1/intents/precondition?type={intent}&target={target}")
                self.assertEqual(403, status)
                self.assertIn("not shared with you", body["message"])

    def test_read_level_shows_requests_plans_progress_and_results_with_a_shared_marker_but_no_decisions(self) -> None:
        self.review_state()
        self.grant("Dana", "read")
        requests = {view["request_id"]: view for view in self.read("dana-phone", "/api/v1/requests")[1]["requests"]}
        self.assertEqual({self.running["request_id"], self.waiting["request_id"]}, set(requests))
        for view in requests.values():
            self.assertEqual(("Alice", "the phone", "read", True, False), (view["asked_by_name"], view["asked_from"], view["access"]["level"], view["access"]["shared"], view["access"]["mine"]))
            self.assertEqual({"read": True, "edit": False, "review": False, "approve": False}, view["access"]["can"])
        self.assertEqual({self.waiting["plan"]["plan_id"], self.running["plan"]["plan_id"]}, {plan["plan_id"] for plan in self.read("dana-phone", "/api/v1/work-plans")[1]["plans"]})
        self.assertEqual(200, self.read("dana-phone", f"/api/v1/work-plans/{self.waiting['plan']['plan_id']}")[0])
        attention = self.read("dana-phone", "/api/v1/attention")[1]
        approval = next(item for item in attention["items"] if item["subject"] == self.tasks[0])
        self.assertEqual([], approval["choices"])   # she may see the decision waiting but has no decision to make at this level
        review = self.read("dana-phone", f"/api/v1/requests/{self.running['request_id']}/review")
        self.assertEqual(200, review[0])
        task = review[1]["tasks"][0]
        self.assertEqual([], task["choices"])
        self.assertFalse(task["can_cancel"])
        self.assertEqual(("read", True), (review[1]["request"]["access"]["level"], review[1]["request"]["access"]["shared"]))

    def test_the_decisions_on_the_review_and_attention_pages_follow_the_level(self) -> None:
        self.review_state()
        wanted = {"read": set(), "edit": set(), "review": {"task.reject"}, "approve": {"task.approve", "task.reject"}}
        for level, intents in wanted.items():
            self.grant("Dana", level)
            with self.subTest(level=level):
                attention = self.read("dana-phone", "/api/v1/attention")[1]
                approval = next(item for item in attention["items"] if item["subject"] == self.tasks[0])
                self.assertEqual(intents, {choice["intent"] for choice in approval["choices"]} - {"task.cancel"})
                review = self.read("dana-phone", f"/api/v1/requests/{self.running['request_id']}/review")[1]
                self.assertEqual(intents, {choice["intent"] for choice in review["tasks"][0]["choices"]})
                self.assertEqual(acc.rank(level) >= acc.rank("edit"), review["tasks"][0]["can_cancel"])
        self.assertIn("task.cancel", {choice["intent"] for choice in approval["choices"]})   # edit level and above may also cancel

    def test_the_raw_feeds_that_list_everyones_work_by_name_are_for_administrators(self) -> None:
        for path in ("/api/v1/tasks", f"/api/v1/tasks/{self.tasks[0]}", "/api/v1/objectives", "/api/v1/events", "/api/v1/audit-events", "/api/v1/attempts", "/api/v1/blockers",
                     "/api/v1/dependencies", "/api/v1/jobs", "/api/v1/retry-decisions", "/api/v1/publications", "/api/v1/environments"):
            with self.subTest(path):
                for device in ("dana-phone", "alice-phone", "carol-phone"):
                    status, body = self.read(device, path)
                    self.assertEqual(403, status, (device, body))
                    self.assertIn("for administrators", body["message"])
                self.assertEqual(200, self.read("root-phone", path)[0])
        for path in ("/api/v1/health-summary", "/api/v1/fleet", "/api/v1/capacity", "/api/v1/repositories", "/api/v1/workers", "/api/v1/overview"):
            with self.subTest(path):
                self.assertEqual(200, self.read("dana-phone", path)[0])   # health, the Fleet, capacity and the project list are for everyone


class BeforeAccountsTests(LevelWorld):
    def set_up_accounts(self, *, attach: bool = True) -> None:   # no accounts at all: the single operator's devices, as D-032 had it
        return None

    def test_before_the_first_account_every_surface_is_exactly_as_it_was(self) -> None:
        for path in ("/api/v1/tasks", "/api/v1/events", "/api/v1/requests", "/api/v1/attention", "/api/v1/timeline"):
            self.assertEqual(200, self.read("carol-phone", path)[0], path)
        self.assertEqual(2, len(self.read("carol-phone", "/api/v1/requests")[1]["requests"]))
        kinds = [entry["kind"] for entry in self.read("carol-phone", "/api/v1/timeline")[1]["data"]["kinds"]]
        self.assertIn("signin", kinds)   # before any account exists a person's device is the single operator's, who sees sign-in activity
        view = self.read("carol-phone", f"/api/v1/requests/{self.running['request_id']}")[1]["request"]
        self.assertEqual(("approve", False), (view["access"]["level"], view["access"]["shared"]))
        self.assertTrue(all(view["access"]["can"].values()))
        status, body = self.attempt("carol-phone", "request.cancel", self.waiting["request_id"], {"reason": "Canceled in the test"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)   # and acts on any request


class StatusLeakTests(LevelWorld):
    """Bob has his own work in the second project and no access to Alice's.  What the Status surfaces say about Alice's work to him is judged against everything of hers."""

    def setUp(self) -> None:
        super().setUp()
        self.bobs = self.ask("bob-phone", "Bob keeps this one private", SECOND)
        self.clock.advance(seconds=5)
        self.bobs_tasks = self.confirm("bob-phone", self.bobs)
        with self.db.transaction() as connection:
            for event, task in (("WORKER_STARTED", self.tasks[0]), ("DISPATCH_FAILED", self.tasks[0]), ("TASK_APPROVED", self.tasks[0]), ("CANCELED", self.tasks[0])):
                self.db.audit(connection, actor="alice-phone", event_type=event, reason="the words of the audit row", controller_version="t", policy_version="t",
                              repository_id=REPOSITORY, task_id=task, details={"note": "secret detail"})
            self.db.audit(connection, actor="alice-phone", event_type="REPOSITORY_PAUSE_CHANGED", reason="r", controller_version="t", policy_version="t", repository_id=REPOSITORY)
        self.set_state(self.tasks[0], "HUMAN_APPROVAL_REQUIRED")
        self.set_state(self.bobs_tasks[0], "STALLED")
        self.secrets = [self.running["request_id"], self.waiting["request_id"], self.waiting["plan"]["plan_id"], *self.tasks, "Work that has started", "Plan that waits for confirmation",
                        "alice-phone", "alice-laptop", "Alice", "secret detail", "the words of the audit row"]
        objective = self.db.query("SELECT plan_id FROM objective_plans")
        self.secrets += [row["plan_id"] for row in objective if row["plan_id"] not in {self.running["request_id"]}][:1]

    SURFACES = ("/api/v1/dashboard?limit=50", "/api/v1/capacity", "/api/v1/timeline?limit=100", "/api/v1/health-summary", "/api/v1/status", "/api/v1/overview", "/api/v1/fleet",
                "/api/v1/workers", "/api/v1/session")

    def test_what_the_status_surfaces_say_to_a_stranger_names_nothing_of_the_work(self) -> None:
        everything = ""
        for path in self.SURFACES:
            status, body = self.read("bob-phone", path)
            self.assertEqual(200, status, (path, body))
            everything += json.dumps(body, sort_keys=True)
        for secret in self.secrets:
            self.assertNotIn(secret, everything, secret)
        self.assertNotIn(REPOSITORY, everything.replace(SECOND, ""), "the other project's name stays out of the Status page")
        dashboard = self.read("bob-phone", "/api/v1/dashboard?limit=50")[1]["data"]
        self.assertIn(MARKER, json.dumps(dashboard["recent_activity"]))
        timeline_text = " ".join(entry["sentence"] for entry in self.read("bob-phone", "/api/v1/timeline?limit=100")[1]["data"]["events"])
        self.assertIn(f"A worker started ({MARKER}).", timeline_text)
        self.assertIn(f"Starting a worker failed ({MARKER}).", timeline_text)

    def test_the_readers_own_work_is_shown_as_it_is_and_an_admin_sees_everything(self) -> None:
        bob_view = json.dumps(self.read("bob-phone", "/api/v1/dashboard?limit=50")[1])
        self.assertIn(self.bobs_tasks[0], bob_view)
        root = json.dumps(self.read("root-phone", "/api/v1/dashboard?limit=50")[1])
        self.assertIn(self.tasks[0], root)
        self.assertIn(self.bobs_tasks[0], root)
        timeline_text = " ".join(entry["sentence"] for entry in self.read("root-phone", "/api/v1/timeline?limit=100")[1]["data"]["events"])
        self.assertIn(f"A worker started ({self.tasks[0]}).", timeline_text)
        self.assertNotIn(MARKER, timeline_text)

    def test_the_cancellation_log_shows_a_stranger_no_id_name_or_reason_and_an_admin_the_name(self) -> None:      # FC-31.6b
        stranger = self.read("bob-phone", "/api/v1/timeline?log=all&limit=25")
        self.assertEqual(200, stranger[0], stranger)
        events = stranger[1]["data"]["events"]
        self.assertEqual({"canceled", "failed"}, {event["outcome"] for event in events})
        text = json.dumps(stranger[1], sort_keys=True)
        for secret in self.secrets:
            self.assertNotIn(secret, text, secret)
        self.assertEqual({visibility.ANONYMOUS_LABEL}, {event["work_item"] for event in events})
        self.assertEqual({"Someone"}, {event["by"] for event in events})
        root = self.read("root-phone", "/api/v1/timeline?log=all&limit=25")[1]["data"]["events"]
        names = {event["work_item"] for event in root}
        self.assertNotIn(visibility.ANONYMOUS_LABEL, names)
        self.assertNotIn(self.tasks[0], names)      # (a name, not the raw id, when the task has one)
        self.assertTrue(all(event["by"] != "Someone" for event in root))

    def test_the_log_filter_refuses_a_bad_value_and_a_kind_with_it_and_leaves_the_plain_read_alone(self) -> None:      # FC-31.6b
        for path in ("/api/v1/timeline?log=everything", "/api/v1/timeline?log=all&kind=failure", "/api/v1/timeline?log="):
            self.assertNotEqual(200, self.read("root-phone", path)[0], path)
        plain = self.read("root-phone", "/api/v1/timeline?limit=100")[1]["data"]
        self.assertNotIn("log", plain)
        self.assertTrue(all("outcome" not in event and "work_item" not in event for event in plain["events"]))

    def test_a_grant_makes_the_work_readable_on_the_status_page_too(self) -> None:
        self.grant("Bob", "read")
        timeline_text = " ".join(entry["sentence"] for entry in self.read("bob-phone", "/api/v1/timeline?limit=100")[1]["data"]["events"])
        with self.db.transaction() as connection:
            name = task_names.of_task(connection, self.tasks[0])
        self.assertTrue(name)
        self.assertIn(f'A worker started (step "{name}").', timeline_text)      # (ECO-D-224: this reader is not an administrator, so the step is named by its title)
        self.assertIn(self.tasks[0], json.dumps(self.read("bob-phone", "/api/v1/dashboard?limit=50")[1]))

    def test_the_operator_summary_names_no_task_the_reader_may_not_read(self) -> None:
        operator = self.read("bob-phone", "/api/v1/dashboard?limit=50")[1]["data"]["operator"]
        text = json.dumps(operator)
        self.assertNotIn(self.tasks[0], text)
        self.assertNotIn(f"task:{self.tasks[0]}", text)
        anonymous = [item for item in operator["items"] if item.get("anonymous")]
        for item in anonymous:
            self.assertEqual({"anonymous", "title", "subject", "state", "reason", "next_action"}, set(item))
            self.assertEqual(MARKER, item["title"])

    def test_the_anonymising_functions_leave_no_identifier_name_or_result_in_capacity_integration_or_publication(self) -> None:
        nothing = visibility.Reading(False, False, lambda task_id, repository_id: False, lambda repository_id: False)
        capacity = {"running": [{"worker_id": "w-secret", "task_id": "T-secret", "repository_id": "secret/repo", "attempt_number": 3, "role": "implementation",
                                 "capability_id": "local:model", "started_at": "2026-10-09T10:00:00+00:00", "elapsed_seconds": 90, "state": "RUNNING"}],
                    "recent_attempts": [{"attempt_id": "a-secret", "task_id": "T-secret", "attempt_number": 3, "status": "SUCCEEDED", "started_at": "s", "completed_at": "2026-10-09T10:05:00+00:00"}],
                    "slots": {"in_use": 1, "model_slots": 2, "worker_limit": 4}}
        shown = visibility.anonymise_capacity(capacity, nothing)
        text = json.dumps(shown)
        for secret in ("w-secret", "T-secret", "secret/repo", "a-secret", "SUCCEEDED", '"attempt_number"'):
            self.assertNotIn(secret, text, secret)
        self.assertEqual(MARKER, shown["running"][0]["title"])
        self.assertEqual(("implementation", "RUNNING", {"in_use": 1, "model_slots": 2, "worker_limit": 4}), (shown["running"][0]["role"], shown["running"][0]["state"], shown["slots"]))
        dashboard = {"operator": None, "needs_attention": [{"task_id": "T-secret", "repository_id": "secret/repo", "state": "STALLED", "updated_at": "u", "objective": "secret goal"}],
                     "active_tasks": [{"task_id": "T-secret", "repository_id": "secret/repo", "state": "RUNNING", "updated_at": "u"}],
                     "local_integration": [{"integration_job_id": "ij-secret", "repository_id": "secret/repo", "task_id": "T-secret", "attempt_id": "a-secret", "status": "SIMULATED", "created_at": "c"}],
                     "publications": [{"intent_id": "pi-secret", "publication_id": "p-secret", "task_id": "T-secret", "repository_id": "secret/repo", "root_receipt_state": "PENDING"}],
                     "recent_activity": [{"audit_id": 5, "occurred_at": "o", "event_type": "TASK_APPROVED", "repository_id": "secret/repo", "task_id": "T-secret", "attempt_id": "a-secret"},
                                         {"audit_id": 6, "occurred_at": "o", "event_type": "SOMETHING", "repository_id": "secret/repo", "task_id": None, "attempt_id": None},
                                         {"audit_id": 7, "occurred_at": "o", "event_type": "FLEET_ACTIVATION", "repository_id": None, "task_id": None, "attempt_id": None}],
                     "work_counts": {"RUNNING": 1}}
        text = json.dumps(visibility.anonymise_dashboard(dashboard, nothing))
        for secret in ("T-secret", "secret/repo", "ij-secret", "pi-secret", "p-secret", "a-secret", "secret goal", "SIMULATED", "PENDING", "TASK_APPROVED"):
            self.assertNotIn(secret, text, secret)
        self.assertIn("FLEET_ACTIVATION", text)   # an event about no work at all stays
        self.assertEqual({"RUNNING": 1}, visibility.anonymise_dashboard(dashboard, nothing)["work_counts"])
        self.assertIs(dashboard, visibility.anonymise_dashboard(dashboard, visibility.FULL))

    def test_a_timeline_row_about_hidden_work_carries_no_identifier_in_any_sentence_form(self) -> None:
        row = {"audit_id": 9, "occurred_at": "o", "event_type": "TASK_CREATED", "repository_id": "secret/repo", "task_id": "T-secret", "details_json": "{}"}
        for event in ("TASK_CREATED", "REPOSITORY_PAUSE_CHANGED", "SOME_NEW_EVENT_TYPE", "DISPATCH_REFUSED"):
            entry = timeline.describe({**row, "event_type": event}, hide_work=True)
            self.assertNotIn("T-secret", entry["sentence"])
            self.assertNotIn("secret/repo", entry["sentence"])
            self.assertEqual({"audit_id", "occurred_at", "kind", "kind_label", "sentence"}, set(entry))


class WhyLineTests(LevelWorld):
    """FC-31.6c: the per-item Why on the Status page's active work.  Bob reads his own project only; Alice's task is a step his task waits for."""

    TITLE = "Zebra migration of the billing tables"

    def setUp(self) -> None:
        super().setUp()
        self.bobs = self.ask("bob-phone", "Bob keeps this one private", SECOND)
        self.clock.advance(seconds=5)
        self.bobs_tasks = self.confirm("bob-phone", self.bobs)
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='QUEUED' WHERE task_id=?", (self.bobs_tasks[0],))
            connection.execute("UPDATE tasks SET state='RUNNING',objective=? WHERE task_id=?", (self.TITLE, self.tasks[0]))
            connection.execute("INSERT INTO dependencies(task_id,depends_on_task_id,accepted_sha) VALUES(?,?,NULL)", (self.bobs_tasks[0], self.tasks[0]))

    def active(self, device: str, *, settings: bool = True) -> dict[str, dict]:
        from forgecommand.queries import QueryService
        with patch.object(QueryService, "_settings", lambda _self: self.controller.settings if settings else None):
            status, body = self.read(device, "/api/v1/dashboard?limit=50")
        self.assertEqual(200, status, body)
        return {row.get("task_id", f"hidden-{index}"): row for index, row in enumerate(body["data"]["active_tasks"])}

    def source_words(self) -> str:
        from forgecommand import queue_reason
        with self.db.transaction(immediate=False) as connection:
            found = queue_reason.for_task(connection, self.bobs_tasks[0], settings=self.controller.settings)
        assert found is not None
        return str(found["words"])

    def test_a_queued_row_says_what_the_one_source_says_and_a_running_row_says_nothing(self) -> None:
        rows = self.active("root-phone")
        self.assertEqual(self.source_words(), rows[self.bobs_tasks[0]]["why"])
        self.assertIn(self.TITLE, rows[self.bobs_tasks[0]]["why"])
        self.assertNotIn("why", rows[self.tasks[0]])

    def test_a_reader_of_the_task_but_not_of_its_step_gets_the_fixed_sentence_and_no_title(self) -> None:
        bobs = self.active("bob-phone")
        self.assertEqual("Waits for a step in work you cannot read.", bobs[self.bobs_tasks[0]]["why"])
        self.assertNotIn(self.TITLE, json.dumps(bobs[self.bobs_tasks[0]]))
        self.grant("Bob", "read")      # (a reader of the step too: the title is named again)
        self.assertIn(self.TITLE, self.active("bob-phone")[self.bobs_tasks[0]]["why"])

    def pause_since(self, stamp: str = "2026-10-12T14:18:00+00:00") -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('paused','true',?) ON CONFLICT(key) DO UPDATE SET value='true',updated_at=excluded.updated_at", (stamp,))

    def test_a_why_with_a_since_carries_why_time_and_a_why_without_one_does_not(self) -> None:
        """FC-31.6g3 (D-129): ``why_time`` is the time text inside ``why``, only when the sentence holds one."""
        task = self.bobs_tasks[0]
        self.assertNotIn("why_time", self.active("root-phone")[task])      # waiting for a step: no since in the words
        pin_zone(self)
        self.pause_since()
        row = self.active("root-phone")[task]
        self.assertEqual({"at": "2026-10-12T14:18:00+00:00", "text": "2026-10-12 10:18 AM EDT"}, row["why_time"])
        self.assertIn("New work is paused since 2026-10-12 10:18 AM EDT (", row["why"])
        self.assertNotIn("why_time", self.active("root-phone")[self.tasks[0]])      # a running row has no why

    def test_a_reader_with_a_hidden_step_keeps_why_time_and_the_hidden_words(self) -> None:
        pin_zone(self)
        self.pause_since()
        row = self.active("bob-phone")[self.bobs_tasks[0]]
        self.assertTrue(row["why"].endswith("It also waits for a step in work you cannot read."), row["why"])
        self.assertEqual("2026-10-12 10:18 AM EDT", row["why_time"]["text"])
        self.assertIn(row["why_time"]["text"], row["why"])
        self.assertNotIn(self.TITLE, json.dumps(row))

    def test_a_rework_row_never_has_why_time(self) -> None:
        self.pause_since()
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id=?", (self.bobs_tasks[0],))
        self.assertNotIn("why_time", self.active("root-phone")[self.bobs_tasks[0]])

    def test_a_hidden_queued_row_has_no_why(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='QUEUED' WHERE task_id=?", (self.tasks[0],))
        hidden = [row for key, row in self.active("bob-phone").items() if key.startswith("hidden-")]
        self.assertTrue(hidden)
        self.assertTrue(all("why" not in row for row in hidden))

    def test_without_settings_a_queued_row_has_no_why(self) -> None:
        self.assertNotIn("why", self.active("root-phone", settings=False)[self.bobs_tasks[0]])


class HiddenStepTests(LevelWorld):
    """FC-31.6c1 (D-119): Bob reads his own task and not Alice's step it waits for.  The Status operator items and lead and the request view's `waiting` must not name that step."""

    TITLE = "Zebra migration of the billing tables"
    HIDDEN = "Waits for a step in work you cannot read."
    ITEM_KEYS = {"subject", "state", "reason", "next_action", "auto_recoverable", "evidence_ref"}

    def setUp(self) -> None:
        super().setUp()
        self.bobs = self.ask("bob-phone", "Bob keeps this one private", SECOND)
        self.clock.advance(seconds=5)
        self.bobs_tasks = self.confirm("bob-phone", self.bobs)
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='QUEUED' WHERE task_id=?", (self.bobs_tasks[0],))
            connection.execute("UPDATE tasks SET state='RUNNING',objective=? WHERE task_id=?", (self.TITLE, self.tasks[0]))
            connection.execute("INSERT INTO dependencies(task_id,depends_on_task_id,accepted_sha) VALUES(?,?,NULL)", (self.bobs_tasks[0], self.tasks[0]))

    def operator(self, device: str) -> dict:
        from forgecommand.queries import QueryService
        with patch.object(QueryService, "_settings", lambda _self: self.controller.settings):
            status, body = self.read(device, "/api/v1/dashboard?limit=50")
        self.assertEqual(200, status, body)
        return body["data"]["operator"]

    def item(self, device: str) -> dict:
        found = [item for item in self.operator(device)["items"] if item.get("subject") == f"task:{self.bobs_tasks[0]}"]
        self.assertEqual(1, len(found), found)
        return found[0]

    def request_view(self, device: str) -> dict:
        status, body = self.read(device, f"/api/v1/requests/{self.bobs['request_id']}")
        self.assertEqual(200, status, body)
        return body["request"]

    def step_waiting(self, device: str) -> dict:
        return self.request_view(device)["tasks"][0]["waiting"]

    def source(self) -> dict:
        from forgecommand import queue_reason
        with self.db.transaction(immediate=False) as connection:
            found = queue_reason.for_task(connection, self.bobs_tasks[0], settings=self.controller.settings)
        assert found is not None
        return found

    def set_alice_step(self, state: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, self.tasks[0]))

    def assert_no_trace(self, text: str, where: str) -> None:
        for secret in (self.TITLE, self.tasks[0], f"task:{self.tasks[0]}"):
            self.assertNotIn(secret, text, f"{where}: {secret}")

    def test_the_status_operator_items_and_lead_say_the_fixed_sentence_to_a_reader_of_the_task_only(self) -> None:
        operator = self.operator("bob-phone")
        self.assert_no_trace(json.dumps(operator, sort_keys=True), "operator")
        item = self.item("bob-phone")
        self.assertEqual(self.HIDDEN, item["reason"])
        self.assertEqual(self.ITEM_KEYS, set(item))      # no key added for a restricted reader
        self.assertIs(False, item["auto_recoverable"])

    def test_a_waiting_task_that_leads_the_status_says_the_fixed_sentence_with_the_three_lead_keys(self) -> None:
        from forgecommand import queries
        real = queries.operator_view

        def only_tasks(*args, **kwargs):      # the system's other findings (the worker capabilities) outrank a waiting task; take them out so that the waiting task leads
            items, truncated = real(*args, **kwargs)
            return [item for item in items if str(item["subject"]).startswith("task:")], truncated

        with patch.object(queries, "operator_view", only_tasks):
            operator = self.operator("bob-phone")
            admin = self.operator("root-phone")
        lead = operator["lead"]
        self.assertEqual(f"task:{self.bobs_tasks[0]}", lead["subject"])
        self.assertEqual(self.HIDDEN, lead["reason"])
        self.assertEqual({"subject", "reason", "next_action"}, set(lead))
        self.assert_no_trace(json.dumps(operator, sort_keys=True), "operator")
        self.assertIn(self.TITLE, admin["lead"]["reason"])
        self.assertEqual({"subject", "reason", "next_action"}, set(admin["lead"]))
        for key in visibility.WAITS_KEYS:
            self.assertNotIn(key, json.dumps(admin), "an administrator is not shown the internal keys either")

    def test_the_request_view_and_the_review_page_say_the_fixed_sentence_and_list_no_blocker(self) -> None:
        waiting = self.step_waiting("bob-phone")
        self.assertEqual(self.HIDDEN, waiting["words"])
        self.assertNotIn("blockers", waiting)
        self.assertFalse(waiting["forever"])
        self.assertEqual("WAITING_FOR_DEPENDENCIES", waiting["code"])
        self.assert_no_trace(json.dumps(self.request_view("bob-phone"), sort_keys=True), "request")
        status, review = self.read("bob-phone", f"/api/v1/requests/{self.bobs['request_id']}/review")
        self.assertEqual(200, status, review)
        self.assert_no_trace(json.dumps(review, sort_keys=True), "review")
        page = review.get("review", review)
        self.assertEqual(self.HIDDEN, page["tasks"][0]["waiting"]["words"])

    def test_a_grant_of_read_on_the_step_brings_the_title_back_and_an_administrator_sees_the_source_words(self) -> None:
        source = self.source()
        self.assertEqual(source["words"], self.step_waiting("root-phone")["words"])
        admin_item = self.item("root-phone")
        self.assertIn(self.TITLE, admin_item["reason"])
        self.assertIn(self.TITLE, source["words"])
        self.grant("Bob", "read")
        self.assertEqual(source["words"], self.step_waiting("bob-phone")["words"])
        self.assertEqual(source["blockers"][0]["task_id"], self.step_waiting("bob-phone")["blockers"][0]["task_id"])
        self.assertEqual(admin_item, self.item("bob-phone"))      # a reader of the step too sees exactly what an administrator sees

    def test_a_step_that_ended_badly_gives_a_restricted_reader_the_same_answer_as_a_running_one(self) -> None:
        def answers() -> dict:
            view = self.request_view("bob-phone")
            return {"waiting": view["tasks"][0]["waiting"], "label": view["state_label"], "detail": view["state_detail"], "next": view["next_steps"], "item": self.item("bob-phone")}
        running = answers()
        for state in ("FAILED", "CANCELED", "BLOCKED", "HUMAN_APPROVAL_REQUIRED"):
            self.set_alice_step(state)
            self.assertEqual(running, answers(), state)
        self.assertFalse(running["waiting"]["forever"])
        self.assertIs(False, running["item"]["auto_recoverable"])
        self.set_alice_step("FAILED")
        self.assertTrue(self.step_waiting("root-phone")["forever"], "an administrator is still told the step ended badly")

    def test_a_task_held_by_a_person_keeps_its_own_words_and_loses_only_the_names(self) -> None:
        from forgecommand import task_holds
        task_holds.hold(self.controller, self.bobs_tasks[0], actor="test", reason="waiting for the release")
        source = self.source()
        self.assertEqual("HELD", source["code"])
        self.assertIn(self.TITLE, source["words"])
        waiting = self.step_waiting("bob-phone")
        self.assertEqual("HELD", waiting["code"])
        self.assertTrue(waiting["forever"])
        self.assertEqual(source["words"].split(" It also waits for:")[0] + " It also waits for a step in work you cannot read.", waiting["words"])
        self.assertNotIn("blockers", waiting)
        self.assert_no_trace(json.dumps(self.request_view("bob-phone"), sort_keys=True), "request")
        item = self.item("bob-phone")
        self.assertEqual(waiting["words"], item["reason"])
        self.assertEqual(self.ITEM_KEYS, set(item))
        self.assertIs(False, item["auto_recoverable"])      # held: a person must act, as for an administrator

    def test_the_request_card_detail_and_its_time_come_from_the_same_reason_for_a_restricted_reader(self) -> None:      # FC-31.6g3
        from forgecommand import task_holds
        task_holds.hold(self.controller, self.bobs_tasks[0], actor="test", reason="waiting for the release")
        view = self.request_view("bob-phone")
        waiting = view["tasks"][0]["waiting"]
        self.assertEqual("HELD", waiting["code"])
        self.assertEqual(waiting["words"], view["state_detail"])
        self.assertEqual(waiting["sentence_time"], view["state_detail_time"])
        self.assertIn(view["state_detail_time"]["text"], view["state_detail"])
        self.assertNotIn(self.TITLE, json.dumps(view))

    def test_the_why_of_a_held_task_keeps_its_own_words_for_a_restricted_reader(self) -> None:      # (it was the fixed sentence for every hidden step before)
        from forgecommand import task_holds
        from forgecommand.queries import QueryService
        task_holds.hold(self.controller, self.bobs_tasks[0], actor="test", reason="waiting for the release")
        with patch.object(QueryService, "_settings", lambda _self: self.controller.settings):
            rows = {row.get("task_id"): row for row in self.read("bob-phone", "/api/v1/dashboard?limit=50")[1]["data"]["active_tasks"]}
        why = rows[self.bobs_tasks[0]]["why"]
        self.assertEqual(self.step_waiting("bob-phone")["words"], why)
        self.assertTrue(why.startswith(task_holds.HELD_WORDS), why)
        self.assertTrue(why.endswith("It also waits for a step in work you cannot read."), why)
        self.assert_no_trace(why, "why")

    def test_a_pause_switch_with_a_hidden_step_keeps_the_switch_words(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('paused','true','2026-10-12T14:18:00+00:00') ON CONFLICT(key) DO UPDATE SET value='true'")
        waiting = self.step_waiting("bob-phone")
        self.assertEqual("NEW_WORK_PAUSED", waiting["code"])
        self.assertTrue(waiting["words"].endswith("This task starts by itself when new work is resumed. It also waits for a step in work you cannot read."), waiting["words"])
        self.assertNotIn("blockers", waiting)
        self.assert_no_trace(json.dumps(self.request_view("bob-phone"), sort_keys=True), "request")
        self.assertIs(True, self.item("bob-phone")["auto_recoverable"])

    def test_the_command_line_status_answer_carries_no_internal_key(self) -> None:
        import contextlib
        import io
        from forgecommand import cli
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["--root", str(self.root), "status"])
        answer = json.loads(output.getvalue())
        self.assertIn(f"task:{self.bobs_tasks[0]}", json.dumps(answer["operator"]["items"]), "the waiting task is among the items")
        for key in visibility.WAITS_KEYS:
            self.assertNotIn(key, json.dumps(answer["operator"], sort_keys=True))


class HiddenStepLeadTests(unittest.TestCase):
    """FC-31.6c1 repair 1 (D-119): the lead of the operator summary, built by ``operator_state.rollup``, is worded for the reader like the item it comes from, and keeps exactly its three keys."""

    TITLE = "Zebra migration of the billing tables"
    LEAD_KEYS = {"subject", "reason", "next_action"}

    def operator(self) -> dict:
        from forgecommand import operator_state as ops
        reason = {"code": "WAITING_FOR_DEPENDENCIES", "forever": False, "words": f"Waits for: {self.TITLE} (running).", "action": None,
                  "blockers": [{"task_id": "T-STEP", "title": self.TITLE, "state": "RUNNING", "state_words": "running"}]}
        item = ops.classify_task("T-WAIT", "QUEUED", queued_reason=reason)
        self.assertEqual(ops.WAITING, item["state"])
        return {**ops.rollup([item]), "items": [item]}

    def assert_no_internal_keys(self, shown: dict) -> None:
        for key in visibility.WAITS_KEYS:
            self.assertNotIn(key, json.dumps(shown, sort_keys=True))

    @staticmethod
    def reading(*, readable: set[str]) -> visibility.Reading:
        return visibility.Reading(False, False, lambda task_id, repository_id: task_id in readable)

    def test_a_reader_of_the_task_and_not_of_the_step_is_told_the_fixed_sentence_and_the_title_is_nowhere(self) -> None:
        shown = visibility.anonymise_operator(self.operator(), self.reading(readable={"T-WAIT"}))
        self.assertEqual(visibility.HIDDEN_STEP_WORDS, shown["lead"]["reason"])
        self.assertEqual(self.LEAD_KEYS, set(shown["lead"]))
        self.assertNotIn(self.TITLE, json.dumps(shown, sort_keys=True))
        self.assert_no_internal_keys(shown)

    def test_a_reader_of_both_steps_and_a_full_reading_see_the_words_unchanged_with_the_same_three_keys(self) -> None:
        for reading in (self.reading(readable={"T-WAIT", "T-STEP"}), visibility.FULL):
            with self.subTest(sees_all=reading.sees_all):
                shown = visibility.anonymise_operator(self.operator(), reading)
                self.assertIn(self.TITLE, shown["lead"]["reason"])
                self.assertEqual(self.LEAD_KEYS, set(shown["lead"]))
                self.assert_no_internal_keys(shown)


class SignInActivityTests(LevelWorld):
    PROXY = "X-Forwarded-For"

    def sign_ins(self) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.audit("SIGN_IN")]

    def visit(self, device: str, address: str) -> int:
        return self.get("/api/v1/session", self.people[device], **{self.PROXY: address})[0]

    def setUp(self) -> None:
        super().setUp()
        self.mono.now += 31 * 60   # everyone who used the fixture is idle again: the next request is a new visit

    def test_a_sign_in_is_the_first_request_after_thirty_minutes_idle_and_is_one_row_per_visit(self) -> None:
        before = len(self.sign_ins())
        self.assertEqual(200, self.visit("alice-phone", "203.0.113.7"))
        self.assertEqual(before + 1, len(self.sign_ins()))
        for _ in range(5):
            self.visit("alice-phone", "203.0.113.7")
        self.assertEqual(before + 1, len(self.sign_ins()), "requests inside a visit write nothing")
        self.mono.now += 29 * 60
        self.visit("alice-phone", "203.0.113.7")
        self.assertEqual(before + 1, len(self.sign_ins()), "29 minutes of silence is still the same visit")
        self.mono.now += 31 * 60
        self.visit("alice-phone", "203.0.113.8")
        rows = self.sign_ins()
        self.assertEqual(before + 2, len(rows))
        newest = rows[-1]
        self.assertEqual(("Alice", "alice-phone", "token"), (newest["account_name"], newest["device"], newest["method"]))
        self.assertIn("203.0.113.8", newest["address"])
        self.assertRegex(newest["account_id"], r"^ac-[0-9a-f]{16}$")
        self.visit("alice-laptop", "203.0.113.9")   # another device is another visit
        self.assertEqual(before + 3, len(self.sign_ins()))
        self.assertEqual("alice-laptop", self.audit("SIGN_IN")[-1]["actor"])

    def test_a_device_with_no_account_signs_in_without_one_and_no_row_holds_a_token(self) -> None:
        self.visit("carol-phone", "198.51.100.4")
        row = self.sign_ins()[-1]
        self.assertEqual((None, None, "carol-phone"), (row["account_id"], row["account_name"], row["device"]))
        for token in self.people.values():
            self.assertNotIn(token.split(".")[2], json.dumps([dict(r) for r in self.audit("SIGN_IN")], default=str))

    def test_sign_in_activity_is_a_timeline_kind_for_administrators_only(self) -> None:
        self.visit("alice-phone", "203.0.113.7")
        self.get("/api/v1/session", "fct1." + "0" * 16 + "." + "0" * 64, **{self.PROXY: "203.0.113.50"})
        admin = self.read("root-phone", "/api/v1/timeline?limit=100")[1]["data"]
        self.assertIn(("signin", "Sign-in activity"), [(item["kind"], item["label"]) for item in admin["kinds"]])
        sentences = [entry["sentence"] for entry in self.read("root-phone", "/api/v1/timeline?kind=signin&limit=100")[1]["data"]["events"]]
        self.assertTrue(any(re.fullmatch(r"Alice signed in from alice-phone at 127\.0\.0\.1 \(proxy says 203\.0\.113\.7\)\.", text) for text in sentences), sentences)
        self.assertTrue(any("A sign-in was refused because the access token was missing or invalid at 203.0.113.50" in text for text in sentences), sentences)
        for device in ("alice-phone", "dana-phone", "carol-phone"):
            data = self.read(device, "/api/v1/timeline?limit=100")[1]["data"]
            self.assertNotIn("signin", [item["kind"] for item in data["kinds"]], device)
            self.assertNotIn("signin", [entry["kind"] for entry in data["events"]])
            self.assertNotIn("203.0.113", json.dumps(data))
            status, body = self.read(device, "/api/v1/timeline?kind=signin")
            self.assertEqual(400, status, device)
        self.assertEqual(["signin"], sorted({entry["kind"] for entry in self.read("root-phone", "/api/v1/timeline?kind=signin")[1]["data"]["events"]}))

    def test_a_page_without_a_token_and_a_repeated_wrong_token_are_not_counted_as_guesses(self) -> None:
        """F-058 (live 2026-10-10): a dashboard page opened without a saved token sends several requests with no credential at once; they were counted
        as five failed sign-ins in one second, the address had to wait, and the person's correct token was then refused too."""
        address = "198.51.100.13"
        for _ in range(12):
            self.assertEqual(401, self.get("/api/v1/session", "", **{self.PROXY: address})[0])
        bad = "fct1." + "0" * 16 + "." + "0" * 64
        for _ in range(12):  # the same wrong token from several requests at once is one attempt
            self.assertEqual(401, self.get("/api/v1/session", bad, **{self.PROXY: address})[0])
        self.assertEqual([], self.audit("SIGN_IN_REPEATED_FAILURES"))
        self.assertEqual(200, self.get("/api/v1/session", self.people["alice-phone"], **{self.PROXY: address})[0])

    def test_five_failures_from_one_address_warn_on_status_and_make_it_wait_longer_each_time_but_never_for_good(self) -> None:
        guesses = iter("fct1." + "0" * 16 + "." + f"{n:064x}" for n in range(1, 10_000))
        address = "198.51.100.9"
        statuses = [self.get("/api/v1/session", next(guesses), **{self.PROXY: address})[0] for _ in range(5)]
        self.assertEqual([401] * 5, statuses)
        bad = next(guesses)
        status, _h, body = self.get("/api/v1/session", bad, **{self.PROXY: address})
        self.assertEqual(429, status)
        self.assertRegex(body["message"], r"has to wait 10 seconds")
        self.assertIn("Nothing is blocked for good", body["message"])
        # While it waits, a correct token is still accepted (F-058: the wait slows guesses, it never locks the owner out).
        self.assertEqual(200, self.get("/api/v1/session", self.people["alice-phone"], **{self.PROXY: address})[0])
        self.assertEqual(200, self.get("/api/v1/session", self.people["alice-phone"], **{self.PROXY: "198.51.100.77"})[0])
        # Status warns the administrator, naming the address; nobody else is shown it.
        summary = self.read("root-phone", "/api/v1/health-summary")[1]["data"]
        row = next(item for item in summary["rows"] if item["area"] == "sign_ins")
        self.assertEqual(("DEGRADED", "amber"), (row["state"], row["level"]))
        self.assertIn(address, row["sentence"])
        self.assertIn(address, json.dumps(summary["lead"]) + json.dumps(summary["rows"]))
        for device in ("alice-phone", "carol-phone"):
            self.assertNotIn(address, json.dumps(self.read(device, "/api/v1/health-summary")[1]))
            self.assertNotIn("sign_ins", [item["area"] for item in self.read(device, "/api/v1/health-summary")[1]["data"]["rows"]])
        # One counted line, however many more attempts follow.
        self.assertEqual(1, len(self.audit("SIGN_IN_REPEATED_FAILURES")))
        details = json.loads(self.audit("SIGN_IN_REPEATED_FAILURES")[0]["details_json"])
        self.assertEqual((address, 5, 10), (details["client"], details["failures"], details["wait_seconds"]))
        # After the wait it may try again; a failure then makes the next wait longer (30 s), then 60, 120 and at most 300.
        waits = []
        for expected in (10, 30, 60, 120, 300, 300):
            self.mono.now += expected + 1
            self.assertEqual(401, self.get("/api/v1/session", next(guesses), **{self.PROXY: address})[0])
            status, _h, body = self.get("/api/v1/session", next(guesses), **{self.PROXY: address})
            self.assertEqual(429, status)
            waits.append(int(re.search(r"wait (\d+) second", body["message"]).group(1)))
        self.assertEqual([30, 60, 120, 300, 300, 300], waits)
        self.assertEqual(1, len(self.audit("SIGN_IN_REPEATED_FAILURES")))
        # Nothing is blocked for good: after the wait, and after ten quiet minutes, the right token works and the streak is forgotten.
        self.mono.now += 11 * 60
        self.assertEqual(200, self.get("/api/v1/session", self.people["alice-phone"], **{self.PROXY: address})[0])
        self.assertEqual(401, self.get("/api/v1/session", bad, **{self.PROXY: address})[0])
        self.assertNotIn("sign_ins", [item["area"] for item in self.read("root-phone", "/api/v1/health-summary")[1]["data"]["rows"]])

    def test_a_local_address_is_never_made_to_wait_because_a_proxy_on_this_machine_stands_for_everyone(self) -> None:
        bad = "fct1." + "0" * 16 + "." + "0" * 64
        for _ in range(8):
            self.assertEqual(401, self.get("/api/v1/session", bad)[0])
        self.assertEqual(200, self.get("/api/v1/session", self.people["alice-phone"])[0])

    def test_the_tracker_alone(self) -> None:
        now = [100.0]
        tracker = acc.SignInTracker(lambda: now[0])
        for _ in range(4):
            self.assertEqual(0, tracker.failed("a")["wait_seconds"])
        self.assertEqual({"failures": 5, "wait_seconds": 10, "first_wait": True}, tracker.failed("a"))
        self.assertEqual(10, tracker.waiting_seconds("a"))
        self.assertEqual(0, tracker.waiting_seconds("other"))
        now[0] += 11
        self.assertEqual({"failures": 6, "wait_seconds": 30, "first_wait": False}, tracker.failed("a"))
        now[0] += 601   # ten quiet minutes forget the streak
        self.assertEqual(1, tracker.failed("a")["failures"])
        self.assertEqual([], tracker.warnings())
        self.assertTrue(tracker.new_visit("t"))
        self.assertFalse(tracker.new_visit("t"))
        now[0] += acc.SIGN_IN_IDLE_SECONDS
        self.assertTrue(tracker.new_visit("t"))


if __name__ == "__main__":
    unittest.main()
