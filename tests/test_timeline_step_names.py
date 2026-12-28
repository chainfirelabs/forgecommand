"""ECO-D-224: timeline sentences (Status recent events and the logs), the stopped-work summary and the operator state name a step by its title, while machine fields and commands keep the
task id.  ECO-D-231: for an administrator, timeline sentences name the task by its id instead, and ``sentence_task`` says which id that is.  A caller without sign-in and a person's device
before any account exists are not administrators.  A reader who may not read a step sees neither its name nor its id."""
from __future__ import annotations

import json
import unittest

from forgecommand import diagnose, timeline, visibility
from forgecommand.intents import local_principal
from forgecommand.operator_state import classify_task, operator_view
from forgecommand.queries import QueryService
from tests import fast_fixtures
from tests.account_world import LevelWorld, SharingWorld

NAME = "Add the greeting"
REFUSAL = "no eligible capability for planned task {task}: local-primary: model_role_mismatch"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _row(event: str, task: str | None = "T-1", **extra) -> dict:
    return {"audit_id": 1, "occurred_at": "2026-10-07T00:00:00+00:00", "event_type": event, "task_id": task, "repository_id": "demo", "details_json": "{}", "reason": None, **extra}


class TimelineSentenceTests(unittest.TestCase):
    def test_a_named_step_is_named_and_an_unnamed_one_keeps_todays_words(self) -> None:
        self.assertEqual('A worker started (step "Add the greeting").', timeline.describe(_row("WORKER_STARTED"), step=NAME)["sentence"])
        self.assertEqual('A person canceled a task (step "Add the greeting").', timeline.describe(_row("TASK_CANCEL_REQUESTED"), step=NAME)["sentence"])
        self.assertEqual('Something new happened. (step "Add the greeting")', timeline.describe(_row("SOMETHING_NEW_HAPPENED"), step=NAME)["sentence"].removeprefix("Recorded: "))
        self.assertEqual("A worker started (T-1).", timeline.describe(_row("WORKER_STARTED"))["sentence"])

    def test_hidden_work_stays_anonymous_even_when_a_name_is_passed(self) -> None:
        sentence = timeline.describe(_row("WORKER_STARTED"), hide_work=True, step=NAME)["sentence"]
        self.assertEqual(f"A worker started ({visibility.ANONYMOUS_LABEL}).", sentence)

    def test_with_names_a_reader_gets_the_step_title_and_only_visible_ids_are_asked_for(self) -> None:
        asked: list[list[str]] = []

        def names_of(ids):
            asked.append(list(ids))
            return {item: f"Name of {item}" for item in ids}

        reading = visibility.Reading(sees_all=False, admin_view=False, task_ok=lambda task_id, repository_id: task_id == "T-1")
        rows = [_row("WORKER_STARTED", "T-1"), _row("WORKER_STARTED", "T-2", audit_id=2), _row("REQUEST_CANCELLED", "T-3", audit_id=3)]
        entries, _more = timeline.collect(rows, limit=10, kind=None, reading=reading, names_of=names_of)
        self.assertEqual([["T-1"]], asked)
        self.assertEqual('A worker started (step "Name of T-1").', entries[0]["sentence"])
        self.assertEqual(f"A worker started ({visibility.ANONYMOUS_LABEL}).", entries[1]["sentence"])
        self.assertNotIn("Name of", entries[2]["sentence"])
        for entry in entries:
            self.assertNotIn("sentence_task", entry)

    def test_with_names_a_task_that_gets_no_name_keeps_the_id_and_no_task_field(self) -> None:
        entries, _more = timeline.collect([_row("WORKER_STARTED", "T-1")], limit=10, kind=None, names_of=lambda ids: {})
        self.assertEqual("A worker started (T-1).", entries[0]["sentence"])
        self.assertNotIn("sentence_task", entries[0])

    def test_without_names_a_reader_gets_the_id_and_hidden_work_stays_anonymous(self) -> None:
        reading = visibility.Reading(sees_all=False, admin_view=False, task_ok=lambda task_id, repository_id: task_id == "T-1")
        rows = [_row("WORKER_STARTED", "T-1"), _row("WORKER_STARTED", "T-2", audit_id=2)]
        entries, _more = timeline.collect(rows, limit=10, kind=None, reading=reading)
        self.assertEqual("A worker started (T-1).", entries[0]["sentence"])
        self.assertEqual("T-1", entries[0]["sentence_task"])
        self.assertEqual(f"A worker started ({visibility.ANONYMOUS_LABEL}).", entries[1]["sentence"])
        self.assertNotIn("sentence_task", entries[1])
        self.assertNotIn("T-2", json.dumps(entries[1]))

    def test_the_task_field_is_set_only_where_the_sentence_itself_names_the_task(self) -> None:
        for event in ("CANCELED", "TASK_CANCEL_REQUESTED", "SOMETHING_NEW_HAPPENED"):
            self.assertEqual("T-1", timeline.describe(_row(event)).get("sentence_task"), event)
        typed = json.dumps({"by": "person", "reason_given": True})
        for row in (_row("REQUEST_CANCELLED", details_json=typed, reason="see (T-1)"), _row("KILL_SWITCH_CHANGED"), _row("DISPATCH_PAUSED_BY_NOBODY", None),
                    _row("WORKER_STARTED", "T 1 (odd)"), _row("REQUEST_CONFIRMED")):
            self.assertNotIn("sentence_task", timeline.describe(row), row)
        self.assertNotIn("sentence_task", timeline.describe(_row("WORKER_STARTED"), step=NAME))      # (a sentence that names the step shows no id)


class StepNameReaderTests(LevelWorld):
    def setUp(self) -> None:
        super().setUp()
        self.task = self.tasks[0]
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET display_name=?,state='READY' WHERE task_id=?", (NAME, self.task))
            self.db.audit(connection, actor="test", event_type="CANCELED", reason="stopped", controller_version="v", policy_version="p", task_id=self.task, details={})
            self.db.audit(connection, actor="test", event_type="DISPATCH_DEFERRED", reason="dispatch was refused before launch", controller_version="v", policy_version="p",
                          task_id=self.task, details={"code": "dispatch_refused", "reason": REFUSAL.format(task=self.task)})

    def body(self, device: str, path: str) -> dict:
        status, body = self.read(device, path)
        self.assertEqual(200, status, body)
        return body["data"]

    def assert_named_by_title(self, events: list[dict], path: str) -> dict:
        """The entries of someone who is not an administrator: the cancellation reads with the step title, no sentence holds the id and no entry says which id a sentence names."""
        sentences = [event["sentence"] for event in events]
        self.assertIn(f'A task was canceled (step "{NAME}").', sentences, path)
        self.assertNotIn(self.task, json.dumps(sentences), path)
        self.assertEqual([], [event for event in events if "sentence_task" in event], path)
        return next(event for event in events if event["sentence"] == f'A task was canceled (step "{NAME}").')

    def test_recent_events_name_the_step_for_a_reader_who_is_not_an_administrator(self) -> None:
        self.assertFalse(self.service.viewer(self.principal("alice-phone")).admin)
        path = "/api/v1/timeline?limit=100"
        self.assert_named_by_title(self.body("alice-phone", path)["events"], path)

    def test_the_cancellation_log_shows_the_name_alone_to_a_reader_who_is_not_an_administrator(self) -> None:
        path = "/api/v1/timeline?log=canceled&limit=100"
        canceled = self.assert_named_by_title(self.body("alice-phone", path)["events"], path)
        self.assertEqual(NAME, canceled["work_item"])      # (without ``sentence_task`` the page shows the name and no id link)

    def test_an_administrator_reads_the_task_id_and_which_id_it_is(self) -> None:
        self.assertTrue(self.service.viewer(self.principal("root-phone")).admin)
        for path in ("/api/v1/timeline?limit=100", "/api/v1/timeline?log=canceled&limit=100"):
            shown = self.body("root-phone", path)["events"]
            canceled = next(event for event in shown if event["sentence"] == f"A task was canceled ({self.task}).")
            self.assertEqual(self.task, canceled["sentence_task"], path)
            self.assertNotIn(NAME, json.dumps([event["sentence"] for event in shown]), path)
            if "log=" in path:
                self.assertEqual(NAME, canceled["work_item"])      # (the log's Work item column is a name column, not a sentence)

    def test_the_workstation_socket_reads_the_task_id_as_an_administrator_does(self) -> None:
        database = self.controller.settings.database
        reading = self.service.reading(local_principal(database.parent, auth_method="socket"))
        events = QueryService(database).project("timeline", limit=100, reading=reading)["data"]["events"]
        canceled = next(event for event in events if event["sentence"] == f"A task was canceled ({self.task}).")
        self.assertEqual(self.task, canceled["sentence_task"])

    def test_a_reader_who_may_not_read_the_task_gets_the_anonymous_label_only(self) -> None:
        queries = QueryService(self.controller.settings.database)
        for path in ("/api/v1/timeline?limit=100", "/api/v1/timeline?log=canceled&limit=100"):
            hidden = self.body("dana-phone", path)["events"]
            self.assertIn(f"A task was canceled ({visibility.ANONYMOUS_LABEL}).", [event["sentence"] for event in hidden], path)
            self.assertNotIn(NAME, json.dumps(hidden), path)
            self.assertNotIn(self.task, json.dumps(hidden), path)
            self.assertEqual([], [event for event in hidden if "sentence_task" in event], path)
        nobody = json.dumps(queries.project("timeline", limit=100, reading=visibility.NOBODY)["data"])
        self.assertNotIn(NAME, nobody)
        self.assertNotIn(self.task, nobody)

    def test_a_caller_without_sign_in_is_not_an_administrator(self) -> None:
        events = QueryService(self.controller.settings.database).project("timeline", limit=100)["data"]["events"]
        self.assert_named_by_title(events, "no reading")

    def test_a_task_with_no_stored_name_gets_no_task_field_for_a_reader_who_is_not_an_administrator(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET display_name=NULL WHERE task_id=?", (self.task,))
        for path in ("/api/v1/timeline?limit=100", "/api/v1/timeline?log=canceled&limit=100"):
            shown = self.body("alice-phone", path)["events"]
            self.assertTrue([event for event in shown if event["sentence"].startswith("A task was canceled (")], path)
            self.assertEqual([], [event for event in shown if "sentence_task" in event], path)

    def test_the_operator_state_names_the_step_and_keeps_the_id_in_the_subject_and_command(self) -> None:
        with self.db.transaction() as connection:
            items, _truncated = operator_view(connection)
            bare, _truncated = operator_view(connection, names=False)
        item = next(item for item in items if item["subject"] == f"task:{self.task}")
        self.assertIn(f"no eligible capability for planned task {self.task}: local-primary", item["reason"])      # ECO-D-247: the id, never the title
        self.assertNotIn(NAME, json.dumps(items))
        self.assertEqual(f"forgecommand task show {self.task}", item["next_action"])
        self.assertNotIn(NAME, json.dumps(bare))
        self.assertIn(f"planned task {self.task}:", json.dumps(bare))

    def test_the_diagnostics_bundle_carries_no_task_name(self) -> None:
        status = json.loads(diagnose.collect(self.controller.settings.root)["status.json"])
        self.assertTrue(status["available"], status)
        self.assertIn("planned task", json.dumps(status))
        self.assertNotIn(NAME, json.dumps(status))

    def test_the_status_reads_never_show_the_name_to_a_reader_who_may_not_read_the_step(self) -> None:
        for path in ("/api/v1/dashboard?limit=50", "/api/v1/status"):
            if path.startswith("/api/v1/dashboard"):
                self.assertIn(NAME, json.dumps(self.body("alice-phone", path)), path)      # (the dashboard lists the task by its name)
            else:
                self.assertNotIn(NAME, json.dumps(self.body("alice-phone", path)), path)      # ECO-D-247: the refusal on Status names the id, so no title is in it
            self.assertNotIn(NAME, json.dumps(self.body("dana-phone", path)), path)
        queries = QueryService(self.controller.settings.database)
        for route in ("dashboard", "status"):
            self.assertNotIn(NAME, json.dumps(queries.project(route, limit=50, reading=visibility.NOBODY)["data"]), route)


class DeviceBeforeAccountsTests(SharingWorld):
    def test_a_persons_device_before_any_account_exists_is_not_an_administrator(self) -> None:
        task = self.confirm("alice-phone", self.ask("alice-phone", "Work that has started"))[0]
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET display_name=?,state='READY' WHERE task_id=?", (NAME, task))
            self.db.audit(connection, actor="test", event_type="CANCELED", reason="stopped", controller_version="v", policy_version="p", task_id=task, details={})
        self.assertFalse(self.accounts.list())
        viewer = self.service.viewer(self.principal("alice-phone"))
        self.assertEqual((False, True), (viewer.admin, viewer.admin_view))      # (it sees administrators' material, and is still not an administrator)
        for path in ("/api/v1/timeline?limit=100", "/api/v1/timeline?log=canceled&limit=100"):
            status, body = self.read("alice-phone", path)
            self.assertEqual(200, status, body)
            events = body["data"]["events"]
            self.assertIn(f'A task was canceled (step "{NAME}").', [event["sentence"] for event in events], path)
            self.assertNotIn(task, json.dumps([event["sentence"] for event in events]), path)
            self.assertEqual([], [event for event in events if "sentence_task" in event], path)


class OperatorSentenceTests(unittest.TestCase):
    def test_the_recorded_refusal_keeps_the_task_id_and_never_shows_a_title(self) -> None:
        deferral = {"code": "dispatch_refused", "reason": "Task T1 was not started: it waits for task T10. Run forgecommand task show T1."}
        item = classify_task("T1", "READY", dispatch_deferral=deferral)
        self.assertIn("Task T1 was not started: it waits for task T10. Run forgecommand task show T1.", item["reason"])
        self.assertEqual("task:T1", item["subject"])


if __name__ == "__main__":
    unittest.main()
