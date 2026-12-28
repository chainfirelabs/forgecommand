"""FC-22.3 (D-064): the dispatch hold.  A task a person holds never gets a new attempt, by any route, and a hold is released only by a person.

* Acceptance 1: every route that can start a task is driven against a held task and starts nothing (no attempt, no worker, no DISPATCH_DEFERRED row); after the release the next pass starts it.
* Acceptance 2: FINISH_STEP lets the running step finish and stops what follows; INTERRUPT stops the running step, keeps its work and leaves the task QUEUED and still held; an interrupt that is
  impossible still records the hold and says why; holding twice and releasing a task that is not held are no-ops; an ended task is refused; an automation principal cannot release.
* Acceptance 7: a held task says "Waiting: held by a person" on the request card, in ``task show``, on the Status facts and in the queue reasons.
"""
from __future__ import annotations

import dataclasses
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from unittest.mock import patch

from forgecommand import cli, operator_state, queue_reason, request_flow, task_holds
from forgecommand.errors import ConductorError
from forgecommand.intents import TOKEN_PRESETS, IntentForbidden
from forgecommand.task_holds import TaskHeld
from tests import fast_fixtures
from tests.intent_world import IntentWorld, REPOSITORY
from forgecommand.states import TaskState
from tests.test_machine_dispatch import MachineFixture
from tests.test_steering import SteeringWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class HoldWorld(IntentWorld):
    """A real controller with tasks T1..T4 (QUEUED), a person who may act on them and a stand-in for the endpoint health probe."""

    def setUp(self) -> None:
        super().setUp()
        self.controller.settings = dataclasses.replace(self.controller.settings, omp_execution_transport="herdr-tui", allow_unchecked_results=True)
        healthy = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        healthy.start()
        self.addCleanup(healthy.stop)
        self.person_token, self.person = self.token_principal("person", "human", *TOKEN_PRESETS["dashboard-actions"])
        self.robot_token, self.robot = self.token_principal("robot", "automation", "read", "task:cancel")

    # ---- the hold through the pipeline, as the Agent Map sends it
    def send(self, intent: str, target: str, params: dict | None = None, principal=None, *, bound: bool = True) -> dict:
        principal = principal or self.person
        kwargs = {"precondition_digest": self.service.precondition_digest(intent, target, params or {}, principal)} if bound else {}
        return self.service.submit(principal, self.envelope(intent, target, params or {}, **kwargs))

    def hold(self, task_id: str, mode: str | None = None, reason: str | None = None) -> dict:
        params = {key: value for key, value in (("mode", mode), ("reason", reason)) if value is not None}
        outcome = self.send("task.hold", task_id, params, bound=False)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def release(self, task_id: str) -> dict:
        outcome = self.send("task.release_hold", task_id, {})
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def state(self, task_id: str) -> str:
        return self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"]

    def set_state(self, task_id: str, state: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))

    def attempts(self, task_id: str) -> int:
        return self.db.query("SELECT COUNT(*) FROM attempts WHERE task_id=?", (task_id,))[0][0]

    def deferrals(self, task_id: str) -> list:
        return [row for row in self.db.query("SELECT event_type FROM audit_events WHERE task_id=? AND event_type IN ('DISPATCH_DEFERRED','DISPATCH_REFUSED_CAPACITY')", (task_id,))]

    def held(self, task_id: str) -> bool:
        with self.db.transaction(immediate=False) as connection:
            return task_holds.is_held(connection, task_id)


# ============================================================================================ acceptance 1: no path starts a held task
class NoPathStartsAHeldTask(HoldWorld):
    def test_refresh_ready_leaves_a_held_queued_task_queued_and_the_next_pass_after_the_release_starts_it(self) -> None:
        self.hold("T1")
        self.assertEqual(["T2", "T3", "T4"], sorted(self.controller.refresh_ready()))
        self.assertEqual("QUEUED", self.state("T1"))
        self.assertEqual(0, self.attempts("T1"))
        self.release("T1")
        self.assertEqual(["T1"], self.controller.refresh_ready())
        self.assertEqual("READY", self.state("T1"))

    def test_dispatch_ready_does_not_choose_a_held_ready_task_and_records_no_deferral(self) -> None:
        self.controller.refresh_ready()
        self.hold("T1")
        started: list[str] = []
        with patch.object(self.controller, "dispatch_task", side_effect=lambda task_id, **_: started.append(task_id) or {"task_id": task_id}), \
                patch.object(self.controller, "pane_runtime_healthy", return_value=True), patch.object(self.controller, "_refresh_dispatch_configuration", return_value=True):
            self.controller.dispatch_ready()
            self.assertNotIn("T1", started)
            self.assertTrue(started)
            self.assertEqual("READY", self.state("T1"))                       # (it waits where it is; it is just not chosen)
            self.assertEqual([], self.deferrals("T1"))
            started.clear()
            self.release("T1")
            self.controller.dispatch_ready()
            self.assertIn("T1", started)

    def test_dispatch_task_directly_refuses_a_held_ready_task_in_plain_words_and_records_nothing(self) -> None:
        self.controller.refresh_ready()
        self.hold("T1")
        with self.assertRaisesRegex(TaskHeld, "held by a person, so no new step starts"):
            self.controller.dispatch_task("T1")
        self.assertEqual((0, "READY"), (self.attempts("T1"), self.state("T1")))
        self.assertEqual([], self.deferrals("T1"))
        self.assertEqual([], self.db.query("SELECT * FROM workers"))

    def test_create_attempt_refuses_a_held_task_before_it_reuses_a_stored_created_attempt(self) -> None:
        self.controller.refresh_ready()
        packet = self.controller.create_attempt("T1")                              # (a CREATED attempt is stored while the task is READY)
        self.hold("T1")
        with self.assertRaisesRegex(TaskHeld, "held by a person"):
            self.controller.create_attempt("T1")
        with self.assertRaisesRegex(TaskHeld, "held by a person"):
            self.controller.dispatch_task("T1")
        self.assertEqual([packet["attempt_id"]], [row["attempt_id"] for row in self.db.query("SELECT attempt_id FROM attempts WHERE task_id='T1'")])
        self.release("T1")
        self.assertEqual(packet["attempt_id"], self.controller.create_attempt("T1")["attempt_id"])      # (the same stored attempt, once released)

    def test_a_hold_set_while_the_endpoint_is_probed_is_still_judged_inside_the_write_transaction(self) -> None:
        self.controller.refresh_ready()
        real = self.controller._planned_role
        fired: list[bool] = []

        def hold_in_the_gap(connection, task_id):      # (called after the early guard and before the write transaction takes its snapshot)
            if not fired and task_id == "T1":
                fired.append(True)
                self.hold("T1")
            return real(connection, task_id)
        with patch.object(self.controller, "_planned_role", side_effect=hold_in_the_gap):
            with self.assertRaisesRegex(TaskHeld, "held by a person"):
                self.controller.create_attempt("T1")
        self.assertEqual(0, self.attempts("T1"))

    def test_a_retry_of_a_held_task_is_accepted_but_nothing_starts_until_the_release(self) -> None:
        self.set_state("T1", "STALLED")
        self.hold("T1")
        self.controller.review_task("T1", "retry", "try again", actor="person")
        self.assertEqual("QUEUED", self.state("T1"))                              # (the retry is accepted)
        self.assertNotIn("T1", self.controller.refresh_ready())                   # (the passes leave it)
        with self.assertRaisesRegex(TaskHeld, "held"):
            self.controller.create_attempt("T1")
        self.release("T1")
        self.assertIn("T1", self.controller.refresh_ready())

    def test_rework_after_a_reject_does_not_start_while_the_hold_stands(self) -> None:
        self.ready_for_review("T2")
        self.hold("T2")
        self.controller.review_task("T2", "reject", "needs rework", actor="person")
        self.assertEqual("QUEUED", self.state("T2"))  # (a reject with attempts left is queued again at once, HO-WEB-15)
        self.controller.refresh_ready()
        with self.assertRaisesRegex(TaskHeld, "held"):
            self.controller.create_attempt("T2")
        self.assertEqual(0, self.attempts("T2"))

    def test_the_continuation_after_a_dependency_is_accepted_does_not_start_while_the_hold_stands(self) -> None:
        self.controller.add_task(task_id="T5", repository_id=REPOSITORY, objective="after T4", risk_class="LOW", dependencies=["T4"])
        self.hold("T5")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='ACCEPTED' WHERE task_id='T4'")
            connection.execute("UPDATE dependencies SET accepted_sha='abc' WHERE task_id='T5'")
        self.assertNotIn("T5", self.controller.refresh_ready())
        self.assertEqual("QUEUED", self.state("T5"))
        self.release("T5")
        self.assertIn("T5", self.controller.refresh_ready())

    def test_the_command_line_dispatch_of_a_held_task_is_refused_with_the_same_words(self) -> None:
        self.hold("T1")
        self.controller.refresh_ready()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "task", "dispatch", "T1"])
        self.assertEqual(1, code)
        self.assertIn("held by a person", out.getvalue() + err.getvalue())
        self.assertEqual(0, self.attempts("T1"))


class RemoteDispatchIsHeldToo(MachineFixture):
    def test_a_held_task_assigned_to_a_remote_machine_is_not_launched_and_is_launched_after_the_release(self) -> None:
        self.onboard()
        task_id = self.plan_task()
        with self.controller.db.transaction() as connection:
            task_holds.append(connection, task_id, task_holds.HOLD, task_holds.FINISH_STEP, "waiting for a person", "person", "intent-test", "2026-10-20T12:00:00+00:00")
        with self.assertRaisesRegex(TaskHeld, "held by a person"):
            self.controller.dispatch_task(task_id)
        self.assertEqual([], self.adapter.launches)
        for table in ("workers", "leases", "capability_claims", "runtime_runs", "attempts"):
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)
        with self.controller.db.transaction() as connection:
            task_holds.append(connection, task_id, task_holds.RELEASE, None, "", "person", "intent-test-2", "2026-10-20T12:01:00+00:00")
        self.assertEqual("remote-one", self.controller.dispatch_task(task_id)["machine_id"])
        self.assertEqual(1, len(self.adapter.launches))

    def test_the_passes_over_a_plan_and_over_all_ready_work_skip_a_held_task_and_start_it_after_the_release(self) -> None:
        self.onboard()
        task_id = self.plan_task()
        plan_id = self.controller.db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,))[0]["plan_id"]
        with self.controller.db.transaction() as connection:
            task_holds.append(connection, task_id, task_holds.HOLD, task_holds.FINISH_STEP, "", "person", "intent-test", "2026-10-20T12:00:00+00:00")
        self.assertEqual(TaskState.READY, self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"])
        self.assertEqual([], self.controller.dispatch_plan_ready(plan_id))
        self.assertEqual([], self.controller.dispatch_ready())
        self.assertEqual(([], TaskState.READY, []), (self.adapter.launches, self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"],
                                                     self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('DISPATCH_DEFERRED','DISPATCH_REFUSED_CAPACITY')")))
        with self.controller.db.transaction() as connection:
            task_holds.append(connection, task_id, task_holds.RELEASE, None, "", "person", "intent-test-2", "2026-10-20T12:01:00+00:00")
        receipts = self.controller.dispatch_plan_ready(plan_id)
        self.assertEqual([task_id], [item["task_id"] for item in receipts])
        self.assertEqual(1, len(self.adapter.launches))


# ============================================================================================ acceptance 2: the modes and the intents
class HoldIntentTests(HoldWorld):
    def test_holding_records_the_hold_audits_it_and_says_what_it_does(self) -> None:
        result = self.hold("T1", reason="waiting for the design decision")
        self.assertEqual((True, False, "FINISH_STEP", False), (result["held"], result["already_held"], result["mode"], result["interrupted"]))
        self.assertIn("No new step starts until you release the hold", result["message"])
        rows = self.db.query("SELECT kind,mode,reason,actor FROM task_hold_events WHERE task_id='T1'")
        self.assertEqual([("HOLD", "FINISH_STEP", "waiting for the design decision")], [(row["kind"], row["mode"], row["reason"]) for row in rows])
        held = self.audit("TASK_HELD")
        self.assertEqual(1, len(held))
        self.assertEqual("T1", held[0]["task_id"])
        self.assertEqual(["INTENT_ACCEPTED", "TASK_HELD", "INTENT_COMPLETED"], [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type IN ('INTENT_ACCEPTED','TASK_HELD','INTENT_COMPLETED') ORDER BY audit_id")])

    def test_holding_twice_and_releasing_a_task_that_is_not_held_are_no_ops_that_say_so(self) -> None:
        self.hold("T1")
        again = self.hold("T1", mode="INTERRUPT")
        self.assertTrue(again["already_held"])
        self.assertIn("already held", again["message"])
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM task_hold_events")[0][0])
        self.assertEqual(1, len(self.audit("TASK_HELD")))
        not_held = self.release("T2")
        self.assertEqual((False, False), (not_held["held"], not_held["released"]))
        self.assertIn("was not held", not_held["message"])
        self.assertEqual([], self.audit("TASK_HOLD_RELEASED"))
        self.assertTrue(self.release("T1")["released"])
        self.assertFalse(self.held("T1"))
        self.assertEqual(["HOLD", "RELEASE"], [row["kind"] for row in self.db.query("SELECT kind FROM task_hold_events ORDER BY event_id")])
        self.assertEqual(1, len(self.audit("TASK_HOLD_RELEASED")))

    def test_a_task_that_has_ended_cannot_be_held_and_a_hold_on_a_task_that_ends_is_history(self) -> None:
        self.set_state("T3", "ACCEPTED")
        outcome = self.send("task.hold", "T3", {}, bound=False)
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("already ended", outcome["error"]["message"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM task_hold_events")[0][0])
        self.hold("T4")
        self.assertTrue(self.held("T4"))
        self.controller.cancel_task("T4")                                         # (cancel works on a held task)
        self.assertIn(self.state("T4"), {"CANCELED", "CANCEL_REQUESTED"})
        self.set_state("T4", "CANCELED")
        self.assertFalse(self.held("T4"))                                         # (the rows stay as history; the task is no longer held)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM task_hold_events WHERE task_id='T4'")[0][0])

    def test_an_automation_principal_may_hold_but_never_release(self) -> None:
        outcome = self.send("task.hold", "T1", {"reason": "the robot's own hold"}, self.robot, bound=False)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        with self.assertRaisesRegex(IntentForbidden, "human decision"):
            self.send("task.release_hold", "T1", {}, self.robot)
        self.assertTrue(self.held("T1"))
        self.assertEqual(1, len([row for row in self.db.query("SELECT * FROM audit_events WHERE event_type='INTENT_REFUSED'")]))
        self.assertEqual([], self.audit("TASK_HOLD_RELEASED"))

    def test_the_release_is_bound_to_the_state_the_person_saw(self) -> None:
        self.hold("T1")
        stale = self.service.precondition_digest("task.release_hold", "T1", {}, self.person)
        self.release("T1")
        self.hold("T1")                                                            # (held again: a different hold than the one the digest was read for)
        with self.assertRaises(Exception) as caught:
            self.service.submit(self.person, self.envelope("task.release_hold", "T1", {}, precondition_digest=stale))
        self.assertEqual(412, getattr(caught.exception, "status", None))
        self.assertTrue(self.held("T1"))

    def test_the_parameters_are_checked(self) -> None:
        for params in ({"mode": "PAUSE"}, {"mode": 3}, {"reason": "x" * 501}, {"attempt_id": "bad id!"}, {"unknown": 1}):
            with self.subTest(params), self.assertRaises(Exception) as caught:
                self.send("task.hold", "T1", params, bound=False)
            self.assertEqual(400, getattr(caught.exception, "status", None))
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM task_hold_events")[0][0])

    def test_the_ledger_is_append_only(self) -> None:
        self.hold("T1")
        import sqlite3
        with self.assertRaises(sqlite3.DatabaseError), self.db.transaction() as connection:
            connection.execute("UPDATE task_hold_events SET reason='changed'")
        with self.assertRaises(sqlite3.DatabaseError), self.db.transaction() as connection:
            connection.execute("DELETE FROM task_hold_events")


class HoldModesOnRunningWork(SteeringWorld):
    """A step that is really running (a worker, a lease and a working copy), so that an interruption has something to stop."""

    def hold(self, task_id: str, mode: str | None = None) -> dict:
        status, _headers, body = self.act("task.hold", task_id, {"mode": mode} if mode else {})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return body["result"]

    def held(self, task_id: str) -> bool:
        with self.db.transaction(immediate=False) as connection:
            return task_holds.is_held(connection, task_id)

    def test_finish_step_lets_the_running_step_run_and_nothing_that_follows_starts(self) -> None:
        _request_id, task_id = self.running_request(real=True)
        result = self.hold(task_id)
        self.assertEqual(("FINISH_STEP", False), (result["mode"], result["interrupted"]))
        self.assertIn("The step that is running now finishes", result["message"])
        self.assertEqual("RUNNING", self.state_of(task_id))                        # not paused, not stopped
        self.assertEqual(["RUNNING"], [row["status"] for row in self.db.query("SELECT status FROM attempts WHERE task_id=?", (task_id,))])
        # the step ends (here: it stalls) and a retry follows: it is accepted, and nothing starts while the hold stands
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='STALLED' WHERE task_id=?", (task_id,))
        self.controller.review_task(task_id, "retry", "again", actor="person")
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.assertNotIn(task_id, self.controller.refresh_ready())
        self.assertEqual("QUEUED", self.state_of(task_id))
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.act("task.release_hold", task_id, {})
            self.assertIn(task_id, self.controller.refresh_ready())

    def test_interrupt_stops_the_attempt_keeps_the_partial_work_queues_the_task_and_it_stays_held(self) -> None:
        _request_id, task_id = self.running_request(real=True)
        worktree = self.db.query("SELECT worktree_path,state FROM worktrees WHERE task_id=?", (task_id,))[0]
        result = self.hold(task_id, "INTERRUPT")
        self.assertEqual(("INTERRUPT", True), (result["mode"], result["interrupted"]))
        self.assertIn("partial work is kept", result["message"])
        self.assertEqual("QUEUED", self.state_of(task_id))
        self.assertEqual(["INTERRUPTED"], [row["status"] for row in self.db.query("SELECT status FROM attempts WHERE task_id=?", (task_id,))])
        self.assertEqual("PRESERVED", self.db.query("SELECT state FROM worktrees WHERE task_id=?", (task_id,))[0]["state"])
        self.assertTrue(__import__("pathlib").Path(worktree["worktree_path"]).is_dir())
        events = [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE task_id=? ORDER BY audit_id", (task_id,))]
        self.assertIn("ATTEMPT_INTERRUPTED", events)
        self.assertIn("TASK_HELD", events)
        self.assertLess(events.index("TASK_HELD"), events.index("ATTEMPT_INTERRUPTED"))      # (the hold is on record before the step is stopped, so nothing can start in between)
        self.assertTrue(self.held(task_id))
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.assertNotIn(task_id, self.controller.refresh_ready())
            self.assertEqual("QUEUED", self.state_of(task_id))
            self.act("task.release_hold", task_id, {})
            self.assertIn(task_id, self.controller.refresh_ready())

    def test_an_interrupt_that_is_impossible_still_records_the_hold_and_says_why(self) -> None:
        _request_id, task_id = self.running_request()                              # (marked running, with no attempt and no worker: there is nothing real to interrupt)
        result = self.hold(task_id, "INTERRUPT")
        self.assertFalse(result["interrupted"])
        self.assertIn("was not interrupted", result["message"])
        self.assertIn("cannot be interrupted", result["message"])
        self.assertTrue(self.held(task_id))
        self.assertEqual("RUNNING", self.state_of(task_id))

    def test_an_interrupt_with_nothing_running_records_the_hold_and_says_nothing_was_running(self) -> None:
        self.script = [[__import__("tests.test_plan_checks", fromlist=["RUNNABLE"]).RUNNABLE]] * 2
        _request_id, view = self.confirmed_request("Tidy the docs")
        task_id = view["tasks"][0]["task_id"]
        result = self.hold(task_id, "INTERRUPT")
        self.assertFalse(result["interrupted"])
        self.assertIn("nothing is running right now", result["message"])
        self.assertTrue(self.held(task_id))


# ============================================================================================ acceptance 7: the words
class HeldWords(HoldWorld):
    def test_the_queue_reason_for_a_held_task_is_held_with_the_words_and_the_one_action(self) -> None:
        self.hold("T1", reason="waiting for the design decision")
        with self.db.transaction(immediate=False) as connection:
            reason = queue_reason.for_task(connection, "T1", settings=self.controller.settings)
        self.assertEqual("HELD", reason["code"])
        self.assertTrue(reason["forever"])
        self.assertTrue(reason["words"].startswith("Waiting: held by a person"), reason["words"])
        self.assertIn("waiting for the design decision", reason["words"])
        self.assertEqual("task.release_hold", reason["action"]["intent"])
        self.assertEqual("Waiting: held by a person", request_flow._NOT_STARTING_WORDS["HELD"])
        self.assertEqual(task_holds.HELD_WORDS, request_flow._NOT_STARTING_WORDS["HELD"])

    def test_a_hold_carries_the_time_text_inside_its_words(self) -> None:
        """FC-31.6g3 (D-129)."""
        self.hold("T1")
        with self.db.transaction(immediate=False) as connection:
            reason = queue_reason.for_task(connection, "T1", settings=self.controller.settings)
            since = task_holds.hold_of(connection, "T1")["since"]
        self.assertEqual("HELD", reason["code"])
        field = reason["sentence_time"]
        self.assertEqual(queue_reason._clock(queue_reason._parse(since)), field["text"])
        self.assertRegex(field["text"], r"^\d{4}-\d\d-\d\d \d{1,2}:\d\d [AP]M \S+$")      # row 79
        self.assertEqual(1, reason["words"].count(field["text"]))
        self.assertEqual(queue_reason._parse(since), datetime.fromisoformat(field["at"]))
        self.assertIsNotNone(datetime.fromisoformat(field["at"]).tzinfo)

    def test_the_hold_comes_before_the_switches_because_only_a_person_can_lift_it(self) -> None:
        self.hold("T1")
        self.controller.set_switch("paused", True, actor="person", reason="test")
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual("HELD", queue_reason.for_task(connection, "T1", settings=self.controller.settings)["code"])
            self.assertEqual("NEW_WORK_PAUSED", queue_reason.for_task(connection, "T2", settings=self.controller.settings)["code"])

    def test_a_ready_held_task_shows_the_words_on_status_and_in_task_show(self) -> None:
        self.controller.refresh_ready()
        self.hold("T1")
        with self.db.transaction(immediate=False) as connection:
            facts = operator_state.facts_from_connection(connection, settings=self.controller.settings)
        item = next(task for task in facts["tasks"] if task["task_id"] == "T1")
        self.assertEqual("READY", item["state"])
        self.assertEqual("HELD", item["queued_reason"]["code"])
        classified = operator_state.classify_task("T1", "READY", queued_reason=item["queued_reason"])
        self.assertEqual("WAITING", classified["state"])
        self.assertTrue(classified["reason"].startswith("Waiting: held by a person"))
        detail = self.controller.task_detail("T1")
        self.assertEqual("HELD", detail["queued_reason"]["code"])
        self.assertEqual("FINISH_STEP", detail["hold"]["mode"])
        self.assertNotIn("hold", self.controller.task_detail("T2"))
        from forgecommand import render
        lines, _todo = render._task_show(detail)
        self.assertTrue(any("Held by a person since" in line for line in lines), lines)
        self.assertTrue(any("Waiting: held by a person" in line for line in lines), lines)

    def test_the_words_have_no_model_or_vendor_name(self) -> None:
        for text in (task_holds.HELD_WORDS, task_holds.HELD_LONG_WORDS):
            self.assertNotRegex(text, r"(?i)claude|gpt|codex|opus|sonnet|haiku|openai|anthropic")


class HeldWordsOnTheRequestCard(SteeringWorld):
    def test_the_request_card_says_waiting_held_by_a_person(self) -> None:
        self.script = [[__import__("tests.test_plan_checks", fromlist=["RUNNABLE"]).RUNNABLE]] * 2
        request_id, view = self.confirmed_request("Tidy the docs")
        task_id = view["tasks"][0]["task_id"]
        status, _headers, body = self.act("task.hold", task_id, {})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        card = self.view(request_id)
        self.assertEqual("Waiting: held by a person", card["state_label"])
        self.assertTrue(card["state_detail"].startswith("Waiting: held by a person"))
        self.assertEqual("HELD", card["tasks"][0]["waiting"]["code"])


if __name__ == "__main__":
    import unittest
    unittest.main()
