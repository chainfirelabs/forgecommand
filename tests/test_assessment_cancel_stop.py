"""FC-37.15f (f1): cancelling a task stops its remote assessment runs, against a local stand-in service (127.0.0.1 only).

* **Cancel returns at once.**  ``cancel_task`` sends nothing; its answer says how many runs are being stopped (``assessment_runs_stopping``) and says so in plain words.
* **The runner stops them.**  A cancelled task's step whose newest event says a run was sent is found by ``pending()`` and sent the controller's own stop (the same checked send as a person's, with the actor
  ``controller (task canceled)`` and ``cause`` ``task_cancelled``): the sending audit row is committed before the send, the ``STOP_SENT`` marker is written after it and once.  Then the poll reads the run and
  the step ends as the service says.
* **Nothing started, nothing sent.**  A request written down but never confirmed is not repeated: it ends ``TASK_CANCELED``.  A paused or emergency-stopped controller sends nothing.

Fakes only.  Nothing here touches a live root, a real service or the network beyond 127.0.0.1.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import assessment_runs
from forgecommand.assessment_client import Answer, AssessmentClient
from forgecommand.assessment_runs import step_state
from forgecommand.states import TaskState
from tests import fast_fixtures
from tests.assessment_world import REPOSITORY
from tests.fixtures import fake_testsecurity as fake
from tests.fixtures.fake_testsecurity import KEY
from tests.test_assessment_runs import RunWorld

CONTROLLER_ACTOR = "controller (task canceled)"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CancelWorld(RunWorld):
    """A verified task whose one step has been sent (``SUBMITTING``, ``SUBMITTED``) to a long run at the stand-in."""

    def setUp(self) -> None:
        super().setUp()
        self.server.polls_to_complete = 99

    def sent(self) -> str:
        self.receipt = self.verified_task()
        self.cycle()
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())
        return next(iter(self.server.runs))

    def cancel(self) -> dict:
        return self.controller.cancel_task(self.task_id, actor="alex", reason="not needed any more", actor_kind="person")

    def cancels(self) -> list[dict]:
        return [item for item in self.server.requests if item["method"] == "POST" and item["path"].endswith("/cancel")]

    def audit(self, event_type: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))

    def stop_rows(self) -> list[str]:
        return [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'ASSESSMENT_STOP%' ORDER BY audit_id")]

    def markers(self) -> list:
        return [row for row in self.events() if row["event"] == "POLLED" and row["outcome_code"] == assessment_runs.STOP_SENT]

    def add_event(self, event: str, *, run_id: str | None = None, outcome: str | None = None) -> None:
        """Write a step event by hand (test data preparation): a state the runner leaves only for a moment, or that something else moves the step to."""
        attempt = assessment_runs.current_attempt(self.db, self.task_id)
        step = assessment_runs.steps_of(self.db, self.task_id)[0]
        with self.db.transaction() as connection:
            connection.execute(
                """INSERT INTO assessment_run_events(task_id,attempt_id,candidate_sha,position,connection_id,profile,target_id,idempotency_key,event,ts_run_id,outcome_code,summary_json,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (self.task_id, attempt["attempt_id"], attempt["candidate_sha"], step["position"], step["connection_id"], step["profile"], step["target_id"], "fc27-" + "a" * 56, event, run_id, outcome, "{}",
                 self.clock().isoformat(timespec="seconds")))

    def view(self) -> dict:
        return assessment_runs.runs_listing(self.controller, self.task_id)[0]

    def pause(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('paused','true','now') ON CONFLICT(key) DO UPDATE SET value='true'")


class CancelAnswerTests(CancelWorld):
    def test_cancel_returns_at_once_counts_the_runs_it_is_stopping_and_sends_nothing(self) -> None:
        self.sent()
        before = len(self.server.requests)
        answer = self.cancel()
        self.assertIn(self.state(), assessment_runs.STOPPING_STATES)
        self.assertEqual(1, answer["assessment_runs_stopping"])
        self.assertEqual("Its 1 security-assessment run is being stopped; the step shows as stopping until the service confirms.", answer["assessment_words"])
        self.assertEqual(before, len(self.server.requests), "cancel itself sends nothing")
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names(), "and writes no step event")
        shown = self.view()
        self.assertEqual("stopping", shown["state"])
        self.assertTrue(shown["stoppable"], "a person can still stop it at once")
        self.assertEqual("stopping: the task was canceled; waiting for the assessment service to confirm", shown["words"])
        self.assertEqual([self.task_id], self.service.pending())

    def test_a_cancel_with_no_run_under_way_says_zero_and_adds_no_words(self) -> None:
        self.verified_task()                              # (verified, but the runner has not started the step)
        answer = self.cancel()
        self.assertEqual(0, answer["assessment_runs_stopping"])
        self.assertNotIn("assessment_words", answer)
        self.assertEqual([], self.service.pending())
        self.cycle(3)
        self.assertEqual([], self.server.requests)
        self.assertEqual([], self.events(), "a step that never started: nothing sent and nothing written")

    def test_a_replayed_cancel_still_says_how_many_runs_are_being_stopped(self) -> None:
        self.sent()
        self.cancel()
        again = self.cancel()
        self.assertEqual(1, again["assessment_runs_stopping"])


class StopTests(CancelWorld):
    def test_one_cycle_sends_one_stop_with_both_audit_rows_in_order_and_the_next_poll_ends_the_step(self) -> None:
        run_id = self.sent()
        self.cancel()
        seen: list[list[str]] = []
        real = AssessmentClient.run_cancel

        def watching(client, rid, **kwargs):
            seen.append(self.stop_rows())               # (what is on record at the moment the request is about to go out)
            return real(client, rid, **kwargs)
        with patch.object(AssessmentClient, "run_cancel", watching):
            self.cycle()
        self.assertEqual([["ASSESSMENT_STOP_SENDING"]], seen)
        (stop,) = self.cancels()
        self.assertEqual(f"/api/v1/test-runs/{run_id}/cancel", stop["path"])
        self.assertEqual(["ASSESSMENT_STOP_SENDING", "ASSESSMENT_STOP_ANSWERED"], self.stop_rows())
        sending, answered = self.audit("ASSESSMENT_STOP_SENDING")[0], self.audit("ASSESSMENT_STOP_ANSWERED")[0]
        self.assertLess(sending["audit_id"], answered["audit_id"])
        self.assertEqual((CONTROLLER_ACTOR, CONTROLLER_ACTOR), (sending["actor"], answered["actor"]))
        base = {"position": 0, "connection": "assess-one", "profile": "quick-scan", "target_id": fake.TARGET_ONE, "ts_run_id": run_id, "cause": "task_cancelled"}
        self.assertEqual(base, json.loads(sending["details_json"]))
        self.assertEqual({**base, "outcome": "OK", "run_status": "cancelled"}, json.loads(answered["details_json"]))
        # the marker: one POLLED row with the run id and STOP_SENT, written after the send
        self.assertEqual(["SUBMITTING", "SUBMITTED", "POLLED"], self.event_names())
        (marker,) = self.markers()
        self.assertEqual(run_id, marker["ts_run_id"])
        self.assertEqual("stopping", self.view()["state"], "still stopping until the service confirms")
        self.cycle()                                      # the next due cycle: the poll reads ``cancelled``
        last = dict(self.events()[-1])
        self.assertEqual(("FAILED", "RUN_CANCELLED"), (last["event"], last["outcome_code"]))
        shown = self.view()
        self.assertEqual("error", shown["state"])
        self.assertIn("the service reports that the run was canceled", shown["words"])
        count = len(self.server.requests)
        self.cycle(3)
        self.assertEqual(count, len(self.server.requests), "nothing more is sent once the step has ended")
        self.assertEqual([], self.service.pending())
        self.assertEqual(1, len(self.cancels()))

    def test_no_address_key_or_service_text_is_in_any_audit_row_or_event(self) -> None:
        self.sent()
        self.cancel()
        self.cycle(2)
        text = json.dumps([dict(row) for row in self.db.query("SELECT * FROM audit_events WHERE event_type LIKE 'ASSESSMENT_%'")] + [dict(row) for row in self.events()], default=str)
        for secret in (KEY, "localhost", str(self.server.port), self.server.url(host="localhost"), "SECRET-LOOKING"):
            self.assertNotIn(secret, text)

    def test_a_run_that_finished_first_answers_already_ended_and_its_report_is_collected_without_moving_the_task(self) -> None:
        run_id = self.sent()
        self.server.finish(run_id)
        self.cancel()
        state = self.state()
        self.cycle()
        self.assertEqual("ALREADY_ENDED", json.loads(self.audit("ASSESSMENT_STOP_ANSWERED")[0]["details_json"])["outcome"])
        self.assertEqual(1, len(self.markers()))
        self.cycle()
        self.assertEqual("COMPLETED", self.events()[-1]["event"])
        self.assertEqual(state, self.state(), "no gate move for a cancelled task")
        self.assertEqual(1, len(self.cancels()))

    def test_a_request_written_down_but_never_confirmed_is_not_repeated_it_ends_task_canceled_and_nothing_is_sent(self) -> None:
        self.receipt = self.verified_task()
        self.add_event("SUBMITTING")
        self.cancel()
        self.assertEqual([self.task_id], self.service.pending())
        self.cycle(2)
        self.assertEqual([], self.server.requests, "no submit, no stop")
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "TASK_CANCELED"), (last["event"], last["outcome_code"]))
        self.assertIn("the task was canceled before the run was confirmed", self.view()["words"])
        self.assertIn("stop it with the service's own tools", self.view()["words"])
        self.assertEqual([], self.stop_rows())

    def test_a_transient_answer_leaves_no_marker_is_asked_again_when_due_and_exactly_one_marker_follows(self) -> None:
        self.sent()
        self.cancel()
        self.service.poll_seconds = 30.0
        unreachable = Answer("UNREACHABLE", "x")
        real = AssessmentClient.run_cancel
        with patch.object(AssessmentClient, "run_cancel", lambda client, rid, **kw: unreachable):
            self.cycle()
        self.assertEqual([], self.markers())
        self.assertEqual(["ASSESSMENT_STOP_SENDING", "ASSESSMENT_STOP_ANSWERED"], self.stop_rows())
        self.assertEqual("SUBMITTED", self.event_names()[-1], "the step is not ended")
        self.cycle()                                      # (not due yet: nothing more is sent)
        self.assertEqual(2, len(self.stop_rows()))
        self.clock.advance(31)
        with patch.object(AssessmentClient, "run_cancel", real):
            self.cycle()
        self.assertEqual(1, len(self.markers()))
        self.assertEqual(1, len(self.cancels()))
        self.cycle(3)
        self.assertEqual(1, len(self.markers()))

    def test_a_refused_answer_ends_the_step_with_its_code_and_says_the_run_may_still_be_going(self) -> None:
        self.sent()
        self.server.cancel_role_refused = True
        self.cancel()
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "AUTH_REFUSED"), (last["event"], last["outcome_code"]))
        words = self.view()["words"]
        self.assertIn("the run may still be going", words)
        self.assertIn("stop it with the service's own tools", words)
        self.assertEqual([], self.markers())
        count = len(self.server.requests)
        self.cycle(3)
        self.assertEqual(count, len(self.server.requests))
        ended = self.audit("ASSESSMENT_STEP_ENDED")[-1]
        self.assertIn("the run may still be going", ended["reason"])

    def test_an_unexpected_answer_ends_the_step_too_and_a_stop_is_never_sent_in_a_loop(self) -> None:
        self.sent()
        self.cancel()
        with patch.object(AssessmentClient, "run_cancel", lambda client, rid, **kw: Answer("UNEXPECTED", "x")):
            self.cycle(3)
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "UNEXPECTED"), (last["event"], last["outcome_code"]))
        self.assertEqual(1, self.stop_rows().count("ASSESSMENT_STOP_SENDING"))

    def test_a_connection_that_is_gone_ends_the_step_and_sends_nothing(self) -> None:
        self.sent()
        self.set_connection_status("disabled")
        self.cancel()
        self.cycle()
        self.assertEqual([], self.cancels())
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "CONNECTION_UNAVAILABLE"), (last["event"], last["outcome_code"]))

    def test_the_deadline_ends_a_stopping_step_as_it_ends_a_running_one(self) -> None:
        self.sent()
        self.cancel()
        self.clock.advance(assessment_runs.DEFAULT_TIMEOUT_SECONDS + 1)
        self.cycle()
        last = dict(self.events()[-1])
        self.assertEqual(("ERROR", "TIMEOUT"), (last["event"], last["outcome_code"]))
        self.assertEqual([], self.cancels())


class PausedTests(CancelWorld):
    def test_a_paused_controller_sends_nothing_the_words_name_the_pause_and_a_persons_stop_still_works(self) -> None:
        run_id = self.sent()
        self.cancel()
        self.pause()
        self.cycle(3)
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())
        self.assertEqual(0, self.service.run_pending(background=False))
        # even a direct advance sends nothing
        self.service.advance_task(self.task_id)
        self.assertEqual([], self.cancels())
        words = self.view()["words"]
        self.assertIn("stopping", self.view()["state"])
        self.assertIn("the controller is paused, so the stop is sent when it resumes", words)
        done = assessment_runs.stop_run(self.controller, self.task_id, 0, actor="alex", expected_run_id=run_id)
        self.assertEqual(("OK", "cancelled"), (done["code"], done["run_status"]))
        self.assertEqual(1, len(self.cancels()))
        self.assertEqual([], self.markers(), "a person's stop changes no step")

    def test_an_emergency_stop_is_the_same(self) -> None:
        self.sent()
        self.cancel()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('emergency_stop','true','now') ON CONFLICT(key) DO UPDATE SET value='true'")
        self.cycle(2)
        self.service.advance_task(self.task_id)
        self.assertEqual([], self.cancels())
        self.assertIn("paused", self.view()["words"])


class MovedStepTests(CancelWorld):
    """The step is read again in the transaction that writes the first audit row; if it moved, nothing is sent."""

    def moved_after_the_first_read(self, change) -> None:
        real = assessment_runs.connection_entry

        def after(db, step, repository_id):
            found = real(db, step, repository_id)
            change()
            return found
        with patch.object(assessment_runs, "connection_entry", after):
            self.cycle()

    def test_a_step_that_moved_to_another_event_between_the_read_and_the_send_gets_nothing_sent(self) -> None:
        self.sent()
        self.cancel()
        self.moved_after_the_first_read(lambda: self.add_event("ERROR", run_id=next(iter(self.server.runs)), outcome="TIMEOUT"))
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())

    def test_a_task_that_left_the_cancelled_states_between_the_read_and_the_send_gets_nothing_sent(self) -> None:
        self.sent()
        self.cancel()

        def leave() -> None:
            with self.db.transaction() as connection:
                connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.FAILED.value, self.task_id))
        self.moved_after_the_first_read(leave)
        self.assertEqual([], self.cancels())
        self.assertEqual([], self.stop_rows())
        self.assertEqual([], self.markers())


class PersonAndControllerTests(CancelWorld):
    def test_a_persons_stop_then_the_runner_leave_one_marker_and_at_most_one_more_cancel(self) -> None:
        run_id = self.sent()
        self.cancel()
        done = assessment_runs.stop_run(self.controller, self.task_id, 0, actor="alex", expected_run_id=run_id)
        self.assertEqual("OK", done["code"])
        self.cycle(4)
        self.assertEqual(1, len(self.markers()))
        self.assertLessEqual(len(self.cancels()), 2)
        self.assertEqual("ALREADY_ENDED", json.loads(self.audit("ASSESSMENT_STOP_ANSWERED")[-1]["details_json"])["outcome"])
        self.assertEqual(("FAILED", "RUN_CANCELLED"), (self.events()[-1]["event"], self.events()[-1]["outcome_code"]))

    def test_the_marker_is_written_once_even_when_two_sends_answer(self) -> None:
        run_id = self.sent()
        self.cancel()
        attempt = assessment_runs.current_attempt(self.db, self.task_id)
        step = assessment_runs.steps_of(self.db, self.task_id)[0]
        entry, _config = assessment_runs.connection_entry(self.db, step, REPOSITORY)
        for _ in range(2):
            history = self.events()
            answer = assessment_runs.send_stop(self.controller, attempt, step, history, run_id, entry, actor=CONTROLLER_ACTOR, said="again", task_states=assessment_runs.STOPPING_STATES,
                                                cause="task_cancelled", client_seams=self.service.client_seams, marker=True, clock=self.clock)
            self.assertTrue(answer["sent"])
        self.assertEqual(1, len(self.markers()))


class ListingAndRecoveryTests(CancelWorld):
    def test_a_cancelled_task_with_only_ended_steps_is_not_listed(self) -> None:
        self.server.polls_to_complete = 2
        self.verified_task()
        self.run_to_end()
        self.assertEqual("COMPLETED", self.events()[-1]["event"])
        self.cancel()
        self.assertEqual([], self.service.pending())

    def test_runnable_tasks_are_still_listed_when_two_hundred_tasks_are_stopping(self) -> None:
        self.sent()
        first = self.task_id
        self.cancel()
        other = self.submit([self.STEP], task_id="other-change", path="other.txt")
        self.verified(other, path="other.txt")
        self.assertEqual({first, other["task_id"]}, set(self.service.pending()))
        with self.db.transaction() as connection:         # (two hundred more cancelled tasks with a run under way: copies of this one's rows, every unique text made different)
            unique = {table: {info["name"] for index in connection.execute(f"PRAGMA index_list({table})").fetchall() if index["unique"]
                              for info in connection.execute(f"PRAGMA index_info({index['name']})").fetchall()}
                      for table in ("tasks", "attempts", "task_assessment_steps", "assessment_run_events")}
            for number in range(200):
                for table in ("tasks", "attempts", "task_assessment_steps", "assessment_run_events"):
                    for row in connection.execute(f"SELECT * FROM {table} WHERE task_id=?", (first,)).fetchall():
                        values = {name: (f"{value}-{number}" if name in unique[table] and isinstance(value, str) else value) for name, value in dict(row).items()}
                        values["task_id"] = f"crowd-{number:03d}"
                        if table == "assessment_run_events":
                            values.pop("event_id")
                            values["attempt_id"] = f"{row['attempt_id']}-{number}"
                        names = ",".join(values)
                        connection.execute(f"INSERT INTO {table}({names}) VALUES({','.join('?' for _ in values)})", tuple(values.values()))
        crowd = self.db.query("SELECT state FROM tasks WHERE task_id LIKE 'crowd-%'")
        self.assertEqual(200, len(crowd))
        self.assertTrue(all(row["state"] in assessment_runs.STOPPING_STATES for row in crowd))
        listed = self.service.pending(limit=50)
        self.assertIn(other["task_id"], listed, "runnable work is not pushed out by stopping work")
        self.assertEqual(51, len(listed), "the runnable task and fifty of the stopping ones")

    def test_recover_reports_a_stopping_step_under_its_own_key_and_does_not_end_it(self) -> None:
        self.sent()
        self.cancel()
        report = self.service.recover()
        self.assertEqual({"resubmit": [], "resume": [], "ended": [], "stopping": [f"{self.task_id}:0"]}, report)
        self.assertEqual(["SUBMITTING", "SUBMITTED"], self.event_names())


class StepStateTests(unittest.TestCase):
    STEP = {"position": 0, "connection_id": "c", "profile": "p", "target_id": "t"}
    GATE = assessment_runs.Gate()

    @staticmethod
    def event(name: str, **over) -> dict:
        return {"event": name, "ts_run_id": "run-1", "outcome_code": None, "summary_json": "{}", "report_sha256": None, **over}

    def test_stopping_is_a_state_and_has_its_words(self) -> None:
        self.assertIn("stopping", assessment_runs.STATES)
        for name in ("SUBMITTING", "SUBMITTED", "POLLED"):
            for task_state in assessment_runs.STOPPING_STATES:
                shown = step_state(self.STEP, [self.event(name)], self.GATE, task_state)
                self.assertEqual("stopping", shown["state"])
                self.assertEqual("stopping: the task was canceled; waiting for the assessment service to confirm", shown["words"])
        paused = step_state(self.STEP, [self.event("POLLED")], self.GATE, "CANCELED", True)
        self.assertEqual("stopping: the task was canceled; waiting for the assessment service to confirm; the controller is paused, so the stop is sent when it resumes", paused["words"])

    def test_a_running_step_of_a_task_that_is_not_cancelled_is_still_running_and_an_ended_one_keeps_its_state(self) -> None:
        self.assertEqual("running", step_state(self.STEP, [self.event("POLLED")], self.GATE, "READY_FOR_INTEGRATION")["state"])
        self.assertEqual("running", step_state(self.STEP, [self.event("POLLED")], self.GATE)["state"])
        ended = step_state(self.STEP, [self.event("POLLED"), self.event("FAILED", outcome_code="RUN_CANCELLED")], self.GATE, "CANCELED")
        self.assertEqual("error", ended["state"])
        self.assertIn("the service reports that the run was canceled", ended["words"])
        self.assertEqual("pending", step_state(self.STEP, [], self.GATE, "CANCELED")["state"])


if __name__ == "__main__":
    unittest.main()
