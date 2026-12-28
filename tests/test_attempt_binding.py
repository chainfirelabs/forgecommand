"""FC-22.3 (D-064): a command that names the execution instance it was aimed at is refused when that instance is no longer current.

For each of ``task.cancel``, ``task.hold``, ``task.retry_with_directions`` and ``request.direction``: a command naming an attempt that is not the task's current one gets 409 with the words and
changes nothing; a digest read for an earlier attempt gets 412; the executor judges the attempt again inside its own transaction (so a stale command is refused even when the early check is
bypassed); and a command without ``attempt_id`` behaves exactly as before.
"""
from __future__ import annotations

import os
from unittest.mock import patch

from forgecommand import attempt_binding, task_holds
from forgecommand.intents import IntentConflict
from tests import fast_fixtures
from tests.test_plan_checks import RUNNABLE
from tests.test_steering import DIRECTION, SteeringWorld

MOVED = "This command was for attempt {old}, but the task has moved on to attempt {new}. Nothing was done. Look at the task again and decide."
UNKNOWN_ATTEMPT = "attempt-00000000-0000-4000-8000-000000000000"
WHY = {"reason": "Canceled in the test"}      # FC-31.2: a person who cancels a step says why


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class BindingWorld(SteeringWorld):
    """A request whose step has run twice: the first attempt was interrupted and the second is running now."""

    def second_attempt(self) -> tuple[str, str, str, str]:
        request_id, task_id = self.running_request(real=True)
        first = self.current(task_id)
        self.controller.interrupt_task(task_id)
        self.controller.review_task(task_id, "retry", "again", actor="controller")
        self.dispatch_for_real(task_id)
        second = self.current(task_id)
        self.assertNotEqual(first, second)
        return request_id, task_id, first, second

    def current(self, task_id: str) -> str:
        with self.db.transaction(immediate=False) as connection:
            return str(attempt_binding.current_attempt_id(connection, task_id))

    def digest(self, intent: str, target: str, attempt_id: str | None = None) -> tuple[int, str | None]:
        suffix = f"&attempt_id={attempt_id}" if attempt_id else ""
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type={intent}&target={target}{suffix}")
        return status, reading.get("precondition_digest")

    def send(self, intent: str, target: str, params: dict, *, digest_for: str | None = None, digest: bool = True) -> tuple[int, dict]:
        """As the page sends it: the digest is read with the attempt the person is looking at, then the command is posted."""
        attempt = digest_for if digest_for is not None else params.get("attempt_id")
        value = self.digest(intent, target, attempt)[1] if digest else None
        envelope = self.service.new_envelope(intent, target, params, idempotency_key="ui-" + os.urandom(8).hex(), **({"precondition_digest": value} if value else {}))
        status, _h, body = self.post(envelope)
        return status, body

    def person_principal(self):
        return self.tokens.authenticate("Bearer " + self.phone)


class StaleCommandsAre409(BindingWorld):
    def test_cancel_naming_an_earlier_attempt_is_refused_with_the_words_and_nothing_changes(self) -> None:
        _request, task_id, first, second = self.second_attempt()
        status, body = self.send("task.cancel", task_id, {"attempt_id": first, **WHY}, digest=False)
        self.assertEqual((409, "conflict"), (status, body["error"]))
        self.assertEqual(MOVED.format(old=first, new=second), body["message"])
        self.assertEqual("RUNNING", self.state_of(task_id))
        self.assertEqual([], [row for row in self.db.query("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED'", (task_id,))
                              if '"CANCEL_REQUESTED"' in row["details_json"]])

    def test_cancel_naming_the_current_attempt_is_carried_out_exactly_as_a_plain_cancel(self) -> None:
        _request, task_id, _first, second = self.second_attempt()
        status, body = self.send("task.cancel", task_id, {"attempt_id": second, **WHY})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertIn(self.state_of(task_id), {"CANCEL_REQUESTED", "CANCELED"})

    def test_hold_naming_an_earlier_attempt_is_refused_and_records_no_hold(self) -> None:
        _request, task_id, first, second = self.second_attempt()
        status, body = self.send("task.hold", task_id, {"attempt_id": first}, digest=False)
        self.assertEqual((409, "conflict"), (status, body["error"]))
        self.assertEqual(MOVED.format(old=first, new=second), body["message"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM task_hold_events")[0][0])
        status, body = self.send("task.hold", task_id, {"attempt_id": second})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM task_hold_events")[0][0])
        self.assertEqual("RUNNING", self.state_of(task_id))

    def test_retry_with_directions_naming_an_attempt_that_is_not_current_is_refused_and_changes_nothing(self) -> None:
        _request, task_id = self.running_request(real=True)
        only = self.current(task_id)
        self.controller.interrupt_task(task_id)                                              # (STALLED: a person may now retry it with directions)
        with self.db.transaction() as connection:                                            # (the controller's records say why it stopped, so the retry is offered)
            self.db.audit(connection, actor="controller", event_type="RETRY_DECISION_RECORDED", reason="recorded", controller_version="t", policy_version="t", task_id=task_id,
                          details={"failure_class": "FAILED_DETERMINISTIC_CHECK", "action": "FAIL", "retry_count": 0})
        status, body = self.send("task.retry_with_directions", task_id, {"directions": "Keep it small.", "attempt_id": UNKNOWN_ATTEMPT})
        self.assertEqual((409, "conflict"), (status, body["error"]))
        self.assertEqual(MOVED.format(old=UNKNOWN_ATTEMPT, new=only), body["message"])
        self.assertEqual("STALLED", self.state_of(task_id))
        status, body = self.send("task.retry_with_directions", task_id, {"directions": "Keep it small.", "attempt_id": only})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("QUEUED", self.state_of(task_id))

    def test_direction_naming_an_earlier_attempt_is_refused_and_records_no_direction(self) -> None:
        request_id, _task_id, first, second = self.second_attempt()
        status, body = self.send("request.direction", request_id, {"direction": DIRECTION, "interrupt": True, "attempt_id": first})      # (a person's decision: its digest is read fresh, so the attempt check is what refuses)
        self.assertEqual((409, "conflict"), (status, body["error"]))
        self.assertEqual(MOVED.format(old=first, new=second), body["message"])
        self.assertEqual([], self.directions(request_id))
        self.assertEqual("RUNNING", self.state_of(_task_id))

    def test_an_attempt_nobody_has_heard_of_reads_as_no_running_step(self) -> None:
        request_id, task_id = self.running_request()                                          # (marked running; it has no attempt at all)
        status, body = self.send("task.cancel", task_id, {"attempt_id": UNKNOWN_ATTEMPT, **WHY}, digest=False)
        self.assertEqual(409, status)
        self.assertEqual(f"This command was for attempt {UNKNOWN_ATTEMPT}, but the task has moved on to no running step. Nothing was done. Look at the task again and decide.", body["message"])


class StaleDigestsAre412(BindingWorld):
    def test_a_digest_read_for_an_earlier_attempt_is_refused_once_another_starts_for_each_intent(self) -> None:
        request_id, task_id = self.running_request(real=True)
        first = self.current(task_id)
        reads = {"task.cancel": task_id, "task.hold": task_id, "request.direction": request_id}
        digests = {intent: self.digest(intent, target, first)[1] for intent, target in reads.items()}
        self.controller.interrupt_task(task_id)
        self.controller.review_task(task_id, "retry", "again", actor="controller")
        self.dispatch_for_real(task_id)
        second = self.current(task_id)
        params = {"task.cancel": {"attempt_id": first, **WHY}, "task.hold": {"attempt_id": first}, "request.direction": {"direction": DIRECTION, "attempt_id": first}}
        for intent, target in reads.items():
            with self.subTest(intent):
                envelope = self.service.new_envelope(intent, target, params[intent], idempotency_key="old-" + os.urandom(6).hex(), precondition_digest=digests[intent])
                status, _h, body = self.post(envelope)
                self.assertEqual((412, "precondition_failed"), (status, body["error"]), body)
        self.assertEqual("RUNNING", self.state_of(task_id))
        self.assertEqual(second, self.current(task_id))
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM task_hold_events")[0][0])

    def test_the_stopped_task_digest_is_bound_to_the_attempt_too(self) -> None:
        _request, task_id = self.running_request(real=True)
        self.controller.interrupt_task(task_id)
        old = self.digest("task.retry_with_directions", task_id, self.current(task_id))[1]
        self.controller.review_task(task_id, "retry", "again", actor="controller")
        self.dispatch_for_real(task_id)
        envelope = self.service.new_envelope("task.retry_with_directions", task_id, {"directions": "Keep it small.", "attempt_id": self.current(task_id)},
                                             idempotency_key="old-" + os.urandom(6).hex(), precondition_digest=old)
        self.assertEqual(412, self.post(envelope)[0])

    def test_the_precondition_read_takes_attempt_id_only_where_it_means_something_and_only_in_its_form(self) -> None:
        _request, task_id = self.running_request(real=True)
        attempt = self.current(task_id)
        status, _h, reading = self.get(f"/api/v1/intents/precondition?type=task.cancel&target={task_id}&attempt_id={attempt}")
        self.assertEqual(200, status)
        self.assertEqual((attempt, attempt), (reading["facts"]["attempt_id"], reading["facts"]["current_attempt_id"]))
        for query in (f"type=task.approve&target={task_id}&attempt_id={attempt}", f"type=task.cancel&target={task_id}&attempt_id=not%20an%20id"):
            with self.subTest(query):
                self.assertEqual(400, self.get(f"/api/v1/intents/precondition?{query}")[0])
        plain = self.get(f"/api/v1/intents/precondition?type=task.cancel&target={task_id}")[2]["facts"]
        self.assertNotIn("attempt_id", plain)                                                  # (without the parameter the facts carry no requested attempt)
        self.assertEqual(attempt, plain["current_attempt_id"])


class TheExecutorJudgesAgainInsideItsTransaction(BindingWorld):
    def test_a_stale_command_is_refused_by_the_executor_even_when_the_early_check_is_bypassed(self) -> None:
        _request, task_id, first, second = self.second_attempt()
        for intent, params in (("task.cancel", dict(WHY)), ("task.hold", {})):
            with self.subTest(intent), patch.object(self.service, "_attempt_moved", return_value=None):
                outcome = self.service.submit(self.person_principal(), self.service.new_envelope(intent, task_id, {**params, "attempt_id": first}, idempotency_key=f"race-{intent}"))
                self.assertEqual("FAILED", outcome["outcome"])
                self.assertEqual("IntentConflict", outcome["error"]["type"])
                self.assertEqual(MOVED.format(old=first, new=second), outcome["error"]["message"])
        self.assertEqual("RUNNING", self.state_of(task_id))
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM task_hold_events")[0][0])

    def test_the_stopped_work_and_direction_services_refuse_a_moved_attempt_themselves(self) -> None:
        request_id, task_id, first, second = self.second_attempt()
        with self.assertRaises(attempt_binding.AttemptMoved):
            self.service.stopped.retry_with_directions("phone", False, task_id, "Keep it small.", actor="phone", human=True, attempt_id=first)
        with self.assertRaises(attempt_binding.AttemptMoved):
            self.service._requests().direct("phone", False, request_id, DIRECTION, interrupt=True, human=True, attempt_id=first)
        self.assertEqual([], self.directions(request_id))
        self.assertEqual("RUNNING", self.state_of(task_id))

    def test_a_retry_checks_the_attempt_in_the_transaction_that_requeues_the_step(self) -> None:
        _request, task_id = self.running_request(real=True)
        only = self.current(task_id)
        self.controller.interrupt_task(task_id)
        with self.assertRaises(attempt_binding.AttemptMoved):
            self.controller.review_task(task_id, "retry", "again", actor="person", attempt_id=UNKNOWN_ATTEMPT)
        self.assertEqual("STALLED", self.state_of(task_id))                                  # (nothing was re-queued)
        self.controller.review_task(task_id, "retry", "again", actor="person", attempt_id=only)
        self.assertEqual("QUEUED", self.state_of(task_id))

    def test_an_interruption_aimed_at_an_attempt_stops_nothing_when_that_attempt_is_not_current(self) -> None:
        _request, task_id, first, second = self.second_attempt()
        with self.assertRaises(attempt_binding.AttemptMoved):
            self.controller.cancel_task(task_id, interrupt=True, attempt_id=first)
        self.assertEqual("RUNNING", self.state_of(task_id))
        self.assertEqual(["INTERRUPTED", "RUNNING"], [row["status"] for row in self.db.query("SELECT status FROM attempts WHERE task_id=? ORDER BY attempt_number", (task_id,))])
        self.controller.cancel_task(task_id, interrupt=True, attempt_id=second)
        self.assertEqual("STALLED", self.state_of(task_id))

    def test_cancel_task_checks_the_attempt_in_the_transaction_that_records_the_cancellation(self) -> None:
        _request, task_id, first, second = self.second_attempt()
        with self.assertRaises(attempt_binding.AttemptMoved):
            self.controller.cancel_task(task_id, attempt_id=first)
        self.assertEqual("RUNNING", self.state_of(task_id))
        self.controller.cancel_task(task_id, attempt_id=second)
        self.assertIn(self.state_of(task_id), {"CANCEL_REQUESTED", "CANCELED"})


class AnAttemptAimedDirectionInterruptsThatStepOnly(BindingWorld):
    def test_the_interruption_is_limited_to_the_task_of_the_attempt_and_the_direction_still_applies_to_the_request(self) -> None:
        request_id, task_id = self.running_request(real=True)
        attempt = self.current(task_id)
        status, body = self.send("request.direction", request_id, {"direction": DIRECTION, "interrupt": True, "attempt_id": attempt})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual([task_id], body["result"]["interrupted"])
        self.assertEqual("QUEUED", self.state_of(task_id))
        self.assertEqual(1, len(self.directions(request_id)))                                    # (the direction applies to the request, as ever)

    def test_an_attempt_of_another_request_is_refused_in_plain_words_and_records_nothing(self) -> None:
        self.script = [[RUNNABLE]] * 4
        other_request, other_view = self.confirmed_request("Write the notes")
        other_task = other_view["tasks"][0]["task_id"]
        self.dispatch_for_real(other_task)
        foreign = self.current(other_task)
        self.controller.interrupt_task(other_task)                                           # (its attempt is real and stays the task's current one; the worker slot is free again)
        request_id, task_id = self.running_request(real=True)
        status, body = self.send("request.direction", request_id, {"direction": DIRECTION, "attempt_id": foreign})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("does not belong to this request", body["error"]["message"])
        self.assertEqual([], self.directions(request_id))
        self.assertEqual(["RUNNING", "STALLED"], [self.state_of(task_id), self.state_of(other_task)])


class WithoutAnAttemptNothingChanges(BindingWorld):
    def test_the_commands_without_attempt_id_work_as_they_always_did(self) -> None:
        request_id, task_id = self.running_request(real=True)
        status, body = self.send("request.direction", request_id, {"direction": DIRECTION, "interrupt": True})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("QUEUED", self.state_of(task_id))
        status, body = self.send("task.cancel", task_id, dict(WHY))
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_a_task_that_has_no_attempt_yet_reads_a_null_current_attempt_id(self) -> None:
        self.script = [[RUNNABLE]] * 2
        _request, view = self.confirmed_request("Tidy the docs")
        task_id = view["tasks"][0]["task_id"]
        facts = self.get(f"/api/v1/intents/precondition?type=task.cancel&target={task_id}")[2]["facts"]
        self.assertEqual((0, None), (facts["current_attempt"], facts["current_attempt_id"]))
        with self.db.transaction(immediate=False) as connection:
            self.assertIsNone(attempt_binding.current_attempt_id(connection, task_id))
            self.assertIsNone(task_holds.hold_of(connection, task_id))


if __name__ == "__main__":
    import unittest
    unittest.main()
