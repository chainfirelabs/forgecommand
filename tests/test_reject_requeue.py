"""A person's "Reject with direction" sends the step back for another attempt, in the same transaction, and the direction reaches that attempt.

The scenario this guards (a review installation, task ``task-cfd6c2941c75cd19089a-add-reverse-command``): attempt 1 of 3 passed its checks and its automated review and
reached "human approval required".  On the Review page a person chose Reject with direction ("Also make the reverse command print an empty line for empty text, and add a
unit test for ...").  The task moved HUMAN_APPROVAL_REQUIRED -> REWORK and then nothing happened for 26 minutes: no retry decision was waiting, nothing re-queued it, and the
direction was recorded only as the reason of the state change.  The second attempt started only when someone ran ``forgecommand task retry`` by hand, and its packet carried
no direction, because none had been recorded for it.

Now: a reject with attempts left goes REWORK -> QUEUED in the one transaction (as a set reject and a retry do), waiting retry decisions are superseded, and the direction is
recorded as ``TASK_DIRECTIONS_RECORDED`` for the next attempt, the record dispatch reads into ``operator_directions``.  A reject whose attempts are spent, or whose policy
cannot be trusted, stays in REWORK and is listed as waiting for a person (``stopped_work.stranded_rework``).  Fakes only: no model, no network.
"""
from __future__ import annotations

import json
import threading
from unittest.mock import patch

from forgecommand import dependency_state, stopped_work
from forgecommand.errors import ConductorError
from forgecommand.profiles import OperatingPolicyRefusal
from tests import fast_fixtures
from tests.test_stopped_work import StoppedWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


DIRECTION = "Also make the reverse command print an empty line for empty text, and add a unit test for it."


class RejectWorld(StoppedWorld):
    def awaiting_review(self, task_id: str, *, attempts: int = 1, limit: int | None = None) -> str:
        """The task at "human approval required" after ``attempts`` attempts that each finished."""
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED',current_attempt=? WHERE task_id=?", (attempts, task_id))
            if limit is not None:
                connection.execute("UPDATE tasks SET attempt_limit=? WHERE task_id=?", (limit, task_id))
            for number in range(1, attempts + 1):
                connection.execute("""INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,
                                      task_template_version,status,started_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                                   (f"attempt-{task_id}-{number}", task_id, number, f"d-{task_id}-{number}", "a" * 40, "/nowhere/result.json", "{}", "v", "p1", "1.0", "SUCCESS",
                                    "2026-11-29T04:20:00+00:00"))
        return task_id

    def state(self, task_id: str) -> str:
        return str(self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def directions(self, task_id: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.db.query(
            "SELECT details_json FROM audit_events WHERE task_id=? AND event_type='TASK_DIRECTIONS_RECORDED' ORDER BY audit_id", (task_id,))]

    def stranded(self, task_id: str) -> str | None:
        with self.db.transaction(immediate=False) as connection:
            return stopped_work.stranded_rework(connection, task_id)

    def attention_subjects(self) -> dict[str, dict]:
        status, _headers, listing = self.get("/api/v1/attention")
        self.assertEqual(200, status, listing)
        return {item["subject"]: item for item in listing["items"]}


class RejectRequeueTests(RejectWorld):
    def test_a_reject_with_direction_queues_the_next_attempt_and_its_packet_carries_the_direction(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.awaiting_review(task_id)
        status, body = self.intent("task.reject", task_id, {"reason": DIRECTION})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("QUEUED", self.state(task_id))
        self.assertIsNone(self.stranded(task_id))
        self.assertNotIn(task_id, self.attention_subjects())
        recorded = self.directions(task_id)
        self.assertEqual(1, len(recorded))
        self.assertEqual((DIRECTION, 2, "REJECTED", True), (recorded[0]["directions"], recorded[0]["for_attempt"], recorded[0]["cause"], recorded[0]["checks_and_scope_unchanged"]))
        moves = [json.loads(row["details_json"]) for row in self.db.query(
            "SELECT details_json FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' ORDER BY audit_id", (task_id,))]
        self.assertEqual([("HUMAN_APPROVAL_REQUIRED", "REWORK"), ("REWORK", "QUEUED")], [(item["from"], item["to"]) for item in moves[-2:]])
        self.controller.refresh_ready()
        with patch("forgecommand.controller.endpoint_healthy", return_value=True), patch("forgecommand.dispatch.record_attempt_qualification"):
            packet = self.controller.create_attempt(task_id)
        self.assertEqual(DIRECTION, packet["operator_directions"])
        self.assertEqual(2, self.db.query("SELECT current_attempt FROM tasks WHERE task_id=?", (task_id,))[0]["current_attempt"])

    def test_a_waiting_retry_decision_is_superseded_by_the_reject(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.awaiting_review(task_id)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO retry_decisions(decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,approval_required,status,created_at) "
                               "VALUES('d-wait','1.0',?,?,'FAILED_DETERMINISTIC_CHECK','APPROVAL_REQUIRED','x','p',0,1,'WAITING_APPROVAL','2026-11-29T04:20:00+00:00')",
                               (task_id, f"attempt-{task_id}-1"))
        self.controller.review_task(task_id, "reject", DIRECTION, actor="local:uid:1000")
        self.assertEqual("QUEUED", self.state(task_id))
        self.assertEqual("SUPERSEDED", self.db.query("SELECT status FROM retry_decisions WHERE decision_id='d-wait'")[0]["status"])

    def test_a_reject_at_the_attempt_limit_stays_in_rework_and_waits_for_a_person(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.awaiting_review(task_id, attempts=2, limit=2)
        self.controller.review_task(task_id, "reject", DIRECTION, actor="local:uid:1000")
        self.assertEqual("REWORK", self.state(task_id))
        self.assertEqual([], self.directions(task_id))       # (no attempt follows, so no direction is recorded for one)
        self.assertEqual(stopped_work.STRANDED_REJECTED, self.stranded(task_id))
        item = self.attention_subjects()[task_id]
        text = json.dumps(item).lower()
        self.assertIn("used all 2 of its attempts", text)
        self.assertIn("task.cancel", [choice["intent"] for choice in item["choices"]])
        audit = self.db.query("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='TASK_REJECT_NOT_REQUEUED'", (task_id,))
        self.assertEqual(1, len(audit))
        self.assertEqual("ATTEMPTS_SPENT", json.loads(audit[0]["details_json"])["why"])

    def test_a_reject_whose_policy_cannot_be_trusted_stays_in_rework_and_waits_for_a_person(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.awaiting_review(task_id)
        refusal = OperatingPolicyRefusal("OPERATING_POLICY_INVALID", "OPERATING_POLICY_INVALID: the recorded policy is damaged")
        with patch.object(type(self.controller), "_attempt_effective_policy", side_effect=refusal):
            self.controller.review_task(task_id, "reject", DIRECTION, actor="local:uid:1000")
        self.assertEqual("REWORK", self.state(task_id))
        self.assertEqual(stopped_work.STRANDED_REJECTED, self.stranded(task_id))
        self.assertIn(task_id, self.attention_subjects())
        audit = self.db.query("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='TASK_REJECT_NOT_REQUEUED'", (task_id,))
        self.assertEqual("POLICY_UNTRUSTED", json.loads(audit[0]["details_json"])["why"])


class RejectCancelRaceTests(RejectWorld):
    def test_a_cancel_that_lands_between_the_check_and_the_write_lock_wins_and_nothing_is_queued(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.awaiting_review(task_id)
        real = dependency_state.set_member

        def cancel_first(connection, member_task):      # (the reject has read the state and not yet taken the write lock)
            result = real(connection, member_task)
            threading.Thread(target=lambda: self.controller.cancel_task(task_id, actor="local:uid:1000", reason="changed my mind")).run()
            return result

        with patch("forgecommand.lifecycle_ops.dependency_state.set_member", side_effect=cancel_first):
            with self.assertRaises(ConductorError) as caught:
                self.controller.review_task(task_id, "reject", DIRECTION, actor="local:uid:1000")
        self.assertIn("changed state before reject could be applied", str(caught.exception))
        self.assertEqual("CANCELED", self.state(task_id))
        self.assertEqual([], self.directions(task_id))
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' AND json_extract(details_json,'$.to') IN ('REWORK','QUEUED')", (task_id,)))

    def test_a_cancel_after_the_reject_cancels_the_queued_attempt_and_nothing_starts(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.awaiting_review(task_id)
        self.controller.review_task(task_id, "reject", DIRECTION, actor="local:uid:1000")
        self.assertEqual("QUEUED", self.state(task_id))
        self.controller.cancel_task(task_id, actor="local:uid:1000", reason="changed my mind")
        self.assertEqual("CANCELED", self.state(task_id))
        self.controller.refresh_ready()
        self.assertEqual("CANCELED", self.state(task_id))
        self.assertEqual(1, self.db.query("SELECT current_attempt FROM tasks WHERE task_id=?", (task_id,))[0]["current_attempt"])

    def test_racing_threads_end_in_one_consistent_state(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.awaiting_review(task_id)
        errors: list[BaseException] = []
        barrier = threading.Barrier(2)

        def run(action) -> None:
            barrier.wait()
            try:
                action()
            except ConductorError as exc:
                errors.append(exc)

        threads = [threading.Thread(target=run, args=(lambda: self.controller.review_task(task_id, "reject", DIRECTION, actor="local:uid:1000"),)),
                   threading.Thread(target=run, args=(lambda: self.controller.cancel_task(task_id, actor="local:uid:1000", reason="changed my mind"),))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        final = self.state(task_id)
        self.assertEqual("CANCELED", final)       # (whichever went first, a cancel of HUMAN_APPROVAL_REQUIRED or of QUEUED ends here)
        recorded = self.directions(task_id)
        queued = self.db.query("SELECT 1 FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' AND json_extract(details_json,'$.to')='QUEUED' "
                               "AND json_extract(details_json,'$.from')='REWORK'", (task_id,))
        self.assertEqual(len(recorded), len(queued))      # a direction is recorded exactly when the step was queued again, never half of it
        self.assertLessEqual(len(errors), 1, errors)
