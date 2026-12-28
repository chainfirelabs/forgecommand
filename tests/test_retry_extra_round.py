"""Issue 197: at the attempt limit a person may allow one more round of attempts on the same plan, beside Plan again."""
from __future__ import annotations

import json

from forgecommand import stopped_work
from tests import fast_fixtures
from tests.test_rework_stranded import CHECK, TAIL, StrandedWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FakePolicy:
    def __init__(self, cap: int) -> None:
        self.cap = cap

    def limit(self, _name: str, requested: int) -> int:
        return min(self.cap, requested)


class ExtraRoundTests(StrandedWorld):
    def blocked_at_limit(self, failure_class: str = "WORKER_BLOCKED", *, check_output: str | None = None, attempts: int = 1, limit: int = 1) -> str:
        """The confirmed request's task at its attempt limit, stopped for a worker cause (not a failed required check)."""
        self.request_id, task_id, _view = self.confirmed()
        self.rework(task_id, actor="controller", decision="FINAL", check_output=check_output, attempts=attempts)
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET attempt_limit=? WHERE task_id=?", (limit, task_id))
            connection.execute("UPDATE retry_decisions SET failure_class=? WHERE task_id=?", (failure_class, task_id))
        self.event(task_id, "RETRY_DECISION_RECORDED", failure_class=failure_class, action="FAIL", retry_count=0)
        self.controller._attempt_effective_policy_standalone(f"attempt-{task_id}")
        return task_id

    def intents_of(self, task_id: str) -> list[tuple[str, str]]:
        return [(spec["key"], spec["label"]) for spec in stopped_work.choice_specs(self.describe(task_id))]

    def test_the_extra_round_is_offered_beside_plan_again(self) -> None:
        task_id = self.blocked_at_limit()
        described = self.describe(task_id)
        extra = described["retry"]["extra_round"]
        self.assertTrue(extra["available"], described["retry"])
        self.assertGreater(extra["new_limit"], 1)
        self.assertEqual(extra["new_limit"] - 1, extra["attempts_added"])
        specs = stopped_work.choice_specs(described)
        keys = [spec["key"] for spec in specs]
        self.assertIn("r", keys)
        self.assertIn("d", keys)
        self.assertIn("c", keys)
        spec = next(spec for spec in specs if spec["key"] == "r")
        self.assertEqual("task.retry_with_directions", spec["intent"])
        self.assertTrue(spec["extra_round"])
        self.assertTrue(spec["needs_directions"])
        self.assertTrue(any(line.startswith("Retry with directions: one more round") for line in described["help"]))

    def test_confirming_raises_the_limit_queues_the_task_and_records_the_audit_row(self) -> None:
        task_id = self.blocked_at_limit()
        new_limit = self.describe(task_id)["retry"]["extra_round"]["new_limit"]
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "Say what you were missing and carry on.", "extra_round": True})
        self.assertEqual(200, status, body)
        self.assertEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual("SAME_PLAN", body["result"]["action"])
        row = self.db.query("SELECT attempt_limit,state FROM tasks WHERE task_id=?", (task_id,))[0]
        self.assertEqual(new_limit, row["attempt_limit"])
        self.assertNotEqual("REWORK", row["state"])
        rounds = self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_ATTEMPT_ROUND_ADDED' AND task_id=?", (task_id,))
        self.assertEqual(1, len(rounds))
        self.assertIn(str(new_limit), rounds[0]["details_json"])
        recorded = self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_DIRECTIONS_RECORDED' AND task_id=?", (task_id,))
        self.assertEqual(1, len(recorded))
        self.assertIn("extra_round", recorded[0]["details_json"])

    def test_directions_are_required(self) -> None:
        task_id = self.blocked_at_limit()
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "", "extra_round": True})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(1, self.db.query("SELECT attempt_limit FROM tasks WHERE task_id=?", (task_id,))[0]["attempt_limit"])
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_ATTEMPT_ROUND_ADDED' AND task_id=?", (task_id,)))

    def test_a_failed_required_check_never_offers_the_extra_round(self) -> None:
        task_id = self.blocked_at_limit("FAILED_DETERMINISTIC_CHECK", check_output=TAIL)
        described = self.describe(task_id)
        self.assertTrue(described["retry"]["refused"])
        self.assertFalse(described["retry"]["extra_round"]["available"])
        self.assertNotIn("r", [spec["key"] for spec in stopped_work.choice_specs(described)])
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "Fix it.", "extra_round": True})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(1, self.db.query("SELECT attempt_limit FROM tasks WHERE task_id=?", (task_id,))[0]["attempt_limit"])

    def test_a_policy_cap_equal_to_the_limit_offers_plan_again_alone(self) -> None:
        task_id = self.blocked_at_limit()
        with self.db.transaction(immediate=False) as connection:
            self.assertIsNone(stopped_work.extra_round_limit(connection, task_id, lambda _c, _a: FakePolicy(1)))
            self.assertEqual(2, stopped_work.extra_round_limit(connection, task_id, lambda _c, _a: FakePolicy(9)))
            self.assertIsNone(stopped_work.extra_round_limit(connection, task_id, lambda _c, _a: (_ for _ in ()).throw(ValueError("untrusted"))))
        summary = self.describe(task_id)
        summary["retry"]["extra_round"] = {"available": False}
        self.assertEqual(["d", "c"], [spec["key"] for spec in stopped_work.choice_specs(summary)])

    def test_a_repeated_cause_recommends_plan_again(self) -> None:
        task_id = self.blocked_at_limit(attempts=2, limit=2)
        with self.db.transaction() as connection:
            connection.execute("""INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,
                                  task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                               ("attempt-earlier", task_id, 1, "d-earlier", "a" * 40, "/nowhere/r.json", "{}", "v", "p1", "1.0", "FAILED"))
            connection.execute("UPDATE attempts SET attempt_number=2 WHERE attempt_id=?", (f"attempt-{task_id}",))
            connection.execute("INSERT INTO retry_decisions(decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,approval_required,status,created_at) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", ("d-earlier", "1.0", task_id, "attempt-earlier", "WORKER_BLOCKED", "RETRY", "x", "p", 0, 0, "PENDING", "2026-01-01T00:00:00+00:00"))
        described = self.describe(task_id)
        self.assertTrue(described["retry"]["repeated_cause"])
        text = " ".join(described["help"])
        self.assertIn("likely to fail the same way", text)
        self.assertIn("Plan again is the better choice", text)

    def test_attempt_rows_are_bounded_and_redacted(self) -> None:
        task_id = self.blocked_at_limit("FAILED_DETERMINISTIC_CHECK", check_output="token=sk-abcdefghijklmnopqrstuvwxyz0123456789 " + TAIL)
        with self.db.transaction(immediate=False) as connection:
            rows = stopped_work.attempt_rows(connection, task_id)
        self.assertEqual(1, len(rows))
        self.assertEqual(CHECK, rows[0]["failing_check"])
        self.assertLessEqual(len(rows[0]["output_tail"]), stopped_work.CHECK_TAIL_LIMIT + 40)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz0123456789", rows[0]["output_tail"])
        self.assertEqual("A required check did not pass", rows[0]["cause"])
        self.assertLessEqual(len(self.describe(task_id)["attempt_rows"]), stopped_work.MAX_ATTEMPT_ROWS)

    def test_the_served_request_json_carries_the_attempts_of_a_step_at_its_limit(self) -> None:
        task_id = self.blocked_at_limit("FAILED_DETERMINISTIC_CHECK", check_output="token=sk-abcdefghijklmnopqrstuvwxyz0123456789 " + TAIL)
        with self.db.transaction(immediate=False) as connection:
            expected = stopped_work.attempt_rows(connection, task_id)
        status, _headers, served = self.get(f"/api/v1/requests/{self.request_id}")
        self.assertEqual(200, status, served)
        stopped = next(task["stopped"] for task in served["request"]["tasks"] if task["task_id"] == task_id)
        self.assertEqual(expected, stopped["attempt_rows"])
        self.assertTrue(stopped["attempt_rows"])
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz0123456789", json.dumps(stopped))
        self.assertIn("repeated_cause", stopped["retry"])
        self.assertIn("extra_round", stopped["retry"])

    def test_the_served_attention_json_carries_the_attempts_and_the_repeated_cause(self) -> None:
        task_id = self.blocked_at_limit("WORKER_BLOCKED")
        with self.db.transaction(immediate=False) as connection:
            expected = stopped_work.attempt_rows(connection, task_id)
        item = self.items()[task_id]
        self.assertEqual(expected, item["details"]["attempt_rows"])
        self.assertNotIn("repeated_cause", item["details"])
        self.assertIn("Retry with directions", [choice["label"] for choice in item["choices"]])

    def test_one_suggested_direction_per_known_cause_from_fixed_text(self) -> None:
        for failure_class in ("WORKER_BLOCKED", "MALFORMED_RESULT", "MISSING_RESULT", "WRITE_SCOPE_VIOLATION", "VALIDATION_FAILURE", "STALE_BASE", "MERGE_CONFLICT", "TIMEOUT", "SOMETHING_ELSE"):
            text = stopped_work.suggested_direction("WORKER", {"failure_class": failure_class}, None)
            self.assertTrue(text, failure_class)
        self.assertIsNone(stopped_work.suggested_direction(stopped_work.UNKNOWN, {"failure_class": "TIMEOUT"}, None))
        self.assertIn(CHECK, stopped_work.suggested_direction("WORKER", {"failure_class": "FAILED_DETERMINISTIC_CHECK"}, CHECK))
        task_id = self.blocked_at_limit("TIMEOUT")
        self.assertEqual(stopped_work.suggested_direction("WORKER", {"failure_class": "TIMEOUT"}, None), self.describe(task_id)["retry"]["suggested_direction"])

    def test_attempt_words_say_zero_never_null(self) -> None:
        self.assertEqual("0 of 3", stopped_work.attempts_words(None, 3))
        self.assertEqual("2 of 0", stopped_work.attempts_words(2, None))
        self.assertNotIn("None", stopped_work.attempts_words(None, None))
        self.assertNotIn("null", stopped_work.attempts_words(None, None))
