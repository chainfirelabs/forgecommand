"""A task in REWORK with nothing queued to move it waits for a person, and every surface says so (budget spent; a person's reject)."""
from __future__ import annotations

import json
from datetime import UTC, datetime

from forgecommand import operator_state as ops
from tests import fast_fixtures
from tests.test_stopped_work import StoppedWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


CHECK = "python3 -m unittest discover -s tests"
TAIL = "AssertionError: 1 != 2 in test_always_one"


class StrandedWorld(StoppedWorld):
    def rework(self, task_id: str, *, actor: str, decision: str | None, check_output: str | None = None, attempts: int = 1) -> str:
        """REWORK reached by ``actor`` (a person or the controller), with the latest retry decision ``decision`` (FINAL, PENDING, WAITING_APPROVAL or None)."""
        attempt_id = f"attempt-{task_id}"
        verification = None if check_output is None else json.dumps({"status": "FAILED", "checks": [
            {"command": "python3 -m py_compile app.py", "passed": True, "returncode": 0},
            {"command": CHECK, "passed": False, "returncode": 1, "output": "noise\n" * 400 + check_output}]})
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK',current_attempt=?,required_checks_json=? WHERE task_id=?", (attempts, json.dumps([CHECK]), task_id))
            connection.execute("""INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,
                                  task_template_version,status,verification_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                               (attempt_id, task_id, attempts, "d-" + task_id, "a" * 40, "/nowhere/result.json", "{}", "v", "p1", "1.0", "FAILED", verification))
            if decision is not None:
                action = {"FINAL": "FAIL", "PENDING": "RETRY", "WAITING_APPROVAL": "APPROVAL_REQUIRED"}[decision]
                connection.execute("INSERT INTO retry_decisions(decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,approval_required,status,created_at) "
                                   "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", ("d-" + task_id, "1.0", task_id, attempt_id, "FAILED_DETERMINISTIC_CHECK", action,
                                                                    "retry budget exhausted at 1; observed=required check exited nonzero", "p", 1, int(decision == "WAITING_APPROVAL"), decision,
                                                                    datetime.now(UTC).isoformat(timespec="seconds")))
            self.db.audit(connection, actor=actor, event_type="TASK_STATE_CHANGED", reason="x", controller_version="t", policy_version="t", task_id=task_id, details={"from": "VERIFYING_CODE", "to": "REWORK"})
        return task_id

    def budget_spent(self, _label: str) -> str:
        _request_id, task_id, _view = self.confirmed()      # (the request's own task: a corrected plan can only be asked for a step that came from a request)
        return self.rework(task_id, actor="controller", decision="FINAL", check_output=TAIL)

    def rejected(self, name: str) -> str:
        self.confirmed()
        return self.rework(self.fresh(name), actor="local:uid:1000", decision=None)

    def items(self) -> dict[str, dict]:
        status, _headers, listing = self.get("/api/v1/attention")
        self.assertEqual(200, status, listing)
        return {item["subject"]: item for item in listing["items"]}

    def operator_item(self, task_id: str) -> dict:
        with self.db.transaction(immediate=False) as connection:
            facts = ops.facts_from_connection(connection)
        return next(item for item in ops.classify(facts) if item["subject"] == f"task:{task_id}")


class StrandedReworkTests(StrandedWorld):
    def test_budget_spent_rework_is_in_attention_with_the_check_its_output_tail_and_two_actions(self) -> None:
        task_id = self.budget_spent("BUDGET-1")
        item = self.items()[task_id]
        text = json.dumps(item)
        self.assertIn(CHECK, text)
        self.assertIn(TAIL, text)
        self.assertLess(len(text), 6000)
        self.assertNotIn("noise\n" * 100, text)
        intents = [choice["intent"] for choice in item["choices"]]
        self.assertIn("task.retry_with_directions", intents)
        self.assertIn("task.cancel", intents)
        commands = " ".join(str(choice.get("command")) for choice in item["choices"])
        self.assertIn("forgecommand task retry-with-directions", commands)
        self.assertIn("forgecommand task cancel", commands)

    def test_the_run_line_of_a_stranded_item_is_the_directions_command_never_the_plain_retry(self) -> None:
        task_id = self.budget_spent("RUNLINE-1")
        item = self.items()[task_id]
        self.assertIn("forgecommand task retry-with-directions " + task_id, item["command"])
        self.assertNotIn("Retried after review", item["command"])
        self.assertNotIn("forgecommand task retry " + task_id, item["command"])
        from forgecommand import render
        printed = "\n".join(line for line in render.render(("attention",), {"items": [item]}).splitlines() if "Run:" in line)
        self.assertIn("retry-with-directions", printed)
        self.assertNotIn("Retried after review", printed)

    def test_person_rejected_rework_with_no_decision_is_in_attention_in_plain_words(self) -> None:
        task_id = self.rejected("REJECTED-1")
        item = self.items()[task_id]
        # (this fixture is REWORK reached by a person with attempts left and no record of why it was not queued: what a reject left before a reject queued the next attempt;
        #  a reject now queues it, and one that cannot be queued says why: tests/test_reject_requeue.py)
        self.assertIn("you sent it back with direction and no new attempt was started for it", json.dumps(item).lower())
        self.assertIn("task.retry_with_directions", [choice["intent"] for choice in item["choices"]])
        self.assertIn("task.cancel", [choice["intent"] for choice in item["choices"]])

    def test_a_deferred_retry_or_an_approval_wait_is_not_doubled_or_changed(self) -> None:
        self.confirmed()
        pending = self.rework(self.fresh("PENDING-1"), actor="controller", decision="PENDING")
        waiting = self.rework(self.fresh("WAITING-1"), actor="controller", decision="WAITING_APPROVAL")
        items = self.items()
        self.assertNotIn(pending, items)
        self.assertIn(waiting, items)
        self.assertEqual(1, sum(1 for item in items.values() if item["subject"] == waiting))
        self.assertNotIn("sent it back", json.dumps(items[waiting]).lower())
        self.assertEqual(ops.DEGRADED, self.operator_item(pending)["state"])
        self.assertIn("new attempt follows", self.operator_item(pending)["reason"])

    def test_status_says_it_waits_for_a_person_and_never_that_a_new_attempt_follows(self) -> None:
        for task_id in (self.budget_spent("STATUS-B"), self.rejected("STATUS-R")):
            with self.subTest(task_id):
                item = self.operator_item(task_id)
                self.assertEqual(ops.NEEDS_OPERATOR_ACTION, item["state"])
                self.assertFalse(item["auto_recoverable"])
                self.assertNotIn("new attempt follows", item["reason"])
                self.assertIn("person", item["reason"])
        status, _headers, body = self.get("/api/v1/status")
        self.assertEqual(200, status, body)
        self.assertNotIn("a new attempt follows within its limits", json.dumps(body))

    def test_the_request_card_and_conversation_carry_the_same_words_and_the_two_actions(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.rework(task_id, actor="local:uid:1000", decision=None)
        view = self.view(request_id)
        task = view["tasks"][0]
        self.assertIn("sent it back", json.dumps(task["stopped"]).lower())
        self.assertEqual(["task.retry", "task.retry_with_directions", "task.cancel"], [action["intent"] for action in task["stopped"]["actions"]])
        self.assertNotIn("Working - waiting for the next step to start", json.dumps(view))
        self.assertIn("attention", json.dumps(view["headline"]).lower() if view.get("headline") else "attention")
        self.assertNotEqual("Needs another attempt", task["state_label"])
        self.assertIn(task_id, self.items())


class SpentAttemptsWordsTests(StrandedWorld):
    def test_attempts_words_names_the_automatic_retries_only_when_they_are_spent(self) -> None:
        from forgecommand import stopped_work
        self.assertEqual("2 of 3 (the automatic retries are spent)", stopped_work.attempts_words(2, 3, "BUDGET"))
        self.assertEqual("2 of 3", stopped_work.attempts_words(2, 3, "REJECTED"))
        self.assertEqual("2 of 3", stopped_work.attempts_words(2, 3, None))

    def test_spent_attempts_with_a_request_say_a_corrected_plan_is_prepared(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.rework(task_id, actor="controller", decision="FINAL", check_output=TAIL, attempts=3)
        summary = self.describe(task_id)
        self.assertIsNone(summary["retry"]["blocked_words"])
        self.assertIn("attempts are spent", summary["why"])
        self.assertIn("corrected plan that you confirm", summary["why"])
        self.assertNotIn("retry it with direction", summary["why"])
        self.assertIn("Attempts used: 3 of 3 (the automatic retries are spent).", summary["tried"])
        self.assertIn("automatic retries are spent", summary["what"])
        self.assertNotIn("retry budget", summary["what"])

    def test_spent_attempts_with_no_request_say_to_cancel_and_describe_the_work_again(self) -> None:
        self.confirmed()
        task_id = self.rework(self.fresh("SPENT-NO-REQUEST"), actor="controller", decision="FINAL", check_output=TAIL, attempts=3)
        summary = self.describe(task_id)
        self.assertIsNotNone(summary["retry"]["blocked_words"])
        self.assertIn("cancel it, then describe the work again", summary["why"])
        self.assertIn("forgecommand run", summary["why"])

    def test_attempts_left_keep_the_plain_wording(self) -> None:
        self.confirmed()
        task_id = self.rework(self.fresh("LEFT-1"), actor="controller", decision="FINAL", check_output=TAIL, attempts=1)
        summary = self.describe(task_id)
        self.assertIn("a corrected plan is needed", summary["why"])
        self.assertIn("plan again with directions, or cancel it", summary["why"])
        self.assertNotIn("retry it with directions", summary["why"])
        self.assertIn("Attempts used: 1 of 3 (the automatic retries ended after one attempt because a required check failed).", summary["tried"])

    def test_attempts_words_say_why_the_retries_ended_and_when_a_round_is_offered(self) -> None:
        from forgecommand import stopped_work
        self.assertEqual("1 of 3 (the automatic retries ended after one attempt because a required check failed)", stopped_work.attempts_words(1, 3, "BUDGET", refused=True))
        self.assertEqual("3 of 3 (the automatic retries are spent)", stopped_work.attempts_words(3, 3, "BUDGET", refused=True))
        self.assertEqual("3 of 3 (the automatic retries are spent; one more round, up to 6 attempts, can be added)", stopped_work.attempts_words(3, 3, "BUDGET", extra_limit=6))

    def test_the_operator_item_says_the_attempts_are_spent_only_when_told_so(self) -> None:
        plain = ops.classify_task("T1", "REWORK", stranded="BUDGET")
        spent = ops.classify_task("T1", "REWORK", stranded="BUDGET", attempts_spent=True)
        self.assertNotIn("retry budget", plain["reason"])
        self.assertIn("automatic retries are spent", plain["reason"])
        self.assertIn("attempts are spent", spent["reason"])
        self.assertIn("describe the work again", spent["reason"])
        self.assertTrue(ops.attempts_spent_of({"current_attempt": 3, "attempt_limit": 3}))
        self.assertFalse(ops.attempts_spent_of({"current_attempt": 1, "attempt_limit": 3}))
        self.assertIsNone(ops.attempts_spent_of({}))

    def test_the_state_word_for_stranded_rework_is_waiting_for_you(self) -> None:
        from forgecommand import render
        self.assertEqual("waiting for you", render._state_label("REWORK", False, "BUDGET"))  # noqa: SLF001
        self.assertEqual("rework", render._state_label("REWORK"))  # noqa: SLF001

    def test_rejecting_on_the_last_attempt_warns_in_the_choice_words_and_the_helper(self) -> None:
        from forgecommand import attention
        _approving, rejecting = attention._approving_words("SHADOW", None, True)  # noqa: SLF001
        self.assertIn("no new attempt will start", rejecting)
        self.assertIn("cancel the step and describe the work again", rejecting)
        _approving, normal = attention._approving_words("SHADOW", None, False)  # noqa: SLF001
        self.assertNotIn("no new attempt will start", normal)
        task_id = self.fresh("LAST-1")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET current_attempt=3 WHERE task_id=?", (task_id,))
        self.assertEqual(attention.LAST_ATTEMPT_REJECT_WARNING, attention.last_attempt_reject_warning(self.controller, task_id))
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET current_attempt=1 WHERE task_id=?", (task_id,))
        self.assertIsNone(attention.last_attempt_reject_warning(self.controller, task_id))
