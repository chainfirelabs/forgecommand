"""Stage 16g (D-031, F-052): stopped work you can see and act on.

Cause classification from the controller's own records, the plain summary and details on ``attention``, the request view and the review page,
retry-with-directions on both of its paths (re-plan; a new attempt of the same plan), the permissions around it, the dashboard acknowledgement
of a failed worker, and the bounded automatic repair that puts a corrected plan in front of a person.  Fakes only: no model, no network.
"""
from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from forgecommand import attention, render, stopped_work
from forgecommand.cli import build_parser
from forgecommand.runtime.acp_supervisor import _agent_prompt
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_plan_checks import LIVE_CASE, RUNNABLE, PlanningWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StoppedWorld(PlanningWorld):
    """A confirmed request whose single task can be stopped for any recorded cause."""

    def confirmed(self) -> tuple[str, str, dict]:
        self.script = [[RUNNABLE], [RUNNABLE]]
        request_id, view = self.confirmed_request("Tidy the docs")
        return request_id, view["tasks"][0]["task_id"], view

    def event(self, task_id: str, event_type: str, reason: str = "recorded", **details: object) -> None:
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=event_type, reason=reason, controller_version="t", policy_version="t", task_id=task_id, details=dict(details))

    def stop(self, task_id: str, cause: str, *, state: str = "STALLED", attempts: int = 0) -> None:
        """Put a task where the controller's records say it stopped for ``cause`` (plan, worker, temporary, unknown)."""
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=?,current_attempt=? WHERE task_id=?", (state, attempts, task_id))
            if cause == "plan":
                connection.execute("UPDATE tasks SET required_checks_json=? WHERE task_id=?", (json.dumps(["pytest -q"]), task_id))
        if cause == "plan":
            self.event(task_id, "PLAN_DEFECT_FOUND", kind="check", command="pytest -q", detail="not one the sandbox can run")
        elif cause == "worker":
            self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="FAILED_DETERMINISTIC_CHECK", action="FAIL", retry_count=0)
        elif cause == "temporary":
            self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="UNAVAILABLE_INFERENCE_ENDPOINT", action="FAIL", retry_count=0)

    def fresh(self, task_id: str) -> str:
        """A separate task for one more cause (the audit trail is append-only, so a task's history cannot be rewritten)."""
        self.controller.add_task(task_id=task_id, repository_id=REPOSITORY, objective=f"task {task_id}", risk_class="LOW")
        return task_id

    def describe(self, task_id: str) -> dict:
        with self.db.transaction(immediate=False) as connection:
            return stopped_work.describe(connection, task_id)

    def attention_item(self, task_id: str) -> dict:
        status, _headers, listing = self.get("/api/v1/attention")
        self.assertEqual(200, status, listing)
        return next(item for item in listing["items"] if item["subject"] == task_id)

    def post_intent(self, intent: str, target: str, params: dict, token: str | None = None, digest: str | None = None) -> tuple[int, dict]:
        if digest is None:
            digest = self.get(f"/api/v1/intents/precondition?type={intent}&target={target}", token)[2]["precondition_digest"]
        envelope = self.service.new_envelope(intent, target, params, idempotency_key="ui-" + __import__("os").urandom(8).hex(), precondition_digest=digest)
        status, _headers, body = self.post(envelope, token)
        return status, body


# ================================================================================================ B.1 the cause
class RepairWhyTests(StoppedWorld):
    """FC-31.6c: one fixed line saying why a REWORK task needs a repair; the recorded reason text is never copied."""

    def sent_back(self, task_id: str, reason: str, actor: str = "controller", *, details: object = "default", event_type: str = "TASK_STATE_CHANGED") -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id=?", (task_id,))
            self.db.audit(connection, actor=actor, event_type=event_type, reason=reason, controller_version="t", policy_version="t", task_id=task_id,
                          details={"from": "VERIFYING_CODE", "to": "REWORK"} if details == "default" else details)  # type: ignore[arg-type]

    def why(self, task_id: str) -> str | None:
        with self.db.transaction(immediate=False) as connection:
            return stopped_work.repair_why(connection, task_id)

    def test_each_reason_the_controller_records_has_its_fixed_sentence(self) -> None:
        cases = {
            "code verification failed: boom": "The code checks did not pass.",
            "documentation verification failed: bad link": "The documentation checks did not pass.",
            "one bounded automated review rework": "An automated review asked for a repair.",
            "one bounded rework after a security assessment found issues at or above the blocking severity": "A security assessment found issues at or above the severity this project blocks.",
            "independent environment reviewer requested bounded rework": "An independent environment review asked for a repair.",
            "The change was rejected after it passed its checks and ForgeCommand can no longer confirm the checked change is intact. It is kept.": "The change was rejected after it passed its checks, because ForgeCommand can no longer confirm the checked change is intact.",
            "controller-owned immutable required check exited nonzero": "A required check did not pass.",
            "immutable required check cannot be validated against controller command policy": "A required check could not be validated against the project's command rules.",
            "worker reported structured failure without an immutable required check": "The worker reported that it could not finish the work.",
        }
        self.confirmed()
        for index, (reason, sentence) in enumerate(cases.items()):
            task_id = self.fresh(f"rw-{index}")
            self.sent_back(task_id, reason)
            self.assertEqual(sentence, self.why(task_id), reason)

    def test_an_integration_failure_is_read_from_its_own_record(self) -> None:
        self.confirmed()
        task_id = self.fresh("rw-int")
        self.sent_back(task_id, "post-integration checks failed: pytest -q", details={"target": "REWORK"}, event_type="INTEGRATION_FAILED")
        self.assertEqual("The checks run after the change was combined did not pass.", self.why(task_id))

    def test_a_known_cause_wins_over_the_reason_and_a_person_typed_reason_is_a_person(self) -> None:
        self.confirmed()
        known = self.fresh("rw-known")
        self.event(known, "RETRY_DECISION_RECORDED", failure_class="FAILED_DETERMINISTIC_CHECK", action="FAIL")
        self.sent_back(known, "code verification failed: x")
        self.assertEqual(self.describe(known)["what"], self.why(known))
        self.assertNotEqual("The code checks did not pass.", self.why(known))
        person = self.fresh("rw-person")
        self.sent_back(person, "code verification failed: typed by a person", actor="reviewer@example.test")
        self.assertEqual("A reviewer sent this work back.", self.why(person))

    def test_unmatched_missing_and_damaged_records_give_none_and_never_the_text(self) -> None:
        self.confirmed()
        odd = self.fresh("rw-odd")
        self.sent_back(odd, "Traceback: secret-token-123 in /home/example")
        self.assertIsNone(self.why(odd))
        bare = self.fresh("rw-bare")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id=?", (bare,))
        self.assertIsNone(self.why(bare))
        damaged = self.fresh("rw-damaged")
        self.sent_back(damaged, "code verification failed: x", details=["not", "a", "mapping"])      # (the ledger is immutable, so the damage is a record of the wrong shape)
        self.assertIsNone(self.why(damaged))
        self.assertIsNone(self.why("no-such-task"))
        running = self.fresh("rw-running")
        self.assertIsNone(self.why(running))


class CauseTests(StoppedWorld):
    def test_each_recorded_cause_is_classified_and_what_can_help_follows_from_it(self) -> None:
        _request_id, confirmed_task, _view = self.confirmed()
        expectations = {
            "plan": (stopped_work.PLAN_DEFECT, False, True, "REPLAN"),
            "worker": (stopped_work.WORKER_OUTCOME, True, True, "SAME_PLAN"),
            "temporary": (stopped_work.TEMPORARY, True, True, "SAME_PLAN"),
            "unknown": (stopped_work.UNKNOWN, True, False, None),
        }
        for cause, (expected, plain, directions, mode) in expectations.items():
            with self.subTest(cause):
                task_id = confirmed_task if cause == "plan" else self.fresh(f"C-{cause}")
                self.stop(task_id, cause, attempts=1)
                described = self.describe(task_id)
                self.assertEqual(expected, described["cause"])
                self.assertEqual((plain, mode, directions), (described["retry"]["plain"], described["retry"]["mode"], described["retry"]["directions"]))
                self.assertTrue(described["what"] and described["why"] and described["help"] and described["tried"])

    def test_a_plan_defect_on_a_task_without_a_request_cannot_be_re_planned_and_says_so(self) -> None:
        task_id = self.fresh("NO-REQUEST")
        self.stop(task_id, "plan")
        retry = self.describe(task_id)["retry"]
        self.assertEqual((False, False, "REPLAN"), (retry["plain"], retry["directions"], retry["mode"]))
        self.assertIn("did not come from a request on the dashboard", retry["blocked_words"])

    def test_an_unknown_cause_says_it_is_unknown_and_offers_no_guess(self) -> None:
        task_id = self.fresh("UNKNOWN-1")
        self.stop(task_id, "unknown")
        described = self.describe(task_id)
        self.assertIn("do not say why", described["what"])
        self.assertIn("will not guess", described["why"])
        self.assertIsNone(described["retry"]["mode"])
        self.assertFalse(described["retry"]["directions"])
        self.assertEqual("Retry", [spec["label"] for spec in stopped_work.choice_specs(described)][0])
        self.assertNotIn("task.retry_with_directions", [spec["intent"] for spec in stopped_work.choice_specs(described)])

    def test_a_dispatch_failure_recorded_before_this_stage_is_still_recognised_as_a_plan_defect(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "unknown")
        self.event(task_id, "DISPATCH_FAILED", "terminal executable is not in the command allowlist", worktree_preserved="/nowhere")
        self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="INTERNAL_CONTROLLER_FAILURE", action="FAIL")  # the generic record that followed it
        self.assertEqual(stopped_work.PLAN_DEFECT, self.describe(task_id)["cause"])

    def test_only_what_happened_since_the_task_was_last_queued_counts(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        self.event(task_id, "TASK_STATE_CHANGED", "retry", **{"from": "STALLED", "to": "QUEUED"})
        self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="TIMEOUT", action="FAIL")
        self.assertEqual(stopped_work.TEMPORARY, self.describe(task_id)["cause"])

    def test_a_task_that_is_not_stopped_has_no_summary(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='RUNNING' WHERE task_id=?", (task_id,))
        self.assertIsNone(self.describe(task_id))

    def test_the_details_are_plain_bounded_and_never_copy_free_text(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan", attempts=1)
        for index in range(30):
            self.event(task_id, "WORKER_STARTED", "secret-token-abc123 should never appear", note="password=hunter2")
        details = self.describe(task_id)["details"]
        self.assertLessEqual(len(details["timeline"]), stopped_work.MAX_TIMELINE)
        self.assertEqual("pytest -q", details["failing"])
        self.assertEqual("1 of 3", details["attempts"])
        self.assertIn("no partial work", details["partial_work"])
        flat = json.dumps(details)
        for forbidden in ("secret-token-abc123", "hunter2"):
            self.assertNotIn(forbidden, flat)
        self.assertTrue(all(entry["text"].endswith(".") for entry in details["timeline"]))
        # Partial work is named when there is some, without a workstation path.
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                               "VALUES('a1',?,1,'d1','b','/x','{}','v','p','1','DISPATCH_FAILED')", (task_id,))
            connection.execute("INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,state,created_at) VALUES('w1',?,?,'a1','forgecommand/x/a1','b','/home/me/secret/path','PRESERVED','2026-10-09T00:00:00+00:00')",
                               (REPOSITORY, task_id))
        partial = self.describe(task_id)["details"]["partial_work"]
        self.assertIn("forgecommand/x/a1", partial)
        self.assertNotIn("/home/me/secret/path", partial)


# ================================================================================================ B.2 B.3 where it is shown
class WhereItIsShownTests(StoppedWorld):
    def test_attention_the_request_view_and_the_review_page_all_say_the_same_and_never_offer_an_impossible_retry(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        # attention (the dashboard's "What needs you" and the command line's list)
        item = self.attention_item(task_id)
        facts = {fact["label"]: fact["value"] for fact in item["facts"]}
        self.assertIn("`pytest -q`", facts["What happened"])
        self.assertIn("does not provide", facts["What happened"])
        self.assertIn("would fail in the same place", facts["Why it matters"])
        self.assertIn("Attempts used: 0 of 3.", facts["What the controller already tried"])
        self.assertIn("Plan again with directions", facts["What will help"])
        self.assertEqual(["task.retry_with_directions", "task.cancel"], [choice["intent"] for choice in item["choices"]])
        self.assertNotIn("the work stopped making progress", json.dumps(item).lower())
        self.assertEqual("pytest -q", item["details"]["failing"])
        self.assertTrue(item["details"]["timeline"])
        self.assertEqual([True], [choice.get("needs_directions") for choice in item["choices"] if choice["intent"] == "task.retry_with_directions"])
        # the request card
        view = self.view(request_id)
        stopped = view["tasks"][0]["stopped"]
        self.assertEqual(("PLAN_DEFECT", False, True), (stopped["cause"], stopped["retry"]["plain"], stopped["retry"]["directions"]))
        self.assertEqual(facts["What happened"], stopped["what"])
        self.assertEqual(item["details"]["timeline"], stopped["details"]["timeline"])
        self.assertIn("A task stopped and needs you", " ".join(view["next_steps"]))
        self.assertNotIn("task.retry", [action["intent"] for action in stopped["actions"]])
        # the review page
        status, _headers, review = self.get(f"/api/v1/requests/{request_id}/review")
        self.assertEqual(200, status, review)
        entry = review["tasks"][0]
        self.assertEqual(stopped["what"], entry["stopped"]["what"])
        self.assertEqual(["task.retry_with_directions"], [choice["intent"] for choice in entry["choices"]])
        self.assertTrue(entry["choices"][0]["precondition_digest"])
        self.assertTrue(entry["choices"][0]["needs_directions"])
        self.assertTrue(entry["can_cancel"])

    def test_a_retry_that_can_succeed_is_offered_when_the_cause_is_the_worker_or_temporary(self) -> None:
        request_id, confirmed_task, _view = self.confirmed()
        for cause in ("worker", "temporary"):
            with self.subTest(cause):
                task_id = confirmed_task if cause == "worker" else self.fresh("TEMP-1")
                self.stop(task_id, cause, attempts=1)
                self.assertEqual(["task.retry", "task.retry_with_directions", "task.cancel"], [choice["intent"] for choice in self.attention_item(task_id)["choices"]])
        review = self.get(f"/api/v1/requests/{request_id}/review")[2]
        self.assertEqual(["task.retry", "task.retry_with_directions"], [choice["intent"] for choice in review["tasks"][0]["choices"]])

    def test_at_the_attempt_limit_no_plain_retry_is_offered_and_the_card_offers_planning_again_with_directions(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=3)
        item = self.attention_item(task_id)
        self.assertEqual(["task.retry_with_directions", "task.cancel"], [choice["intent"] for choice in item["choices"]])
        self.assertEqual("Plan again with directions", item["choices"][0]["label"])
        stopped = self.view(request_id)["tasks"][0]["stopped"]
        retry = stopped["retry"]
        self.assertEqual((False, True, "REPLAN", None), (retry["plain"], retry["directions"], retry["mode"], retry["blocked_words"]))
        for phrase in ("used all 3 of its attempts", "cannot be tried again", "original request", "what went wrong", "fresh attempts", "Nothing starts until you confirm", "stay kept"):
            self.assertIn(phrase, retry["words"])
        self.assertEqual(["Plan again with directions"], [action["label"] for action in stopped["actions"] if action["intent"] == "task.retry_with_directions"])

    def test_what_will_help_follows_the_retry_that_is_really_available(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=3)
        exhausted = " ".join(self.describe(task_id)["help"])
        self.assertIn("Plan again with directions: a corrected plan with fresh attempts, which you confirm", exhausted)
        self.assertIn("Or cancel the task; its work is kept.", exhausted)
        self.assertNotIn("a new attempt of the same plan", exhausted)
        self.assertNotIn("Retry with directions", exhausted)
        left = self.fresh("HELP-1")
        self.stop(left, "worker", attempts=1)
        self.assertNotIn("Plan again", " ".join(self.describe(left)["help"]))
        self.assertIn("Retry with directions: a new attempt of the same plan", " ".join(self.describe(left)["help"]))
        # No request to re-plan from: the choice is not available, so "What will help" must not offer it.
        orphan = self.fresh("HELP-2")
        self.stop(orphan, "worker", attempts=3)
        described = self.describe(orphan)
        self.assertFalse(described["retry"]["directions"])
        self.assertIn("used all 3 of its attempts", described["retry"]["blocked_words"])
        self.assertNotIn("with directions", " ".join(described["help"]).lower())
        self.assertEqual(["task.cancel"], [spec["intent"] for spec in stopped_work.choice_specs(described)])
        # A temporary stop with the attempts used up does not suggest a plain retry either.
        temporary = self.fresh("HELP-3")
        self.stop(temporary, "temporary", attempts=3)
        self.assertNotIn("Retry when", " ".join(self.describe(temporary)["help"]))

    def test_a_stopped_task_with_a_delivered_sibling_cannot_be_replaced_and_says_why(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,created_at,updated_at) "
                               "VALUES('SIB',?,'HUMAN_APPROVAL_REQUIRED','sibling',100,'LOW','none','[]','[]',3,'2026-10-09T00:00:00+00:00','2026-10-09T00:00:00+00:00')", (REPOSITORY,))
            node = dict(connection.execute("SELECT * FROM plan_nodes WHERE task_id=?", (task_id,)).fetchone())
            node.update(task_id="SIB", node_id="sibling", position=2)
            connection.execute(f"INSERT INTO plan_nodes({','.join(node)}) VALUES({','.join('?' for _ in node)})", tuple(node.values()))
        blocked = self.describe(task_id)["retry"]
        self.assertFalse(blocked["directions"])
        self.assertIn("already have work waiting", blocked["blocked_words"])

    def test_the_command_line_list_shows_details_only_when_asked(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        reader = self.controller
        items = attention.list_items(reader)
        short = "\n".join(render._attention(attention.listing(items, reader, details=False))[0])
        long = "\n".join(render._attention(attention.listing(items, reader, details=True))[0])
        for text in (short, long):
            self.assertIn("What happened: The plan needed to run `pytest -q`", text)
            self.assertIn("Plan again with directions", text)
        self.assertNotIn("Details (", short)
        self.assertIn("Details (The plan cannot run):", long)
        self.assertIn("The check that cannot run: pytest -q", long)
        self.assertIn("What the controller recorded, oldest first:", long)
        parsed = build_parser().parse_args(["attention", "--details"])
        self.assertTrue(parsed.details)
        directions = build_parser().parse_args(["task", "retry-with-directions", task_id, "--directions", "check with python3 -m py_compile"])
        self.assertEqual((task_id, "check with python3 -m py_compile"), (directions.task_id, directions.directions))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(["task", "retry-with-directions", task_id])  # directions are required


# ================================================================================================ C retry with directions
class RetryWithDirectionsTests(StoppedWorld):
    def test_a_plan_defect_is_re_planned_with_the_failure_and_the_directions_and_the_person_confirms_the_new_plan(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        self.script = [["python3 -m py_compile x.py"]]
        self.seen.clear()
        tasks_before = self.counts()
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "check with python3 -m py_compile"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("REPLAN", body["result"]["action"])
        self.assertIn("Nothing starts until you confirm it", body["result"]["message"])
        # The planner got the person's own words unchanged, the failure, the allowed commands and the directions.
        request = self.seen[0]
        self.assertEqual("Tidy the docs", request.prompt)
        feedback = " ".join(request.context["plan_feedback"])
        for phrase in ("pytest -q", "check with python3 -m py_compile", "python3 -m py_compile path/to/file.py"):
            self.assertIn(phrase, feedback)
        # The request waits for a person: a new plan is shown, nothing new exists, the old task is untouched.
        view = self.view(request_id)
        self.assertEqual("PLAN_READY", view["state"])
        self.assertEqual(["python3 -m py_compile x.py"], view["plan"]["view"]["checks"])
        self.assertIn("An earlier plan for this request could not run", view["replacing"]["words"])
        self.assertEqual(tasks_before, self.counts())
        self.assertEqual("STALLED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        self.assertEqual(1, len(self.audit("REQUEST_REPLANNED")))
        recorded = json.loads(self.audit("TASK_DIRECTIONS_RECORDED")[0]["details_json"])
        self.assertEqual(("REPLAN", "check with python3 -m py_compile"), (recorded["mode"], recorded["directions"]))
        # Confirming is the person's decision; it ends the earlier unfinished task (its work is kept) and starts the corrected plan.
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, confirmed = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, confirmed["outcome"]), confirmed)
        self.assertEqual("CANCELED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        after = self.view(request_id)
        self.assertTrue(after["tasks"])
        self.assertNotIn(task_id, [task["task_id"] for task in after["tasks"]])
        self.assertEqual(1, len(self.audit("REQUEST_REPLAN_CONFIRMED")))

    def test_discarding_the_replacement_brings_back_the_earlier_tasks_unchanged(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        self.post_intent("task.retry_with_directions", task_id, {"directions": "use py_compile"})
        view = self.view(request_id)
        status, body = self.intent("work.discard", view["plan_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        after = self.view(request_id)
        self.assertEqual([task_id], [task["task_id"] for task in after["tasks"]])
        self.assertIn("You discarded the replacement plan", after["replan_note"])
        self.assertEqual("STALLED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def test_a_replacement_that_cannot_be_made_leaves_the_earlier_task_with_a_plain_note(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        self.script = [[RUNNABLE], ["pytest -q"]]  # the planner keeps asking for a check the sandbox cannot run
        self.post_intent("task.retry_with_directions", task_id, {"directions": "try anything"})
        after = self.view(request_id)
        self.assertEqual([task_id], [task["task_id"] for task in after["tasks"]])
        self.assertIn("A corrected plan was tried but it was not usable", after["replan_note"])
        self.assertIn("pytest -q", after["replan_note"])

    def test_a_worker_outcome_gets_a_new_attempt_of_the_same_plan_with_the_directions_in_the_packet(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=1)
        before = self.db.query("SELECT allowed_write_scope_json,required_checks_json FROM tasks WHERE task_id=?", (task_id,))[0]
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "Keep the change under ten lines."})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(("SAME_PLAN", 2), (body["result"]["action"], body["result"]["for_attempt"]))
        self.assertEqual("QUEUED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        recorded = json.loads(self.audit("TASK_DIRECTIONS_RECORDED")[-1]["details_json"])
        self.assertEqual(("Keep the change under ten lines.", 2, True), (recorded["directions"], recorded["for_attempt"], recorded["checks_and_scope_unchanged"]))
        self.assertEqual([], self.audit("REQUEST_REPLANNED"))  # the plan itself was fine, so nothing was re-planned
        # The next attempt's packet carries the directions and exactly the planned checks and write scope.
        self.controller.refresh_ready()
        with patch("forgecommand.controller.endpoint_healthy", return_value=True), patch("forgecommand.dispatch.record_attempt_qualification"):
            packet = self.controller.create_attempt(task_id)
        self.assertEqual("Keep the change under ten lines.", packet["operator_directions"])
        after = self.db.query("SELECT allowed_write_scope_json,required_checks_json FROM tasks WHERE task_id=?", (task_id,))[0]
        self.assertEqual(tuple(before), tuple(after))
        self.assertEqual(json.loads(before["required_checks_json"]), packet["required_checks"])
        self.assertEqual(json.loads(before["allowed_write_scope_json"]), packet["allowed_write_scope"])
        prompt = _agent_prompt(packet)
        self.assertIn("Keep the change under ten lines.", prompt)
        self.assertIn("never changes required_checks", prompt)

    def test_an_attempt_without_directions_has_no_directions_field(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=1)
        self.intent("task.retry", task_id, {"reason": "again"})
        self.controller.refresh_ready()
        with patch("forgecommand.controller.endpoint_healthy", return_value=True), patch("forgecommand.dispatch.record_attempt_qualification"):
            packet = self.controller.create_attempt(task_id)
        self.assertNotIn("operator_directions", packet)

    def test_directions_meant_for_another_attempt_are_not_given_to_this_one(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.event(task_id, "TASK_DIRECTIONS_RECORDED", directions="advice for the second attempt", for_attempt=2)
        self.controller.refresh_ready()
        with patch("forgecommand.controller.endpoint_healthy", return_value=True), patch("forgecommand.dispatch.record_attempt_qualification"):
            packet = self.controller.create_attempt(task_id)
        self.assertNotIn("operator_directions", packet)

    def test_at_the_attempt_limit_it_prepares_a_corrected_plan_instead_of_another_attempt(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=3)
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "please keep it small"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("REPLAN", body["result"]["action"])
        self.assertEqual("STALLED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])   # the old task is untouched until the person confirms
        self.assertEqual("PLAN_READY", self.view(request_id)["state"])
        feedback = " ".join(self.seen[-1].context["plan_feedback"])
        self.assertIn("used all of its attempts", feedback)
        self.assertIn("please keep it small", feedback)

    def test_it_is_refused_with_a_plain_message_at_the_attempt_limit_when_there_is_no_request_to_plan_from(self) -> None:
        task_id = self.fresh("LIMIT-1")
        self.stop(task_id, "worker", attempts=3)
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "please"})
        self.assertEqual(422, status, body)
        self.assertIn("used all 3 of its attempts", body["error"]["message"])
        self.assertIn("did not come from a request", body["error"]["message"])
        self.assertEqual("STALLED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        self.assertEqual([], self.audit("TASK_DIRECTIONS_RECORDED"))

    def test_it_is_refused_when_the_cause_is_unknown_and_when_there_are_no_directions(self) -> None:
        task_id = self.fresh("UNKNOWN-2")
        self.stop(task_id, "unknown", attempts=1)
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "please"})
        self.assertEqual(422, status, body)
        self.assertIn("will not guess", body["error"]["message"])
        status, body = self.post_intent("task.retry_with_directions", task_id, {})
        self.assertIn(status, (400, 422))
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "   "})
        self.assertIn(status, (400, 422))
        self.assertEqual("STALLED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        self.assertEqual([], self.audit("TASK_DIRECTIONS_RECORDED"))

    def test_it_is_refused_for_a_task_that_is_not_stopped(self) -> None:
        task_id = self.fresh("RUNNING-1")
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "please"})
        self.assertEqual(422, status, body)
        self.assertIn("is not stopped", body["error"]["message"])

    def test_permissions_follow_the_existing_scopes_and_a_stale_page_is_refused(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=1)
        reader, _ = self.token_principal("reader", "human", "read")
        canceller, _ = self.token_principal("canceller", "human", "read", "task:cancel")
        reviewer, _ = self.token_principal("reviewer", "human", "read", "task:review")
        robot, _ = self.token_principal("robot", "automation", "read", "task:review")
        actions = {name: self.get("/api/v1/session", token)[2]["actions"] for name, token in (("reader", reader), ("canceller", canceller), ("reviewer", reviewer), ("robot", robot))}
        self.assertNotIn("task.retry_with_directions", actions["reader"] + actions["canceller"] + actions["robot"])
        self.assertIn("task.retry_with_directions", actions["reviewer"])
        self.assertIn("task.cancel", actions["canceller"])
        for token, label in ((reader, "reader"), (canceller, "canceller"), (robot, "robot")):
            with self.subTest(label):
                digest = self.service.precondition_digest("task.retry_with_directions", task_id)
                status, _body = self.post_intent("task.retry_with_directions", task_id, {"directions": "x"}, token, digest)
                self.assertEqual(403, status)
        # A read-only device still sees the whole summary and the details.
        stopped = self.get(f"/api/v1/requests/{request_id}", reader)[2]["request"]["tasks"][0]["stopped"]
        self.assertTrue(stopped["what"] and stopped["details"]["timeline"])
        # A decision bound to an older state is refused: the page moved on while the person was looking.
        old_digest = self.service.precondition_digest("task.retry_with_directions", task_id)
        self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="TIMEOUT", action="FAIL")
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "x"}, reviewer, old_digest)
        self.assertEqual(412, status, body)
        self.assertEqual("STALLED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "x"}, reviewer)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_the_only_post_path_is_the_intent_door(self) -> None:
        # The new action is one more intent on the one door: no new route accepts a write.
        self.assertIn("task.retry_with_directions", self.service.specs)
        status, _headers, _body = self.post({"x": 1}, "")
        self.assertEqual(401, status)
        for path in ("/api/v1/tasks/T1/retry", "/api/v1/stopped/T1"):
            self.assertNotEqual(200, self.get(path)[0])


# ================================================================================================ C.3 acknowledge
class AcknowledgeTests(StoppedWorld):
    def failed_runtime(self, task_id: str, runner_id: str = "runner-failed-1") -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                               "VALUES('a-failed',?,1,'d-failed','b','/x','{}','v','p','1','DISPATCH_FAILED')", (task_id,))
            connection.execute(
                "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,pid,boot_id,process_start_ticks,token_digest,started_at,completed_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (runner_id, task_id, "a-failed", "d-failed", "omp-acp", 1, "c" * 64, "FAILED", 1, "boot", "1", "t" * 64, "2026-10-09T00:00:00+00:00", "2026-10-09T00:01:00+00:00"))

    def test_a_failed_worker_is_acknowledged_from_the_dashboard_through_the_existing_intent(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=1)
        self.failed_runtime(task_id)
        self.assertIn("runtime.acknowledge_failure", self.get("/api/v1/session")[2]["actions"])
        runtime_item = next(item for item in self.get("/api/v1/attention")[2]["items"] if item["kind"] == "FAILED_RUNTIME")
        self.assertEqual(["runtime.acknowledge_failure"], [choice["intent"] for choice in runtime_item["choices"]])
        # The request card offers it beside the stopped task, and it disappears once acknowledged.
        self.assertEqual("runner-failed-1", self.view(request_id)["tasks"][0]["stopped"]["failed_runtime"]["runner_id"])
        status, body = self.post_intent("runtime.acknowledge_failure", "runner-failed-1", {"reason": "seen it"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(["runner-failed-1"], body["result"]["acknowledged"])
        self.assertIsNone(self.view(request_id)["tasks"][0]["stopped"]["failed_runtime"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM runtime_runs WHERE runner_id='runner-failed-1' AND state!='FAILED'")[0][0])  # the runtime record is not changed
        self.assertNotIn("FAILED_RUNTIME", [item["kind"] for item in self.get("/api/v1/attention")[2]["items"]])

    def test_p10_05_the_status_card_acknowledges_all_failed_runs_with_a_reason_and_the_count_drops_to_zero(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=1)
        self.failed_runtime(task_id)

        def controller_facts() -> dict:
            status, _headers, body = self.get("/api/v1/health-summary")
            self.assertEqual(200, status, body)
            return next(row for row in body["data"]["rows"] if row["area"] == "controller")["facts"]
        self.assertEqual(1, controller_facts()["unacknowledged_failures"])
        # The page reads the precondition for target "all", then sends the existing intent with a person's reason.
        status, _headers, reading = self.get("/api/v1/intents/precondition?type=runtime.acknowledge_failure&target=all")
        self.assertEqual(200, status, reading)
        self.assertEqual(1, reading["facts"]["unacknowledged"])
        status, body = self.post_intent("runtime.acknowledge_failure", "all", {"reason": "Checked the preserved results"}, digest=reading["precondition_digest"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(["runner-failed-1"], body["result"]["acknowledged"])
        self.assertNotIn("unacknowledged_failures", controller_facts())
        self.assertEqual("FAILED", self.db.query("SELECT state FROM runtime_runs WHERE runner_id='runner-failed-1'")[0]["state"])      # nothing deleted or changed
        # A reason is required.
        status, _body = self.post_intent("runtime.acknowledge_failure", "all", {})
        self.assertNotEqual(200, status)

    def test_a_read_only_device_does_not_get_the_acknowledge_button(self) -> None:
        reader, _ = self.token_principal("reader", "human", "read")
        self.assertNotIn("runtime.acknowledge_failure", self.get("/api/v1/session", reader)[2]["actions"])


# ================================================================================================ A.4 automatic repair
class AutomaticRepairTests(StoppedWorld):
    def test_a_confirmed_plan_defect_is_re_planned_once_and_waits_for_the_person(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        self.script = [[RUNNABLE], [RUNNABLE]]
        self.seen.clear()
        tasks_before = self.counts()
        self.assertEqual([{"task_id": task_id, "mode": "replan"}], self.service.recover_plans())
        view = self.view(request_id)
        self.assertEqual("PLAN_READY", view["state"])  # corrected, and waiting for a person: people confirm every new plan
        self.assertTrue(view["replacing"]["automatic"])
        self.assertEqual(tasks_before, self.counts())
        self.assertIn("pytest -q", " ".join(self.seen[0].context["plan_feedback"]))
        self.assertEqual([], self.service.recover_plans())  # bounded: one automatic recovery per task
        self.assertEqual(1, len(self.audit("PLAN_RECOVERY_STARTED")))
        self.assertEqual("replan", json.loads(self.audit("PLAN_RECOVERY_STARTED")[0]["details_json"])["mode"])
        self.assertIn("Asked the planner for a corrected plan", " ".join(self.describe(task_id)["tried"]))

    def test_a_mechanical_defect_is_fixed_in_place_with_no_new_plan(self) -> None:
        request_id, task_id, _view = self.confirmed()
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='STALLED',required_checks_json=? WHERE task_id=?", (json.dumps([LIVE_CASE]), task_id))
        self.event(task_id, "DISPATCH_FAILED", "terminal executable is not in the command allowlist")
        self.assertEqual([{"task_id": task_id, "mode": "mechanical"}], self.service.recover_plans())
        self.assertEqual(["python3 -m py_compile x.py"], json.loads(self.db.query("SELECT required_checks_json FROM tasks WHERE task_id=?", (task_id,))[0][0]))
        self.assertEqual("QUEUED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        self.assertEqual(("WORKING", [task_id]), (self.view(request_id)["state"], [task["task_id"] for task in self.view(request_id)["tasks"]]))  # still the same confirmed plan
        self.assertEqual(0, len(self.audit("REQUEST_REPLANNED")))

    def test_a_worker_outcome_is_never_repaired_automatically(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=1)
        self.assertEqual([], self.service.recover_plans())
        self.assertEqual("STALLED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])


# ================================================================================================ F-077 a worker that reported BLOCKED
class BlockedWorkerCardTests(StoppedWorld):
    def blocked_task(self, task_id: str, *, summary: str, blockers: list[str]) -> str:
        task_id = self.fresh(task_id)
        packet = {"status": "BLOCKED", "summary": summary, "blockers": blockers, "changed_files": [], "warnings": []}
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='BLOCKED',current_attempt=1 WHERE task_id=?", (task_id,))
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,
                   policy_version,task_template_version,status,result_packet_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (f"attempt-{task_id}", task_id, 1, f"dispatch-{task_id}", "a" * 40, "/nonexistent/result.json", "{}", "v", "p1", "1.0", "RESULT_PENDING", json.dumps(packet)))
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="worker reported structured blocker", controller_version="t",
                          policy_version="t", task_id=task_id, details={"from": "RESULT_PENDING", "to": "BLOCKED"})
        return task_id

    def test_a_blocked_worker_result_is_a_worker_outcome_and_the_card_quotes_the_workers_note(self) -> None:
        task_id = self.blocked_task("BLK-1", summary="The files I wrote do not exist when I read them back.", blockers=["process_memory.py not found"])
        described = self.describe(task_id)
        self.assertEqual(stopped_work.WORKER_OUTCOME, described["cause"])
        self.assertIn("The worker reported that it could not finish this task", described["what"])
        self.assertIn("The worker's own words (not verified)", described["what"])
        self.assertIn("do not exist when I read them back", described["what"])
        self.assertIn("process_memory.py not found", described["details"]["worker_said"])
        lines = "\n".join(render.stopped_detail_lines(described["details"]))
        self.assertIn("The worker's own words (not verified)", lines)

    def test_the_workers_note_is_bounded_and_redacted(self) -> None:
        secret = "sk-" + "A1b2C3d4" * 6
        task_id = self.blocked_task("BLK-2", summary="x" * 5000 + f" token {secret}", blockers=[f"password={secret}"] * 10)
        said = self.describe(task_id)["details"]["worker_said"]
        self.assertLessEqual(len(said), 600)
        self.assertNotIn(secret, said)

    def test_a_blocked_task_without_that_record_stays_unknown(self) -> None:
        task_id = self.fresh("BLK-3")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='BLOCKED' WHERE task_id=?", (task_id,))
        self.assertEqual(stopped_work.UNKNOWN, self.describe(task_id)["cause"])


# ================================================================================================ FC-20.4a: an assigned capability is unavailable
class CapabilityUnavailableTests(StoppedWorld):
    """A step stopped because a skill assigned to it could not be provided says so in plain words everywhere, and offers the retry that can succeed."""

    def blocked(self, task_id: str, *, kind: str = "package", attempts: int = 1) -> None:
        self.stop(task_id, "none", state="BLOCKED", attempts=attempts)
        self.event(task_id, "CAPABILITY_UNAVAILABLE", reason="assigned capability unavailable: example-skill", kind=kind,
                   capability={"type": "skill", "id": "example-skill", "digest": "a" * 64}, detail="its stored package is missing or damaged")

    def test_the_cause_is_recorded_and_the_words_name_the_skill(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.blocked(task_id)
        described = self.describe(task_id)
        self.assertEqual((stopped_work.CAPABILITY_UNAVAILABLE, "An assigned capability is unavailable"), (described["cause"], described["cause_label"]))
        self.assertIn("assigned capability unavailable: example-skill", described["what"])
        self.assertIn("missing or damaged", described["what"])
        self.assertIn("never started without a skill it was assigned", described["why"])
        self.assertTrue(described["retry"]["plain"])
        help_text = " ".join(described["help"])
        # an enabled skill cannot be edited, so the order that works is: disable, add the package again, enable (or take the skill away), then retry
        self.assertLess(help_text.index("forgecommand skill disable example-skill"), help_text.index("forgecommand skill edit example-skill --package"))
        self.assertLess(help_text.index("forgecommand skill edit example-skill --package"), help_text.index("forgecommand skill enable example-skill"))
        self.assertIn("followed by the folder that holds it", help_text)
        self.assertIn("forgecommand skill unassign example-skill --to", help_text)
        self.assertIn("forgecommand skill inspect example-skill", help_text)
        self.assertNotIn("<", help_text)
        self.assertLess(help_text.index("forgecommand skill enable example-skill"), help_text.index("Then retry"))

    def test_a_step_that_would_run_on_another_machine_says_that_instead(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.blocked(task_id, kind="remote")
        described = self.describe(task_id)
        self.assertIn("assigned capability unavailable: example-skill", described["what"])
        self.assertIn("another machine", described["what"])
        self.assertIn(f"forgecommand skill unassign example-skill --to project:{REPOSITORY}`", " ".join(described["help"]))      # (the task's own project, not a placeholder)
        self.assertNotIn("<", " ".join(described["help"]))

    def test_a_shared_folder_that_would_run_on_another_machine_gets_its_own_words_and_help(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "none", state="BLOCKED", attempts=1)
        words = ("The step would run on Machine Two, and the shared folder grant-abc cannot be copied there (it is not approved for remote use, or that machine takes no folders), so the step was not started without it. "
                 "Run the step on this machine, or remove the folder from the step.")
        self.event(task_id, "CAPABILITY_UNAVAILABLE", reason="assigned directory unavailable: grant-abc", kind="runtime",
                   capability={"type": "directory_grant", "id": "grant-abc", "digest": None}, detail=words)
        described = self.describe(task_id)
        self.assertEqual(f"The step was not started. {words}", described["what"])
        self.assertIn("never started without a shared folder it was assigned", described["why"])
        help_text = " ".join(described["help"])
        self.assertIn("revoke the shared folder", help_text)
        self.assertNotIn("skill", help_text)
        self.assertNotIn("package", described["what"])

    def test_attention_and_the_request_card_say_the_same_and_offer_the_retry(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.blocked(task_id)
        item = self.attention_item(task_id)
        facts = {fact["label"]: fact["value"] for fact in item["facts"]}
        self.assertIn("assigned capability unavailable: example-skill", facts["What happened"])
        self.assertIn("Then retry", facts["What will help"])
        self.assertEqual(["task.retry", "task.retry_with_directions", "task.cancel"], [choice["intent"] for choice in item["choices"]])
        stopped = self.view(request_id)["tasks"][0]["stopped"]
        self.assertEqual("CAPABILITY_UNAVAILABLE", stopped["cause"])
        self.assertEqual(facts["What happened"], stopped["what"])
        self.assertIn("task.retry", [action["intent"] for action in stopped["actions"]])

    def test_at_the_attempt_limit_no_plain_retry_is_offered_and_the_words_say_why(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.blocked(task_id, attempts=3)
        described = self.describe(task_id)
        self.assertFalse(described["retry"]["plain"])
        self.assertIn("used all of its attempts", " ".join(described["help"]))
        self.assertNotIn("task.retry", [choice["intent"] for choice in self.attention_item(task_id)["choices"]])

    def test_only_what_happened_since_the_task_was_last_queued_counts(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.blocked(task_id)
        self.event(task_id, "TASK_STATE_CHANGED", **{"from": "BLOCKED", "to": "QUEUED"})
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='STALLED' WHERE task_id=?", (task_id,))
        self.assertEqual(stopped_work.UNKNOWN, self.describe(task_id)["cause"])

    def test_a_newer_plan_defect_wins_over_an_older_unavailable_capability(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.blocked(task_id)
        self.event(task_id, "PLAN_DEFECT_FOUND", kind="check", command="pytest -q", detail="not one the sandbox can run")
        self.assertEqual(stopped_work.PLAN_DEFECT, self.describe(task_id)["cause"])

    def test_a_plain_retry_is_not_refused_by_the_plan_defect_rule(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.blocked(task_id)
        with self.db.transaction(immediate=False) as connection:
            self.assertIsNone(stopped_work.retry_refusal(connection, task_id))

    def test_the_event_has_a_sentence_in_the_timeline(self) -> None:
        _request_id, task_id, _view = self.confirmed()
        self.blocked(task_id)
        self.assertTrue(any("skill assigned to the task could not be provided" in item["text"] for item in self.describe(task_id)["details"]["timeline"]))


if __name__ == "__main__":
    import unittest
    unittest.main()
