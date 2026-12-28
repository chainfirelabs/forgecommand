"""F-082 (D-039): a direction given while nothing runs because a step has stopped acts on that step, and a step with no attempts left offers "Plan again with directions".

The live case: a one-step request whose only task stalled after all of its attempts (cause: the worker's outcome).  The person added "Try again" as a direction; the planner
answered "next step", and nothing restarted because there was no next step.  Now the controller decides by itself: a step with attempts left is queued again with the direction, a
step without attempts gets a corrected plan that waits for the person to confirm it, and a stopped step that can take neither is named in plain words.  Real paths, fakes only.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from forgecommand import stopped_work
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.test_plan_checks import RUNNABLE
from tests.test_steering import DIRECTION, SteeringWorld
from tests.test_stopped_work import StoppedWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class HaltedWorld(SteeringWorld, StoppedWorld):
    """A confirmed one-step request whose task stopped; the planner (when asked) always says "next step"."""

    def stalled_request(self, cause: str = "worker", attempts: int = 3, *, real: bool = False) -> tuple[str, str]:
        self.script = [[RUNNABLE]] * 3
        request_id, view = self.confirmed_request("Tidy the docs")
        task_id = view["tasks"][0]["task_id"]
        if real:
            self.dispatch_for_real(task_id)
            self.controller.interrupt_task(task_id)   # the worker's attempt ends, leaving its working copy kept
        self.stop(task_id, cause, attempts=attempts)
        return request_id, task_id

    def decision(self, request_id: str) -> dict:
        return self.directions(request_id)[0]

    def feedback(self) -> str:
        return " ".join(self.seen[-1].context["plan_feedback"])


class TheLiveCaseTests(HaltedWorld):
    def test_try_again_on_a_step_with_no_attempts_left_prepares_a_corrected_plan_instead_of_parking_the_direction(self) -> None:
        self.steer_content = json.dumps({"apply": "next_step", "reason": "The stalled step can be retried as the next step."})
        request_id, task_id = self.stalled_request("worker", 3, real=True)
        worktree = self.db.query("SELECT worktree_id,worktree_path FROM worktrees WHERE task_id=?", (task_id,))[0]
        attempts_before = self.attempts(task_id)
        status, body = self.direct(request_id, "Try again")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        result = body["result"]
        self.assertEqual(("replan", "controller", None), (result["decision"], result["decided_by"], result["route"]))
        self.assertEqual([], self.steer_calls)                                              # the controller decided; no planner was asked
        self.assertIn('Step "Update the docs" used all 3 of its attempts', result["reason"])
        self.assertIn("Nothing starts until you confirm", result["reason"])
        self.assertEqual(([], []), (result["interrupted"], result["restarted"]))
        # A corrected plan waits for the person; the planner got the failure and the direction; nothing was started or removed.
        view = self.view(request_id)
        self.assertEqual("PLAN_READY", view["state"])
        self.assertIn("An earlier plan for this request could not run", view["replacing"]["words"])
        self.assertIn("Try again", self.feedback())
        self.assertIn("used all of its attempts", self.feedback())
        self.assertEqual("STALLED", self.state_of(task_id))
        self.assertEqual(attempts_before, self.attempts(task_id))
        # Confirming is the person's decision: it gives new task(s) with fresh attempts and ends the old stalled one cleanly, keeping its working copy.
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, confirmed = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, confirmed["outcome"]), confirmed)
        self.assertEqual("CANCELED", self.state_of(task_id))
        after = self.view(request_id)
        self.assertNotIn(task_id, [task["task_id"] for task in after["tasks"]])
        self.assertTrue(after["tasks"])
        for task in after["tasks"]:
            self.assertEqual(0, task["attempt"], task)
            self.assertNotIn("stopped", task)                                               # nothing is left stalled for a person to decide
        self.assertEqual([], [row["task_id"] for row in self.db.query("SELECT task_id FROM tasks WHERE state IN ('STALLED','BLOCKED','REWORK','FAILED')")])
        kept = self.db.query("SELECT worktree_path,state FROM worktrees WHERE worktree_id=?", (worktree["worktree_id"],))
        self.assertEqual(1, len(kept))
        self.assertTrue(Path(worktree["worktree_path"]).is_dir())      # the earlier attempts' files stay kept
        self.assertEqual([item["attempt_number"] for item in attempts_before], [item["attempt_number"] for item in self.attempts(task_id)])   # the attempt records stay
        direction = self.decision(request_id)
        self.assertEqual(("replan", "controller"), (direction["decision"], direction["decided_by"]))

    def test_the_choice_on_such_a_step_is_planning_again_and_it_really_goes_through_the_replan_path(self) -> None:
        request_id, task_id = self.stalled_request("worker", 3)
        stopped = self.view(request_id)["tasks"][0]["stopped"]
        self.assertEqual("REPLAN", stopped["retry"]["mode"])
        self.assertEqual(["Plan again with directions"], [action["label"] for action in stopped["actions"] if action["intent"] == "task.retry_with_directions"])
        status, _headers, body = self.act("task.retry_with_directions", task_id, {"directions": "Keep it small."}, None)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("REPLAN", body["result"]["action"])
        self.assertEqual("PLAN_READY", self.view(request_id)["state"])
        self.assertEqual(1, len(self.audit("REQUEST_REPLANNED")))
        self.assertIn("Keep it small.", self.feedback())


class AStepWithAttemptsLeftTests(HaltedWorld):
    def test_it_is_started_again_with_the_direction_at_once_and_nothing_is_confirmed(self) -> None:
        request_id, task_id = self.stalled_request("worker", 1)
        status, body = self.direct(request_id, DIRECTION)
        result = body["result"]
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertEqual(("interrupt", "controller", None, [], [task_id]), (result["decision"], result["decided_by"], result["route"], result["interrupted"], result["restarted"]))
        self.assertIn('Step "Update the docs" had stopped; it was started again with this direction', result["reason"])
        self.assertIn("started again as a new attempt of the same task", result["message"])
        self.assertEqual([], self.steer_calls)
        self.assertEqual("QUEUED", self.state_of(task_id))
        self.assertNotEqual("PLAN_READY", self.view(request_id)["state"])
        recorded = json.loads(self.audit("TASK_DIRECTIONS_RECORDED")[0]["details_json"])
        self.assertEqual((DIRECTION, 2, True), (recorded["directions"], recorded["for_attempt"], recorded["checks_and_scope_unchanged"]))
        direction = self.decision(request_id)
        self.assertEqual(("interrupt", "controller"), (direction["decision"], direction["decided_by"]))

    def test_an_explicit_interrupt_with_nothing_running_acts_on_the_stopped_step_too(self) -> None:
        request_id, task_id = self.stalled_request("worker", 2)
        status, body = self.direct(request_id, DIRECTION, interrupt=True)
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertEqual(("interrupt", [task_id]), (body["result"]["decision"], body["result"]["restarted"]))
        self.assertEqual("QUEUED", self.state_of(task_id))

    def test_the_planner_answering_after_the_only_running_step_stopped_does_not_park_the_direction(self) -> None:
        self.steer_content = json.dumps({"apply": "next_step", "reason": "The running step is unaffected."})
        self.script = [[RUNNABLE]] * 3
        request_id, view = self.confirmed_request("Tidy the docs")
        task_id = view["tasks"][0]["task_id"]
        self.set_state(task_id, "RUNNING")
        real = self.model.steer

        def late(*args, **kwargs):
            outcome = real(*args, **kwargs)
            self.stop(task_id, "worker", attempts=1)                                       # the step stopped while the planner was thinking
            return outcome
        with patch.object(self.model, "steer", late):
            status, body = self.direct(request_id, DIRECTION)
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        direction = self.decision(request_id)
        self.assertEqual(("interrupt", "controller"), (direction["decision"], direction["decided_by"]))
        self.assertEqual("QUEUED", self.state_of(task_id))
        self.assertIn("had stopped; it was started again", direction["reason"])

    def test_a_step_that_can_still_start_by_itself_keeps_the_usual_handling(self) -> None:
        request_id, task_id = self.stalled_request("worker", 1)
        self.sibling(task_id, dependencies=[])                                             # a second step that is free to start: the work is not halted
        self.direct(request_id, DIRECTION)
        direction = self.decision(request_id)
        self.assertEqual(1, len(self.steer_calls))                                         # the planner was asked as before
        self.assertEqual(("next_step", "planner"), (direction["decision"], direction["decided_by"]))
        self.assertEqual("STALLED", self.state_of(task_id))

    def test_a_step_queued_behind_the_stopped_one_cannot_start_so_the_stopped_one_is_acted_on(self) -> None:
        request_id, task_id = self.stalled_request("worker", 1)
        node = self.db.query("SELECT node_id FROM plan_nodes WHERE task_id=?", (task_id,))[0]["node_id"]
        self.sibling(task_id, dependencies=[node])
        self.direct(request_id, DIRECTION)
        self.assertEqual([], self.steer_calls)
        self.assertEqual("interrupt", self.decision(request_id)["decision"])
        self.assertEqual("QUEUED", self.state_of(task_id))

    def sibling(self, task_id: str, *, dependencies: list[str]) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,"
                               "created_at,updated_at) VALUES('SIB',(SELECT repository_id FROM tasks WHERE task_id=?),'QUEUED','sibling',100,'LOW','none','[]','[]',3,"
                               "'2026-10-09T00:00:00+00:00','2026-10-09T00:00:00+00:00')", (task_id,))
            node = dict(connection.execute("SELECT * FROM plan_nodes WHERE task_id=?", (task_id,)).fetchone())
            node.update(task_id="SIB", node_id="sibling", position=2, dependencies_json=json.dumps(dependencies))
            connection.execute(f"INSERT INTO plan_nodes({','.join(node)}) VALUES({','.join('?' for _ in node)})", tuple(node.values()))


class WhenNothingCanTakeTheDirectionTests(HaltedWorld):
    def test_an_unknown_cause_names_the_stopped_step_and_says_what_to_do(self) -> None:
        request_id, task_id = self.stalled_request("unknown", 1)
        status, body = self.direct(request_id, DIRECTION)
        result = body["result"]
        self.assertEqual(("next_step", "controller"), (result["decision"], result["decided_by"]))
        self.assertEqual("STALLED", self.state_of(task_id))
        for phrase in ('Step "Update the docs" has stopped', "nothing is running", "could not be used on its own", "do not say why it stopped", "Open the step to choose what happens next"):      # (FC-33.2: the step is named by its plan title)
            self.assertIn(phrase, result["reason"])
        self.assertEqual(result["reason"], result["message"])                              # never the generic next-step words alone
        self.assertNotIn("the running step carries on", result["message"])
        self.assertEqual(result["reason"], self.decision(request_id)["reason"])

    def test_a_step_that_cannot_be_planned_again_gives_its_blocked_words(self) -> None:
        request_id, task_id = self.stalled_request("worker", 3)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,"
                               "created_at,updated_at) VALUES('DONE',?,'HUMAN_APPROVAL_REQUIRED','done',100,'LOW','none','[]','[]',3,'2026-10-09T00:00:00+00:00','2026-10-09T00:00:00+00:00')",
                               (self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,))[0]["repository_id"],))
            node = dict(connection.execute("SELECT * FROM plan_nodes WHERE task_id=?", (task_id,)).fetchone())
            node.update(task_id="DONE", node_id="done", position=2)
            connection.execute(f"INSERT INTO plan_nodes({','.join(node)}) VALUES({','.join('?' for _ in node)})", tuple(node.values()))
        self.direct(request_id, DIRECTION)
        reason = self.decision(request_id)["reason"]
        self.assertEqual("next_step", self.decision(request_id)["decision"])
        self.assertEqual("STALLED", self.state_of(task_id))
        self.assertIn('Step "Update the docs" has stopped', reason)      # (FC-33.2: a step is named by its plan step's title, not its objective)
        self.assertIn("already have work waiting", reason)
        self.assertIn("Open the step", reason)

    def test_a_person_who_lost_access_starts_nothing(self) -> None:
        request_id, task_id = self.stalled_request("worker", 1)
        record = self.service.requests._load(request_id)
        with patch.object(self.service.requests, "_owned", side_effect=ConductorError("no access")):
            outcome = self.service.requests._direct_stopped(record, {"note": DIRECTION}, [self.view(request_id)["tasks"][0]], "someone", True, True)
        self.assertEqual("next_step", outcome[0])
        self.assertEqual("STALLED", self.state_of(task_id))
        self.assertIn("access to this request changed", outcome[1])


class VocabularyTests(HaltedWorld):
    def test_the_interrupt_words_are_true_for_a_running_step_and_a_stopped_one(self) -> None:
        from forgecommand import steering
        words = steering.DECISION_WORDS["interrupt"]
        self.assertIn("started again as a new attempt of the same task, with this direction", words)
        self.assertIn("a running step is stopped first", words)
        self.assertIn("The plan and the task's checks are unchanged", words)
