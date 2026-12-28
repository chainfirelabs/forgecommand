"""ECO-D-224: the sentences of a request and of a stopped step name the step by its title; commands, machine fields and audit rows keep the task id, and only a step of the request itself is named."""
from __future__ import annotations

import json
import os
import unittest
from unittest.mock import patch

from forgecommand import stopped_work, task_holds
from forgecommand.errors import ConductorError
from forgecommand.steering import MAX_REASON_CHARS
from tests import fast_fixtures
from tests.account_world import LevelWorld, SECOND
from tests.test_attention_step_names import _name, _write
from tests.test_stopped_step_directions import DIRECTION, HaltedWorld
from tests.test_stopped_work import StoppedWorld

NAME = "Write the guide"
OTHER = "Check the links"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _sibling(world, task_id: str, other: str, name: str) -> None:
    """A second step of ``task_id``'s plan whose work already waits for review, so a corrected plan may not replace it."""
    with world.db.transaction() as connection:
        connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,created_at,updated_at) "
                           "SELECT ?,repository_id,'HUMAN_APPROVAL_REQUIRED','sibling',100,'LOW','none','[]','[]',3,'2026-10-09T00:00:00+00:00','2026-10-09T00:00:00+00:00' FROM tasks WHERE task_id=?", (other, task_id))
        node = dict(connection.execute("SELECT * FROM plan_nodes WHERE task_id=?", (task_id,)).fetchone())
        node.update(task_id=other, node_id=other.lower(), position=2)
        connection.execute(f"INSERT INTO plan_nodes({','.join(node)}) VALUES({','.join('?' for _ in node)})", tuple(node.values()))
    _name(world, other, name)


class StoppedStepNameTests(StoppedWorld):
    def named(self) -> tuple[str, str]:
        request_id, task_id, _view = self.confirmed()
        _name(self, task_id, NAME)
        return request_id, task_id

    def refused(self, call) -> str:
        with self.assertRaises(ConductorError) as caught:
            call()
        return str(caught.exception)

    def directions(self, task_id: str) -> str:
        return self.refused(lambda: self.service.stopped.retry_with_directions("local", True, task_id, "try again", actor="person", human=True))

    def test_a_plain_retry_that_cannot_succeed_names_the_step(self) -> None:
        _request_id, task_id = self.named()
        self.stop(task_id, "plan")
        with self.db.transaction(immediate=False) as connection:
            words = stopped_work.retry_refusal(connection, task_id)
        self.assertTrue(words.startswith(f'Step "{NAME}" stopped because its plan asks for something the sandbox does not allow'), words)
        self.assertNotIn(task_id, words)

    def test_a_step_that_is_not_stopped_is_named_and_its_command_keeps_the_id(self) -> None:
        _request_id, task_id = self.named()
        self.assertEqual(f'Step "{NAME}" is not stopped, so there is nothing to retry. Check its state with `forgecommand task show {task_id}`.', self.directions(task_id))
        self.assertEqual("Task T-nowhere is not stopped, so there is nothing to retry. Check its state with `forgecommand task show T-nowhere`.", self.directions("T-nowhere"))

    def test_the_other_steps_that_block_a_new_plan_are_named_and_the_audit_row_keeps_the_ids(self) -> None:
        _request_id, task_id = self.named()
        self.stop(task_id, "plan")
        _sibling(self, task_id, "SIB", OTHER)
        self.assertIn(f'Other tasks in this plan (step "{OTHER}") already have work waiting', self.describe(task_id)["retry"]["blocked_words"])
        self.service.stopped.recover()
        (row,) = self.db.query("SELECT details_json FROM audit_events WHERE event_type='PLAN_RECOVERY_STARTED' AND task_id=?", (task_id,))
        why = json.loads(row["details_json"])["why"]
        self.assertIn("Other tasks in this plan (SIB) already", why)
        self.assertNotIn(OTHER, why)

    def test_the_found_none_line_of_a_stopped_step_names_no_other_step(self) -> None:
        _request_id, task_id = self.named()
        self.stop(task_id, "plan")
        _sibling(self, task_id, "SIB", OTHER)
        self.service.stopped.recover()
        tried = " ".join(self.describe(task_id)["tried"])
        self.assertIn("found none (Other tasks in this plan already have work waiting", tried)
        self.assertNotIn("SIB", tried)

    def test_a_blocking_step_of_another_project_keeps_its_id(self) -> None:
        _request_id, task_id = self.named()
        self.stop(task_id, "plan")
        _sibling(self, task_id, "SIB", OTHER)
        _write(self, "UPDATE tasks SET repository_id='elsewhere' WHERE task_id=?", ("SIB",))
        words = self.describe(task_id)["retry"]["blocked_words"]
        self.assertIn("Other tasks in this plan (SIB) already", words)
        self.assertNotIn(OTHER, words)


class RequestStepNameTests(StoppedWorld):
    def named(self) -> tuple[str, str]:
        request_id, task_id, _view = self.confirmed()
        _name(self, task_id, NAME)
        return request_id, task_id

    def foreign(self) -> str:
        self.controller.add_task(task_id="FOREIGN", repository_id=self.db.query("SELECT repository_id FROM tasks LIMIT 1")[0]["repository_id"], objective=OTHER, risk_class="LOW")
        return "FOREIGN"

    def refusals(self, request_id: str, task_id: str) -> tuple[str, str]:
        """(the re-plan refusal, the diff refusal) for ``task_id`` asked of ``request_id``."""
        flow = self.service.requests
        said = []
        for call in (lambda: flow.replan(request_id, "local", True, task_id, ["again"], actor="person", automatic=False, human=True),
                     lambda: flow.diff(request_id, task_id, offset=0, limit=10, service=self.service)):
            with self.assertRaises(ConductorError) as caught:
                call()
            said.append(str(caught.exception))
        return said[0], said[1]

    def replaced(self) -> tuple[str, str]:
        """The stopped step was planned again: the view that waits for the person.  Returns (request id, the earlier step)."""
        request_id, task_id = self.named()
        self.stop(task_id, "plan")
        task_holds.hold(self.controller, task_id, mode="FINISH_STEP", reason="check the plan first", actor="person")
        self.script = [["python3 -m py_compile x.py"]]
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "check with python3 -m py_compile"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return request_id, task_id

    def test_the_corrected_plan_names_the_held_step_it_replaces(self) -> None:
        request_id, task_id = self.replaced()
        replacing = self.view(request_id)["replacing"]
        self.assertTrue(replacing["words"].startswith(f'Step "{NAME}" is held by a person; confirming this plan also lifts that hold. '), replacing["words"])
        self.assertEqual(task_id, replacing["task_id"])

    def test_a_step_of_an_earlier_plan_of_the_request_is_named_when_it_is_refused(self) -> None:
        request_id, task_id = self.replaced()
        view = self.view(request_id)
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        replanned, diff = self.refusals(request_id, task_id)
        self.assertEqual(f'Step "{NAME}" is not part of this request\'s plan, so it was not re-planned.', replanned)
        self.assertEqual(f'Step "{NAME}" is not part of request {request_id}, so no diff was shown.', diff)

    def test_a_task_that_is_not_the_requests_keeps_its_id_and_its_name_is_not_said(self) -> None:
        request_id, _task_id = self.named()
        other = self.foreign()
        replanned, diff = self.refusals(request_id, other)
        self.assertEqual("Task FOREIGN is not part of this request's plan, so it was not re-planned.", replanned)
        self.assertEqual(f"Task 'FOREIGN' is not part of request {request_id}, so no diff was shown.", diff)

    def test_the_result_and_the_next_steps_name_the_step_and_keep_the_id_in_machine_fields(self) -> None:
        request_id, task_id = self.named()
        self.make_candidate(task_id)
        self.set_state(task_id, "HUMAN_APPROVAL_REQUIRED")
        status, _h, review = self.get(f"/api/v1/requests/{request_id}/review")
        self.assertEqual(200, status, review)
        approve = review["tasks"][0]["choices"][0]
        envelope = self.service.new_envelope(approve["intent"], approve["target"], {"reason": "reviewed the summary"}, idempotency_key="ui-" + os.urandom(8).hex(),
                                             precondition_digest=approve["precondition_digest"])
        self.assertEqual(200, self.post(envelope)[0])
        view = self.view(request_id)
        self.assertEqual([f'Step "{NAME}": independent review not recorded'], view["result"]["reviewer"])
        self.assertEqual([task_id], [claim["task_id"] for claim in view["result"]["claims"]])
        _status, _h, review = self.get(f"/api/v1/requests/{request_id}/review")
        self.assertTrue([line for line in review["next_steps"] if line.startswith(f'Step "{NAME}": the project has no remote repository, so there is nothing to publish yet.')], review["next_steps"])
        self.assertEqual(task_id, review["tasks"][0]["task_id"])


class LongNameDirectionTests(HaltedWorld):
    def test_long_names_do_not_push_the_advice_out_of_a_parked_directions_reason(self) -> None:
        request_id, task_id = self.stalled_request("worker", 3)
        _sibling(self, task_id, "DONE", "Finished " + "x" * 110)
        _sibling_two = "DONE2"
        with self.db.transaction() as connection:
            row = dict(connection.execute("SELECT * FROM tasks WHERE task_id='DONE'").fetchone())
            row.update(task_id=_sibling_two, display_name=None)
            connection.execute(f"INSERT INTO tasks({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))
            node = dict(connection.execute("SELECT * FROM plan_nodes WHERE task_id='DONE'").fetchone())
            node.update(task_id=_sibling_two, node_id="done2", position=3)
            connection.execute(f"INSERT INTO plan_nodes({','.join(node)}) VALUES({','.join('?' for _ in node)})", tuple(node.values()))
        _name(self, _sibling_two, "Also finished " + "y" * 105)
        self.direct(request_id, DIRECTION)
        reason = self.decision(request_id)["reason"]
        self.assertIn('Other tasks in this plan (step "', reason)
        self.assertLessEqual(len(reason), MAX_REASON_CHARS)
        self.assertTrue(reason.endswith("Open the step to choose what happens next."), reason)


class RequestStepNameVisibilityTests(LevelWorld):
    TITLE = "Quietly rename the ledger"

    def test_a_reader_without_access_is_refused_before_any_sentence_names_the_step(self) -> None:
        _name(self, self.tasks[0], self.TITLE)
        for intent in ("task.retry", "task.retry_with_directions"):
            with self.subTest(intent):
                refusal = self.refusal("dana-phone", intent)
                self.assertIsNotNone(refusal)
                self.assertNotIn(self.TITLE, refusal)
        flow = self.service.requests
        viewer = self.service.viewer(self.principal("dana-phone"))
        for call in (lambda: flow.get(self.running["request_id"], viewer), lambda: flow.diff(self.running["request_id"], self.tasks[0], offset=0, limit=10, service=self.service, viewer=viewer)):
            with self.assertRaises(ConductorError) as caught:
                call()
            self.assertIn("is not known", str(caught.exception))
            self.assertNotIn(self.TITLE, str(caught.exception))

    def test_asking_ones_own_request_for_someone_elses_step_never_says_its_name(self) -> None:
        bobs = self.ask("bob-phone", "Bob keeps this one private", SECOND)
        self.clock.advance(seconds=5)
        theirs = self.confirm("bob-phone", bobs)[0]
        _name(self, theirs, self.TITLE)
        viewer = self.service.viewer(self.principal("alice-phone"))
        with self.assertRaises(ConductorError) as caught:
            self.service.requests.diff(self.running["request_id"], theirs, offset=0, limit=10, service=self.service, viewer=viewer)
        self.assertEqual(f"Task {theirs!r} is not part of request {self.running['request_id']}, so no diff was shown.", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
