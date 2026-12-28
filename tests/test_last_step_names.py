"""ECO-D-224, the last surfaces: a waiting step's recorded reason, a stopped step's record, a corrected plan's words and two command line views name the step by its title.
Commands and machine fields keep the task id, and a task a reader may not read answers like one that does not exist."""
from __future__ import annotations

import unittest
from dataclasses import replace
from unittest.mock import patch

from forgecommand import attention, queue_reason, render, stopped_work
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.account_world import LevelWorld
from tests.test_attention import AttentionWorld
from tests.test_attention_step_names import _name, _write
from tests.test_stopped_work import RUNNABLE, StoppedWorld

NAME = "Write the guide"
REFUSAL = "no eligible capability for planned task {task}: local-primary: model_role_mismatch"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class WaitingAndStoppedStepTests(StoppedWorld):
    def named(self) -> tuple[str, str]:
        request_id, task_id, _view = self.confirmed()
        _name(self, task_id, NAME)
        return request_id, task_id

    def refused_dispatch(self) -> tuple[str, str]:
        request_id, task_id = self.named()
        _write(self, "UPDATE tasks SET state='READY' WHERE task_id=?", (task_id,))
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type="DISPATCH_DEFERRED", reason="refused", controller_version="t", policy_version="t", task_id=task_id,
                          details={"code": "dispatch_refused", "reason": REFUSAL.format(task=task_id)})
        return request_id, task_id

    def test_the_recorded_reason_of_a_waiting_step_names_the_task_by_its_id_and_the_command_keeps_the_id(self) -> None:
        request_id, task_id = self.refused_dispatch()
        expected = f"no eligible capability for planned task {task_id}: local-primary: model_role_mismatch"      # ECO-D-303 A: the id, never the title
        with self.db.transaction(immediate=False) as connection:
            found = queue_reason.for_task(connection, task_id)
        self.assertEqual(expected, found["evidence"])
        self.assertEqual(f"forgecommand task show {task_id}", queue_reason.next_action(found, task_id))
        self.assertEqual(expected, self.view(request_id)["tasks"][0]["waiting"]["evidence"])

    def test_the_attention_item_quotes_the_recorded_reason_with_the_task_id(self) -> None:
        _request_id, task_id = self.refused_dispatch()
        item = self.attention_item(task_id)
        self.assertEqual([f"no eligible capability for planned task {task_id}: local-primary: model_role_mismatch"],      # ECO-D-303 A: the id, never the title
                         [entry["value"] for entry in item["evidence"] if entry["label"] == "The controller's recorded reason"])

    def test_what_the_controller_recorded_about_a_stopped_step_names_it_by_its_task_id(self) -> None:
        """ECO-D-247: the details timeline carries the task id, never the title, and each line says which id it names."""
        request_id, task_id, _view = self.confirmed()
        _name(self, task_id, "Zq9xv-title-that-cannot-be-chance")
        self.stop(task_id, "worker")
        lines = self.describe(task_id)["details"]["timeline"]
        said = [line["text"] for line in lines]
        self.assertTrue(any(f"({task_id})" in line for line in said), said)
        self.assertNotIn("Zq9xv-title-that-cannot-be-chance", " ".join(said))
        self.assertNotIn("(step ", " ".join(said))
        self.assertTrue(any(line.get("task") == task_id for line in lines), lines)
        self.assertTrue(all(line.get("task") in (None, task_id) for line in lines), lines)


class CorrectedPlanWordsTests(StoppedWorld):
    def replanned(self, *, held: bool) -> tuple[str, dict]:
        request_id, task_id, _view = self.confirmed()
        _name(self, task_id, NAME)
        self.stop(task_id, "plan")
        if held:
            from forgecommand import task_holds
            task_holds.hold(self.controller, task_id, mode="FINISH_STEP", reason="look first", actor="person")
        self.script = [[RUNNABLE], [RUNNABLE]]
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            self.service.stopped.retry_with_directions("local", True, task_id, "check with python3 -m py_compile", actor="person", human=True)
        view = self.view(request_id)
        self.assertEqual("PLAN_READY", view["state"], view)
        return task_id, view["plan"]["view"]

    def test_the_plan_a_person_confirms_names_the_step_it_lifts_the_hold_on(self) -> None:
        task_id, plan = self.replanned(held=True)
        words = f'Confirming also lifts the hold on step "{NAME}" and stops what remains of it; partial work is kept.'
        self.assertEqual({"task_id": task_id, "words": words}, plan["replaces"])
        self.assertTrue(plan["dispatch"].startswith(words + " "), plan["dispatch"])

    def test_with_no_hold_the_plan_names_the_step_both_times(self) -> None:
        _task_id, plan = self.replanned(held=False)
        self.assertEqual(f'Confirming also stops what remains of step "{NAME}"; partial work is kept. If a person holds step "{NAME}" before you confirm, '
                         "confirming also lifts that hold, because this corrected plan continues the work.", plan["replaces"]["words"])

    def test_only_a_step_of_the_request_in_its_own_project_is_named(self) -> None:
        request_id, task_id, _view = self.confirmed()
        _name(self, task_id, NAME)
        self.controller.add_task(task_id="FOREIGN", repository_id=self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,))[0]["repository_id"],
                                 objective="Quietly rename the ledger", risk_class="LOW")
        repository = self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,))[0]["repository_id"]
        with self.db.transaction(immediate=False) as connection:
            def name(task: str, projects: list[str], request: str = request_id) -> str | None:
                return stopped_work.request_step_name(connection, task, projects=projects, set_id=None, request_id=request)
            self.assertEqual(NAME, name(task_id, [repository]))
            self.assertIsNone(name(task_id, ["elsewhere"]))
            self.assertIsNone(name(task_id, [repository], "req-another"))
            self.assertIsNone(name("FOREIGN", [repository]))
            self.assertIsNone(name("T-nowhere", [repository]))


class CommandLineWordsTests(AttentionWorld):
    def test_the_approval_view_names_the_step_and_keeps_the_id_in_its_data(self) -> None:
        self.ready_for_review("T1")
        _name(self, "T1", NAME)
        with self.db_connection() as connection:
            summary = attention.approval_summary(connection, self.controller.settings, "T1", registry=self.controller.registry, git=self.controller.git)
        lines = render.approval_view_lines(summary)
        self.assertEqual(f'Step "{NAME}" is waiting for your decision.', lines[0])
        self.assertEqual("T1", summary["task_id"])
        self.assertEqual("Task T1 is waiting for your decision.", render.approval_view_lines({**summary, "step_name": None})[0])

    def db_connection(self):
        return self.controller.db.transaction(immediate=False)

    def test_the_job_list_with_no_connections_does_not_say_approval_advice_waits_for_a_person(self) -> None:
        text = render.render(("jobs", "show"), {"cloud_state": "off", "jobs": [], "connections": []})
        self.assertIn("No model connections exist yet, so Planner, Reviewer and Answerer turn to a person, and Approval advice shows no advice.", text)
        self.assertNotIn("every job waits for a person", text)


class UnreadableAndUnknownTests(LevelWorld):
    TITLE = "Quietly rename the ledger"

    def test_a_step_a_reader_may_not_read_answers_like_one_that_does_not_exist(self) -> None:
        task = self.tasks[0]
        _name(self, task, self.TITLE)
        viewer = self.principal("dana-phone")
        publisher = replace(viewer, scopes=viewer.scopes | {"publication:approve"})
        for call in (lambda target: self.service.check_task_readable(viewer, target), lambda target: self.service.publication_plan(publisher, target, {})):
            said = []
            for target in (task, "T-nowhere"):
                with self.assertRaises(ConductorError) as caught:
                    call(target)
                said.append((type(caught.exception), str(caught.exception).replace(target, "ID")))
            self.assertEqual(said[0], said[1])
            self.assertEqual("Task ID is not known.", said[0][1])


if __name__ == "__main__":
    unittest.main()
