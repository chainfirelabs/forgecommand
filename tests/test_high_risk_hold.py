"""R23-HIGH-RISK-HOLD item 1: a HIGH or CRITICAL plan confirmed by a plan template (no person) must not be leased by the scheduling pass.

The job is submitted through the real ``job.submit`` intent, the template confirms the plan, and then a real scheduling pass runs (``refresh_ready`` then ``dispatch_ready``, the two phases
``run_maintenance_cycle`` runs for this).  The control confirms the same HIGH plan as a person through ``work.confirm``, as the Work page does; that one is leased today and must stay so.
"""
from __future__ import annotations

import dataclasses
import json
from datetime import timedelta
import unittest

from forgecommand import external_jobs, task_holds
from forgecommand.service import run_maintenance_cycle
from tests import fast_fixtures
from tests.group_world import GROUP, GroupWorld
from tests.test_external_jobs import CHECK, JobWorld

HELD_STATES = {"QUEUED", "READY"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class HighRiskWorld(JobWorld):
    def setUp(self) -> None:
        super().setUp()
        # The throwaway controller has no worker runtime, so dispatch_ready would return before it chose anything.  Use the ACP transport so the pass really chooses and starts READY tasks;
        # ActionWorld replaced dispatch_task with a recorder (``self.dispatched``), so "started" is the task id reaching it, and nothing runs.
        self.controller.settings = dataclasses.replace(self.controller.settings, omp_execution_transport="acp", worker_limit=20)
        for task_id in ("T1", "T2", "T3", "T4"):      # the world's four seeded tasks would be chosen first and share the write scope; they are finished here so the pass looks only at the job's task
            self.set_state(task_id, "ACCEPTED")

    def scheduling_pass(self) -> None:
        """One real scheduling pass: readiness, then dispatch."""
        self.controller.refresh_ready()
        self.controller.dispatch_ready()

    def task_rows(self, job_id: str) -> list[tuple[str, str]]:
        """``(task_id, state)`` of the job's own tasks, read from the controller's tasks table."""
        return [(task_id, str(self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0][0])) for task_id in self.tasks(job_id)]

    def attempts_of(self, task_id: str) -> int:
        return int(self.db.query("SELECT COUNT(*) FROM attempts WHERE task_id=?", (task_id,))[0][0])

    def leases_of(self, task_id: str) -> int:
        return int(self.db.query("SELECT COUNT(*) FROM leases WHERE task_id=?", (task_id,))[0][0])

    def assert_held(self, job_id: str) -> None:
        for task_id, state in self.task_rows(job_id):
            self.assertIn(state, HELD_STATES, f"{task_id} is {state} after a scheduling pass; a template-confirmed high-risk task must wait for a person")
            self.assertNotIn(task_id, self.dispatched, f"the scheduling pass started {task_id} with nobody acting")
            self.assertEqual(0, self.leases_of(task_id), f"{task_id} holds a lease")
            self.assertEqual(0, self.attempts_of(task_id), f"{task_id} has an attempt")


class HighRiskHoldTests(HighRiskWorld):
    def template_high_job(self, risk: str = "HIGH") -> str:
        self.template_id = self.confirm_template(risk_ceiling=risk)
        job_id = self.job(risk=risk)
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))
        return job_id

    def holds_of(self, task_id: str) -> list[tuple[str, str, str, str]]:
        return [(str(row["kind"]), str(row["actor"]), str(row["intent_id"]), str(row["mode"]))
                for row in self.db.query("SELECT kind,actor,intent_id,mode FROM task_hold_events WHERE task_id=? ORDER BY event_id", (task_id,))]

    def release_through_the_intent(self, task_id: str) -> dict:
        digest = self.service.precondition_digest("task.release_hold", task_id, {}, self.local)
        return self.service.submit(self.local, self.service.new_envelope("task.release_hold", task_id, {}, precondition_digest=digest))

    def test_a_template_confirmed_high_job_is_not_leased_by_a_scheduling_pass(self) -> None:
        self.template_id = self.confirm_template(risk_ceiling="HIGH")
        job_id = self.job(risk="HIGH")
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))
        self.scheduling_pass()
        self.assert_held(job_id)

    def test_a_template_confirmed_critical_job_is_not_leased_by_a_scheduling_pass(self) -> None:
        self.template_id = self.confirm_template(risk_ceiling="CRITICAL")
        job_id = self.job(risk="CRITICAL")
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))
        self.scheduling_pass()
        self.assert_held(job_id)

    def test_a_high_plan_confirmed_by_a_person_is_leased_by_the_same_pass(self) -> None:
        self.template_id = self.confirm_template(risk_ceiling="HIGH")
        self.node_scope = ["src/**"]      # outside the template's scope, so the template holds the plan READY for a person
        job_id = self.job(risk="HIGH")
        plan_id = self.status(job_id)["plan_id"]
        self.assertEqual(["HELD_FOR_PERSON"], self.events(job_id))
        plan = self.plan(plan_id)
        status, _h, body = self.act("work.confirm", plan_id, {"plan_digest": plan["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.scheduling_pass()
        states = self.task_rows(job_id)
        self.assertTrue(states, "the job has no tasks")
        for task_id, state in states:
            self.assertIn(task_id, self.dispatched, f"{task_id} ({state}) was not started by the pass")

    def test_a_low_or_medium_template_plan_still_starts(self) -> None:
        for risk in ("LOW", "MEDIUM"):
            with self.subTest(risk=risk):
                self.dispatched.clear()
                self.template_id = self.confirm_template(risk_ceiling=risk)
                job_id = self.job(risk=risk, correlation_id=f"ref-{risk}", objective=f"Tidy the docs {risk}")
                self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))
                self.scheduling_pass()
                tasks = self.tasks(job_id)
                self.assertTrue(tasks)
                for task_id in tasks:
                    self.assertIn(task_id, self.dispatched)
                    self.assertEqual([], self.holds_of(task_id))

    def test_task_show_in_words_does_not_call_a_template_hold_a_persons(self) -> None:
        from forgecommand import render
        job_id = self.template_high_job()
        task_id = self.tasks(job_id)[0]
        detail = self.controller.task_detail(task_id)
        lines = render.render(("task", "show"), detail).splitlines()
        self.assertFalse(any("Held by a person" in line for line in lines), lines)
        self.assertTrue(any(line.startswith("Held by a plan template since") and "until an administrator releases the plan" in line for line in lines), lines)
        self.assertTrue(any(task_holds.TEMPLATE_HELD_LONG_WORDS in line for line in lines), lines)
        self.assertTrue(task_holds.is_template_high_risk(detail["hold"]))      # (--json prints the task detail as it is; the render reads the hold, it does not change it)
        before = json.dumps(detail, sort_keys=True, default=str)
        render.render(("task", "show"), detail)
        self.assertEqual(before, json.dumps(detail, sort_keys=True, default=str))

    def test_the_hold_is_written_with_the_tasks_and_audited(self) -> None:
        job_id = self.template_high_job()
        for task_id in self.tasks(job_id):
            self.assertEqual([("HOLD", "controller", task_holds.TEMPLATE_HIGH_RISK_INTENT, "FINISH_STEP")], self.holds_of(task_id))
            with self.db.transaction(immediate=False) as connection:
                self.assertTrue(task_holds.is_template_high_risk(task_holds.hold_of(connection, task_id)))
            audit = self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_HELD' AND task_id=?", (task_id,))
            self.assertEqual(1, len(audit))
            details = json.loads(audit[0][0])
            self.assertEqual("an administrator", details["released_by"])
            self.assertEqual(self.template_id, details["template_id"])
            self.assertTrue(details["plan_id"])

    def test_no_other_pass_starts_a_held_task_either(self) -> None:
        job_id = self.template_high_job()
        plan_id = self.status(job_id)["plan_id"]
        objective_id = str(self.db.query("SELECT objective_plan_id FROM request_plan_links WHERE request_id=?", (self.request_id(job_id),))[0][0])
        self.scheduling_pass()
        run_maintenance_cycle(self.controller)
        for risk in ("HIGH", "LOW"):      # (the real funnel, also for a plan whose risk would let it start itself)
            self.run_service._resume_plan(objective_id, risk=risk)      # noqa: SLF001 - the funnel every confirm goes through, called directly to prove it starts nothing
        self.controller.dispatch_plan_ready(objective_id)
        self.assertIsNone(self.service.external_jobs.advance(job_id))
        self.scheduling_pass()
        self.assertTrue(plan_id)
        self.assert_held(job_id)

    def test_a_retry_starts_nothing_for_a_held_task(self) -> None:
        job_id = self.template_high_job()
        task_id = self.tasks(job_id)[0]
        self.set_state(task_id, "BLOCKED")
        self.controller.review_task(task_id, "retry", "try again", actor="controller")
        self.scheduling_pass()
        self.assertNotIn(task_id, self.dispatched)
        self.assertEqual(0, self.attempts_of(task_id))
        self.assertEqual(1, len(self.holds_of(task_id)))

    def test_the_status_says_why_nothing_starts(self) -> None:
        job_id = self.template_high_job()
        self.scheduling_pass()
        view = self.status(job_id)
        self.assertEqual("NEEDS_HUMAN", view["status"])
        self.assertEqual(external_jobs.TEMPLATE_HIGH_RISK_WORDS, view["reason"])

    def test_the_waiting_reason_of_a_held_task_says_a_template_confirmed_it_and_an_administrator_releases_the_plan(self) -> None:
        from forgecommand import queue_reason
        job_id = self.template_high_job()
        task_id = self.tasks(job_id)[0]
        plan_id = str(self.db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0])
        with self.db.transaction(immediate=False) as connection:
            reason = queue_reason.queued_reason(connection, task_id, state="QUEUED", ctx=queue_reason.context(connection, self.controller.settings, None))
        self.assertEqual("HELD", reason["code"])
        self.assertTrue(reason["words"].startswith(task_holds.TEMPLATE_HELD_WORDS), reason["words"])
        self.assertIn("A plan template confirmed this high-risk plan", reason["words"])
        self.assertNotIn("held by a person", reason["words"])
        self.assertNotIn("until a person releases", reason["words"])
        self.assertEqual({"intent": "plan.release_high_risk", "label": "Release the plan", "command": f"forgecommand plan release-hold {plan_id}"}, reason["action"])

    def test_the_release_intent_refuses_this_hold_in_plain_words(self) -> None:
        job_id = self.template_high_job()
        task_id = self.tasks(job_id)[0]
        outcome = self.release_through_the_intent(task_id)
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertEqual(task_holds.TEMPLATE_HIGH_RISK_REFUSAL, outcome["error"]["message"])
        self.assertIn("administrator", task_holds.TEMPLATE_HIGH_RISK_REFUSAL)
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_HOLD_RELEASED' AND task_id=?", (task_id,)))
        self.assertEqual(1, len(self.holds_of(task_id)))
        self.scheduling_pass()
        self.assert_held(job_id)

    def test_a_corrected_plan_not_confirmed_by_a_person_does_not_lift_this_hold(self) -> None:      # (a person's confirmation does: tests/test_high_risk_replan.py)
        job_id = self.template_high_job()
        task_id = self.tasks(job_id)[0]
        outcome = task_holds.release_for_plan(self.controller, task_id, plan_id="plan-x", actor="a-person")
        self.assertFalse(outcome["released"])
        self.assertEqual(1, len(self.holds_of(task_id)))
        self.scheduling_pass()
        self.assert_held(job_id)

    def test_an_ordinary_person_hold_is_released_as_before(self) -> None:
        self.template_id = self.confirm_template(risk_ceiling="HIGH")
        self.node_scope = ["src/**"]
        job_id = self.job(risk="HIGH")
        plan = self.plan(self.status(job_id)["plan_id"])
        self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        task_id = self.tasks(job_id)[0]
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, self.service.new_envelope("task.hold", task_id, {})).get("outcome"))
        self.assertEqual("SUCCEEDED", self.release_through_the_intent(task_id)["outcome"])


class HighRiskGroupHoldTests(GroupWorld):
    """A template for a group (a work set) holds every member's tasks the same way."""

    def test_a_template_confirmed_high_group_job_holds_every_members_tasks(self) -> None:
        job_token, job_principal = self.token_principal("example-automation", "automation", "read", "job:submit")
        self.service._start_thread = lambda work: work()      # noqa: SLF001 - run the job's planning inline, as the other job tests do
        spec = {"principal_id": "example-automation", "target": {"group_id": GROUP}, "risk_ceiling": "HIGH", "write_scope": ["docs/**"], "required_checks": [CHECK], "max_tier": "standard",
                "max_tasks": 4, "expires_at": (self.clock() + timedelta(days=30)).isoformat(timespec="seconds"), "description": "Keep the documentation of the group in step."}
        dana = self.principal("dana-phone")
        digest = self.service.preview(dana, "plan_template.set", "new", {"spec": spec})["precondition_digest"]
        made = self.service.submit(dana, self.service.new_envelope("plan_template.set", "new", {"spec": spec}, precondition_digest=digest))
        self.assertEqual("SUCCEEDED", made["outcome"], made)
        outcome = self.service.submit(job_principal, self.service.new_envelope("job.submit", "new", {"template_id": made["result"]["template_id"], "objective": "Rename the shared field",
                                                                                                    "risk": "HIGH"}))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        job_id = outcome["result"]["job_id"]
        status, _h, body = self.get(f"/api/v1/{external_jobs.JOB_ROUTE_PREFIX}/{job_id}", job_token)
        self.assertEqual(200, status, body)
        job = body["job"]
        self.assertEqual(2, len(job["tasks"]), job)
        self.assertEqual(("NEEDS_HUMAN", external_jobs.TEMPLATE_HIGH_RISK_WORDS), (job["status"], job["reason"]))
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], [row["kind"] for row in self.db.query("SELECT kind FROM external_job_events WHERE job_id=?", (job_id,))])
        for task in job["tasks"]:
            rows = self.db.query("SELECT kind,actor,intent_id FROM task_hold_events WHERE task_id=?", (task["task_id"],))
            self.assertEqual([("HOLD", "controller", task_holds.TEMPLATE_HIGH_RISK_INTENT)], [(r["kind"], r["actor"], r["intent_id"]) for r in rows])


if __name__ == "__main__":
    unittest.main()
