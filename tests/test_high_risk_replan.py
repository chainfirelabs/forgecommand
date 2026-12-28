"""R23-HIGH-RISK-HOLD-2 item 2 (ECO-D-257): a person who confirms a corrected plan that continues a template-held task lifts that hold.

A plan template confirmed a HIGH plan, so its task waits for an administrator.  A person then asks for a corrected plan for that task and confirms it through ``work.confirm``: the person has now
read and confirmed the work, so the template hold goes with the confirmation.  The template, an automation principal or the controller can never lift it this way, and the task's own
``task.release_hold`` still refuses it.
"""
from __future__ import annotations

import json
import unittest

from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand import task_holds
from forgecommand.task_holds import TemplateHoldKept
from tests import fast_fixtures
from tests.test_high_risk_hold import HighRiskWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class HighRiskReplanTests(HighRiskWorld):
    def held_task(self) -> tuple[str, str]:
        """A HIGH job the template confirmed: its first task carries the template hold.  Returns the job id and that task id."""
        self.template_id = self.confirm_template(risk_ceiling="HIGH")
        job_id = self.job(risk="HIGH")
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))
        task_id = self.tasks(job_id)[0]
        with self.db.transaction(immediate=False) as connection:
            self.assertTrue(task_holds.is_template_high_risk(task_holds.hold_of(connection, task_id)))
        return job_id, task_id

    def corrected_plan(self, job_id: str, task_id: str) -> str:
        """A person asks for a corrected plan that continues the held task; the planner makes it and it waits for a person.  Returns its plan id."""
        made = self.service.requests.replan(self.request_id(job_id), self.local.principal_id, True, task_id, ["Keep the change inside docs/"], actor="person", automatic=False,
                                            human=True)
        plan_id = str(made["plan_id"])
        self.assertEqual(task_id, self.plan(plan_id)["view"]["replaces"]["task_id"])
        return plan_id

    def ledger(self, task_id: str) -> list[tuple[str, str]]:
        return [(str(row["kind"]), str(row["actor"])) for row in self.db.query("SELECT kind,actor FROM task_hold_events WHERE task_id=? ORDER BY event_id", (task_id,))]

    def released_rows(self, task_id: str) -> list[dict]:
        return [json.loads(row[0]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_HOLD_RELEASED' AND task_id=?", (task_id,))]

    def test_a_person_confirming_a_corrected_plan_lifts_the_template_hold(self) -> None:
        job_id, task_id = self.held_task()
        plan_id = self.corrected_plan(job_id, task_id)
        plan = self.plan(plan_id)
        status, _h, body = self.act("work.confirm", plan_id, {"plan_digest": plan["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual([("HOLD", "controller"), ("RELEASE", "phone")], self.ledger(task_id), "the person's confirmation of the corrected plan did not lift the template hold")      # (``act`` is the person's phone)
        rows = self.released_rows(task_id)
        self.assertEqual(1, len(rows))
        self.assertEqual(("plan_confirmation", plan_id, True), (rows[0]["released_by"], rows[0]["plan_id"], rows[0]["lifted_template_high_risk"]))
        self.assertEqual(body["intent_id"], rows[0]["intent_id"])
        self.assertEqual(task_holds.PLAN_CONFIRMATION_REASON, rows[0]["reason"])

    def test_the_template_never_confirms_the_corrected_plan_and_the_hold_stays(self) -> None:
        job_id, task_id = self.held_task()
        plan_id = self.corrected_plan(job_id, task_id)
        jobs = self.service.external_jobs
        result = self.service.work_plans.confirm_for_job(plan_id, jobs.binding(jobs.job_row(job_id)), jobs.templates)
        self.assertEqual("HELD", result["outcome"], result)
        self.assertTrue(any("replacement" in line for line in result["refusals"]), result)
        self.assertEqual([("HOLD", "controller")], self.ledger(task_id))
        self.assertIsNone(jobs.advance(job_id))
        self.assertEqual([("HOLD", "controller")], self.ledger(task_id))
        self.assertEqual([], self.released_rows(task_id))

    def test_without_a_person_release_for_plan_keeps_the_template_hold(self) -> None:
        _job_id, task_id = self.held_task()
        for actor, person in ((acc.SYSTEM_ACTORS[0], False), ("", True), ("a-person", False), ("example-automation", True)):
            with self.subTest(actor=actor, person=person):
                outcome = task_holds.release_for_plan(self.controller, task_id, plan_id="plan-x", actor=actor, person=person)
                self.assertEqual((True, False), (outcome["held"], outcome["released"]), outcome)
                self.assertEqual(task_holds.TEMPLATE_HIGH_RISK_REFUSAL, outcome["message"])
                self.assertEqual([("HOLD", "controller")], self.ledger(task_id))
                self.assertEqual([], self.released_rows(task_id))

    def test_a_person_whose_device_is_named_like_the_system_lifts_the_template_hold(self) -> None:
        """R27-FIXED-ACTORS: whether the system acted comes from the caller, not from the actor's name.  A person's device that was named before the reservation is a person."""
        _job_id, task_id = self.held_task()
        device = acc.SYSTEM_ACTORS[0]
        with patch.object(acc, "system_like_device_name", lambda _name: False):
            self.token_principal(device, "human", "read")
        outcome = task_holds.release_for_plan(self.controller, task_id, plan_id="plan-x", actor=device, person=True)
        self.assertEqual((False, True), (outcome["held"], outcome["released"]), outcome)
        self.assertEqual([("HOLD", "controller"), ("RELEASE", device)], self.ledger(task_id))

    def test_releasing_the_task_alone_still_refuses_the_template_hold(self) -> None:
        _job_id, task_id = self.held_task()
        with self.assertRaises(TemplateHoldKept) as raised:
            task_holds.release(self.controller, task_id, reason="by hand", actor="a-person")
        self.assertEqual(task_holds.TEMPLATE_HIGH_RISK_REFUSAL, str(raised.exception))
        self.assertEqual([("HOLD", "controller")], self.ledger(task_id))


if __name__ == "__main__":
    unittest.main()
