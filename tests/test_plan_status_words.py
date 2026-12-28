"""R24-PLAN-STATUS-WORDS item 1 (ECO-D-264): the words for a confirmed HIGH or CRITICAL plan say which path confirmed it.

A plan a person confirmed has its tasks start on the controller's next scheduling pass.  A plan a plan template confirmed has its tasks held until an administrator
releases the plan in the Agent Map (Release plan).  Nothing is started in the confirming call either way.  The result carries ``template_held`` so each text can say the true
thing; a result without the field (an older result) gets both cases in plain words.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from forgecommand import render, work_plans
from forgecommand.run import PLAN_CONFIRMED_NOT_DISPATCHED
from tests import fast_fixtures
from tests.test_high_risk_hold import HighRiskWorld

SCRIPT = (Path(render.__file__).parent / "templates" / "dashboard.js").read_text(encoding="utf-8")
PASS = "start on the controller's next scheduling pass"
RELEASE = "an administrator releases the plan in the Agent Map (Release plan)"
NOTHING = "nothing was started in this call"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ConfirmResultTests(HighRiskWorld):
    """The field reaches the result of each confirmation path (the reason text itself is pinned in tests/test_run.py, where a real plan is made)."""

    def test_a_template_confirmed_plan_carries_template_held_true(self) -> None:
        self.template_id = self.confirm_template(risk_ceiling="HIGH")
        job_id = self.job(risk="HIGH")
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))
        work_id = self.status(job_id)["plan_id"]
        record = json.loads((work_plans.plans_root(self.controller.settings) / f"{work_id}.json").read_text(encoding="utf-8"))
        self.assertEqual(PLAN_CONFIRMED_NOT_DISPATCHED, record["outcome"]["status"])
        self.assertIs(True, record["outcome"]["template_held"])

    def test_a_person_confirmed_plan_carries_template_held_false(self) -> None:
        self.template_id = self.confirm_template(risk_ceiling="HIGH")
        self.node_scope = ["src/**"]      # outside the template's scope, so a person confirms
        job_id = self.job(risk="HIGH")
        work_id = self.status(job_id)["plan_id"]
        status, _h, body = self.act("work.confirm", work_id, {"plan_digest": self.plan(work_id)["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(PLAN_CONFIRMED_NOT_DISPATCHED, body["result"]["status"])
        self.assertIs(False, body["result"]["template_held"])      # the Work page's confirmation reaches the field


class RenderTests(unittest.TestCase):
    def lines(self, **extra: object) -> str:
        return render.render(("run",), {"status": PLAN_CONFIRMED_NOT_DISPATCHED, "plan_id": "plan-example", "dispatches": [], **extra})

    def test_a_template_confirmed_plan(self) -> None:
        text = self.lines(template_held=True)
        self.assertIn(f"Planned and confirmed; {NOTHING}. Its tasks wait until {RELEASE}: plan plan-example", text)
        self.assertIn(f"Nothing more to approve; {RELEASE}", text)
        self.assertNotIn(PASS, text)

    def test_a_person_confirmed_plan(self) -> None:
        text = self.lines(template_held=False)
        self.assertIn(f"Planned and confirmed; {NOTHING}. Its tasks {PASS}: plan plan-example", text)
        self.assertIn("Nothing more to approve; the tasks start on the next scheduling pass", text)
        self.assertNotIn("Release plan", text)

    def test_a_result_without_the_field_says_both(self) -> None:
        text = self.lines()
        both = f"a person-confirmed plan's tasks {PASS}; a template-confirmed plan's tasks wait until {RELEASE}"
        self.assertIn(f"Planned and confirmed; {NOTHING}. {both[0].upper()}{both[1:]}: plan plan-example", text)
        self.assertIn(f"Nothing more to approve; {both}", text)


class DashboardTests(unittest.TestCase):
    def body(self) -> str:
        start = SCRIPT.index("function planStarted(result){")
        return SCRIPT[start:SCRIPT.index("\n}\n", start)]

    def test_the_sentence_names_the_path(self) -> None:
        body = self.body()
        self.assertIn("result.template_held===true", body)
        self.assertIn("result.template_held===false", body)
        self.assertIn("Nothing was started in this call", body)
        self.assertIn("start on the controller\\'s next scheduling pass", body)
        self.assertIn("an administrator releases the plan in the Agent Map (Release plan)", body)

    def test_the_old_advice_is_gone(self) -> None:
        self.assertNotIn("before letting work begin", SCRIPT)
        self.assertNotIn("so nothing was started right away", SCRIPT)


if __name__ == "__main__":
    unittest.main()
