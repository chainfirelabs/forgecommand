"""PX-1i-2: the attention list offers "Finalize this result" for a task awaiting controller candidate finalization, and the page sheet carries the step-up.

Real controller, database and Git worktree; no network, no model.  Eligibility is the controller's own check; these tests prove the item appears only where it holds.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from forgecommand import attention
from forgecommand.intents import DASHBOARD_ACTIONS
from tests.test_task_finalize_intent import ChangedResultWorld, FinalizeWorld, TYPE, setUpModule  # noqa: F401 - setUpModule is the shared scratch-database hook

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"


class FinalizeAttentionTests(FinalizeWorld):
    def items(self) -> list:
        with self.db.transaction(immediate=False) as connection:
            return [item for item in attention.collect(connection, self.controller.settings, detail=False) if item.kind == attention.FINALIZE_RESULT]

    def test_an_awaiting_task_gets_one_item_with_the_finalize_choice_and_the_workstation_command(self) -> None:
        receipt = self.changed_result(risk="HIGH")
        found = self.items()
        self.assertEqual([receipt["task_id"]], [item.subject for item in found])
        choice = found[0].choices[0]
        self.assertEqual((TYPE, receipt["task_id"], True), (choice.intent, choice.target, choice.human_only))
        self.assertEqual("forgecommand task finalize-candidate " + receipt["task_id"], choice.command)
        self.assertIn("not approval", choice.effect + " ".join(value for _label, value in found[0].facts))
        self.assertNotIn(receipt["task_id"], [item.subject for item in self.generic_items()])      # claimed: not repeated as a generic item

    def generic_items(self) -> list:
        with self.db.transaction(immediate=False) as connection:
            return [item for item in attention.collect(connection, self.controller.settings, detail=False) if item.kind == attention.OTHER]

    def test_no_item_after_finalize(self) -> None:
        receipt = self.changed_result(risk="LOW")
        self.assertEqual(1, len(self.items()))
        self.assertEqual("SUCCEEDED", self.send(self.sign_in("Ann"), receipt["task_id"])["outcome"])
        self.assertEqual([], self.items())

    def test_no_item_for_a_task_that_has_not_stopped_at_result_pending(self) -> None:
        self.controller_tests.dispatch_run_owned(task_id="still-running", path="x.txt")
        self.assertEqual([], self.items())


class FinalizeSurfaceTests(unittest.TestCase):
    def test_the_action_is_a_dashboard_action_and_the_page_carries_the_sheet(self) -> None:
        self.assertIn(TYPE, DASHBOARD_ACTIONS)
        script = (TEMPLATES / "dashboard.js").read_text()
        page = (TEMPLATES / "dashboard.html").read_text()
        for needle in ("task.finalize_candidate", "and '+more+' more", "sheetStepUpSetup", "purpose:spec.stepUpPurpose", "target:state.digest", "state.key=randomKey()", "step_up=state.proof", "review.js"):
            self.assertIn(needle, script, needle)
        for needle in ("sheet-stepup-wrap", "sheet-password", "sheet-code"):
            self.assertIn(needle, page, needle)
        self.assertNotIn("password" + "=", script.replace("payload.password=", ""))      # a password is never put in an address
