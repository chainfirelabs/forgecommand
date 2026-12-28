"""QTA-d2c: what a lower of the case time limits would do, shown before the yes.

``fleet_time_limits.plan`` is the change's own judgement without its writes (one shared code path), and the intent's preview carries it to the Admin page for an administrator.
"""
from __future__ import annotations

import unittest

from forgecommand import fleet_requalify as fr, fleet_time_limits as ftl
from forgecommand.environment_contracts import DEFAULT_TIME_LIMITS
from forgecommand.intents import IntentForbidden, IntentService, Principal, local_principal
from tests import fast_fixtures
from tests.test_fleet_requalify import FLEET, SECOND
from tests.test_qta_d2b_lower import ACTOR, LOWER, LowerWorld
from tests.test_qualified_dispatch import ENDPOINT

MIXED = {ENDPOINT: 4200, SECOND: 10900}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class PlanBase(LowerWorld):
    def plan(self, limits: dict | None = None, **changes) -> dict:
        arguments = dict(fleet_id=FLEET, activation_event_id="activation-both", time_limits=limits or LOWER, is_administrator=True, ledger_actor=ACTOR)
        arguments.update(changes)
        return ftl.plan(self.controller, **arguments)


class MixedFitTests(PlanBase):
    worker_ms = MIXED

    def test_plan_writes_nothing_and_names_the_roles_that_do_not_fit(self) -> None:
        before = self.state()
        found = self.plan()
        self.assertEqual(before, self.state())
        self.assertEqual({SECOND: ["implementation"]}, found["requalify"])
        self.assertEqual(("lower", 1), (found["direction"], found["carried"]))
        self.assertEqual((LOWER, DEFAULT_TIME_LIMITS), (found["time_limits"], found["previous_time_limits"]))

    def test_plan_and_change_agree_on_the_same_inputs(self) -> None:
        planned = self.plan()
        changed = self.lower()
        self.assertEqual(planned["requalify"], changed["requalify"])
        self.assertEqual(planned["carried"], len(changed["carried"]))
        self.assertEqual(planned["new_fleet_id"], changed["fleet_id"])


class AllFitTests(PlanBase):
    def test_an_all_fit_lower_names_no_model_and_writes_nothing(self) -> None:
        before = self.state()
        found = self.plan()
        self.assertEqual(before, self.state())
        self.assertEqual(({}, 2, "lower"), (found["requalify"], found["carried"], found["direction"]))
        self.assertEqual({}, self.lower().get("requalify", {}))

    def test_a_raise_is_planned_as_a_raise_with_nothing_to_requalify(self) -> None:
        found = self.plan({**DEFAULT_TIME_LIMITS, "worker_case_seconds": DEFAULT_TIME_LIMITS["worker_case_seconds"] + 60})
        self.assertEqual(("raise", {}), (found["direction"], found["requalify"]))

    def test_plan_refuses_as_change_does_and_writes_nothing(self) -> None:
        before = self.state()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.plan(is_administrator=False)
        self.assertEqual("TIME_LIMITS_LOWER_REFUSED", caught.exception.code)
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.plan(DEFAULT_TIME_LIMITS)
        self.assertEqual("TIME_LIMITS_NO_CHANGE", caught.exception.code)
        self.assertEqual(before, self.state())


class PreviewTests(LowerWorld):
    worker_ms = MIXED

    def setUp(self) -> None:
        super().setUp()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, transport_provider=lambda: "acp")
        self.params = {"activation_event_id": "activation-both", "time_limits": LOWER}

    def test_an_administrator_sees_the_models_the_hold_and_a_digest_and_nothing_is_written(self) -> None:
        before = self.state()
        shown = self.service.preview(local_principal(self.controller.settings.database.parent), "fleet.change_time_limits", FLEET, {**self.params, "hold_seconds": 7200})
        self.assertEqual(before, self.state())
        preview = shown["preview"]
        self.assertEqual({SECOND: ["implementation"]}, preview["requalify"])
        self.assertTrue(any(SECOND in line and "implementation" in line for line in preview["changes"]))
        self.assertTrue(any("at most 2 hours" in line for line in preview["warnings"]))
        self.assertIsNone(preview["blocked"])
        self.assertEqual(shown["precondition_digest"], self.service.precondition("fleet.change_time_limits", FLEET, self.params)["precondition_digest"])

    def test_the_default_hold_is_four_hours(self) -> None:
        preview = self.service.preview(local_principal(self.controller.settings.database.parent), "fleet.change_time_limits", FLEET, self.params)["preview"]
        self.assertTrue(any("at most 4 hours" in line for line in preview["warnings"]))

    def test_a_non_administrator_is_refused_in_the_controllers_words(self) -> None:
        device = Principal("device:phone", "human", frozenset({"fleet:requalify"}), "token", "t-1")
        before = self.state()
        with self.assertRaises(IntentForbidden) as caught:
            self.service.preview(device, "fleet.change_time_limits", FLEET, self.params)
        self.assertIn("Lowering a time limit needs an administrator.", str(caught.exception))
        self.assertEqual(before, self.state())

    def test_a_refusal_of_the_change_is_shown_as_blocked_words(self) -> None:
        preview = self.service.preview(local_principal(self.controller.settings.database.parent), "fleet.change_time_limits", FLEET, {**self.params, "time_limits": DEFAULT_TIME_LIMITS})["preview"]
        self.assertIn("already in force", preview["blocked"])
        bad = self.service.preview(local_principal(self.controller.settings.database.parent), "fleet.change_time_limits", FLEET, {**self.params, "hold_seconds": 90000})["preview"]
        self.assertIn("24 hours", bad["blocked"])


class AllFitPreviewTests(LowerWorld):
    def test_an_all_fit_preview_says_no_model_is_checked_again(self) -> None:
        service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, transport_provider=lambda: "acp")
        preview = service.preview(local_principal(self.controller.settings.database.parent), "fleet.change_time_limits", FLEET, {"activation_event_id": "activation-both", "time_limits": LOWER})["preview"]
        self.assertEqual(({}, []), (preview["requalify"], preview["warnings"]))
        self.assertIn("no model is checked again", preview["note"])


if __name__ == "__main__":
    unittest.main()
