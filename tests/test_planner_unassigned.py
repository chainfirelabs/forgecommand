"""FUN-04: `status` and `doctor` report a missing planner assignment as needing action when the active Fleet holds a qualified planner role.

The shared check is ``qualification_gate.planner_unassigned``; its words are ``agent_routing.planner_unassigned_words``, which share their head with the NO_PLANNER refusal.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from forgecommand import agent_routing, operator_state as ops, qualification_gate as gate, render


class Fleet:
    endpoints = {"model-one": {"roles": ["implementation", "planner"]}, "model-two": {"roles": ["implementation"]}}


class Row(dict):
    pass


class Connection:
    """A settings table that holds one stored document; only the settings read goes through it."""

    def __init__(self, assignments: dict) -> None:
        self.assignments = assignments

    def execute(self, sql: str, parameters: tuple = ()):  # noqa: ANN201
        raise AssertionError("the settings read is patched in these tests")


class Record:
    readable = True

    def __init__(self, assignments: dict) -> None:
        self.assignments = assignments


class PlannerUnassignedTests(unittest.TestCase):
    def check(self, assignments: dict, *, fleet: object = Fleet, qualified: bool = True) -> list[str]:
        class Store:
            def __init__(self, _rows: object) -> None:
                pass

            def current(self) -> Record:
                return Record(assignments)

        with patch("forgecommand.settings_store.SettingsStore", Store), patch.object(gate, "load_active_fleet", lambda _c: (fleet() if fleet else None, None)), \
                patch.object(gate, "exact_qualification", lambda *a, **k: (object() if qualified else None, "")), patch.object(gate, "dispatch_capability_id", lambda _s, e: "adapter:" + e):
            return gate.planner_unassigned(Connection(assignments), object())

    def test_an_empty_planner_list_with_a_qualified_planner_role_is_found(self) -> None:
        self.assertEqual(["model-one"], self.check({}))
        self.assertEqual(["model-one"], self.check({"planner": []}))

    def test_nothing_is_found_when_a_planner_is_assigned_or_the_role_is_not_usable(self) -> None:
        self.assertEqual([], self.check({"planner": ["local-one"]}))
        self.assertEqual([], self.check({}, qualified=False))
        self.assertEqual([], self.check({}, fleet=None))

    def test_the_words_share_the_refusal_head_and_name_both_commands(self) -> None:
        reason, command = agent_routing.planner_unassigned_words(["model-one"])
        self.assertIn(agent_routing.NO_ROUTE_WORDS["planner"][0], reason)
        self.assertIn("forgecommand jobs assign planner local-one", reason)
        self.assertEqual("forgecommand models add local-one --kind local-model --endpoint model-one", command)

    def test_status_is_not_healthy_and_lists_the_item_with_its_commands(self) -> None:
        facts = {"tasks": [], "health": {"database": "ok", "emergency_stop": False, "paused": False, "workers_drain": False, "capacity_policy": "VALID", "capabilities": "available",
                                         "machines": "none", "failed_runtimes": 0, "planner": "unassigned", "planner_detail": {"endpoints": ["model-one"]}}}
        items = ops.classify(facts)
        planner = next(item for item in items if item["subject"] == "health:planner")
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, planner["state"])
        self.assertTrue(planner["next_action"].startswith("forgecommand models add "))
        rolled = ops.rollup(items)
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, rolled["state"])
        lines = render._operator_block({**rolled, "items": [planner]})
        self.assertEqual("Overall: needs your action", lines[0])
        self.assertTrue(any("Planner:" in line and "jobs assign planner" in line for line in lines))
        self.assertTrue(any("models add local-one" in line for line in render.actions({"operator": {"items": [planner]}})))

    def test_a_planner_that_is_assigned_adds_no_item(self) -> None:
        facts = {"tasks": [], "health": {"database": "ok", "emergency_stop": False, "paused": False, "workers_drain": False, "capacity_policy": "VALID", "capabilities": "available",
                                         "machines": "none", "failed_runtimes": 0}}
        self.assertNotIn("health:planner", {item["subject"] for item in ops.classify(facts)})


if __name__ == "__main__":
    unittest.main()
