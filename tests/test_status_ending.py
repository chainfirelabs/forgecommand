"""ECO-D-300 item 3 (issues row 150): the terminal status view does not end on the cancel command; it ends on the line that says how to look further."""
from __future__ import annotations

import unittest

from forgecommand import render

ROOT = "/srv/my controller"
CANCEL = 'forgecommand task cancel task-1 --reason "no model can take it"'


def status_result(attention: int = 1) -> dict:
    item = {"subject": "task:task-1", "state": "NEEDS_OPERATOR_ACTION", "reason": "No model here can take this step.", "next_action": CANCEL}
    return {"operator": {"state": "NEEDS_OPERATOR_ACTION", "counts": {"NEEDS_OPERATOR_ACTION": 1}, "lead": None, "items": [item]},
            "controller_version": "0.1.0", "rollout_mode": "SHADOW", "database_integrity": "ok", "database_schema_version": 43, "tasks": {"READY": 1},
            "active_worker_count": 0, "configured_worker_limit": 2, "paused": False, "workers_drain": False, "emergency_stop": False, "attention_count": attention}


def last_line(text: str) -> str:
    return text.rstrip().splitlines()[-1]


class StatusEnding(unittest.TestCase):
    def test_status_keeps_the_cancel_command_but_does_not_end_on_it(self) -> None:
        text = render.render(("status",), status_result())
        self.assertIn("forgecommand task cancel task-1", text)
        self.assertNotIn("task cancel", last_line(text))
        self.assertTrue(last_line(text).endswith("forgecommand attention"), last_line(text))

    def test_the_ending_names_the_root_when_the_controller_is_not_on_the_default_one(self) -> None:
        text = render.render(("status",), status_result(), root=ROOT)
        self.assertTrue(last_line(text).endswith("forgecommand --root '/srv/my controller' attention"), last_line(text))
        self.assertIn("forgecommand --root '/srv/my controller' task cancel task-1", text)

    def test_the_attention_pointer_names_the_root_only_on_a_non_default_root(self) -> None:
        rooted = render.render(("status",), status_result(), root=ROOT)
        self.assertIn("your attention - run `forgecommand --root '/srv/my controller' attention`", rooted)
        self.assertNotIn("run `forgecommand attention`", rooted)
        plain = render.render(("status",), status_result())
        self.assertIn("your attention - run `forgecommand attention`", plain)
        self.assertNotIn("--root", plain)

    def test_a_status_without_a_cancel_command_is_as_before(self) -> None:
        result = status_result()
        result["operator"] = {"state": "HEALTHY", "counts": {"HEALTHY": 1}, "lead": None, "items": []}
        text = render.render(("status",), result)
        self.assertIn("What to do next:\n  1. Go through what is waiting for you: forgecommand attention", text)


if __name__ == "__main__":
    unittest.main()
