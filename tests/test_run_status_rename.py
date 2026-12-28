"""ECO-D-253: the status a HIGH or CRITICAL plan returns when it is confirmed.

The old name, HUMAN_PLAN_APPROVAL_REQUIRED, asked for a step that no longer exists.  The controller now emits
PLAN_CONFIRMED_NOT_DISPATCHED, and ForgeCommand's own clients still accept the old name as an alias.  The emitted value for a
HIGH and a CRITICAL plan is pinned in tests/test_run.py, where a real plan is made."""

import unittest
from pathlib import Path

from forgecommand import render, skill_cli
from forgecommand.run import PLAN_CONFIRMED_NOT_DISPATCHED, PLAN_CONFIRMED_NOT_DISPATCHED_NAMES

OLD = "HUMAN_PLAN_APPROVAL_REQUIRED"
NEW = "PLAN_CONFIRMED_NOT_DISPATCHED"


class RenamedStatusTests(unittest.TestCase):
    def test_the_constant_pair(self):
        self.assertEqual(NEW, PLAN_CONFIRMED_NOT_DISPATCHED)
        self.assertEqual(frozenset({NEW, OLD}), PLAN_CONFIRMED_NOT_DISPATCHED_NAMES)

    def test_render_reads_the_old_name_as_the_new_one(self):
        for command in (("run",), ("objective", "submit")):
            new = render.render(command, {"status": NEW, "plan_id": "plan-example", "dispatches": []})
            old = render.render(command, {"status": OLD, "plan_id": "plan-example", "dispatches": []})
            self.assertEqual(new, old)
            self.assertIn("Planned and confirmed; nothing was started in this call. A person-confirmed plan's tasks start on the controller's next scheduling pass; "
                          "a template-confirmed plan's tasks wait until an administrator releases the plan in the Agent Map (Release plan): plan plan-example", new)      # (no template_held: both cases)
            self.assertIn("Nothing more to approve", new)

    def test_the_skill_commands_count_both_names_as_success(self):
        for status in ("PLANNED", NEW, OLD):
            self.assertTrue(skill_cli.plan_started(status), status)
        for status in ("BLOCKED", "CLARIFICATION_REQUIRED", None):
            self.assertFalse(skill_cli.plan_started(status), status)

    def test_the_dashboard_reads_both_names(self):
        script = (Path(render.__file__).parent / "templates" / "dashboard.js").read_text(encoding="utf-8")
        self.assertIn(f"result.status==='{NEW}'||result.status==='{OLD}'", script)


if __name__ == "__main__":
    unittest.main()
