"""ECO-D-300 item 1, part D: a terminal view prints the cancel, max-risk and add-roles commands with --root when the controller is not on the default root.

A page is sent no path, so it keeps the stored words; the digest of a plan is made from the stored words, so the root never enters it."""
from __future__ import annotations

import unittest

from forgecommand import operator_commands as oc
from forgecommand import render, work_plans

ROOT = "/srv/my controller"
QUOTED = "'/srv/my controller'"
MAX_RISK = oc.max_risk_command("local-server-1", "MEDIUM")
CANCEL = 'forgecommand task cancel task-1 --reason "no model can take it"'
ADD_ROLES = "forgecommand setup endpoint add-roles local-server-1 --role implementation --plan"
WARNING = f"No model here takes MEDIUM risk work. Raise it with the guided command: {MAX_RISK} (it shows the change first). Or cancel: {CANCEL}. Or {ADD_ROLES}."


def plan_item() -> dict:
    plan = {"plan_id": "plan-1", "request": "Tidy the docs", "risk": "MEDIUM", "expires_at": "2099-01-01T00:00:00+00:00",
            "view": {"repositories": ["docs"], "task_count": 1, "tasks": [], "dispatch": WARNING + " Confirming starts the work."}}
    return {"kind": "WORK_PLAN", "title": "A plan", "summary": {"plan": plan}, "facts": [], "evidence": []}


class RootInWords(unittest.TestCase):
    def test_the_helper_puts_the_root_after_forgecommand_in_the_three_commands_only(self) -> None:
        text = oc.words_with_root(WARNING + " Then forgecommand task show task-1.", ROOT)
        self.assertIn(f"forgecommand --root {QUOTED} setup setting max_risk --endpoint local-server-1 --set MEDIUM", text)
        self.assertIn(f"forgecommand --root {QUOTED} task cancel task-1", text)
        self.assertIn(f"forgecommand --root {QUOTED} setup endpoint add-roles local-server-1", text)
        self.assertIn(" forgecommand task show task-1.", text)

    def test_no_root_leaves_the_words_unchanged_and_a_root_already_there_is_kept(self) -> None:
        self.assertEqual(WARNING, oc.words_with_root(WARNING, None))
        done = oc.words_with_root(WARNING, ROOT)
        self.assertEqual(done, oc.words_with_root(done, ROOT))

    def test_the_plan_view_in_a_terminal_names_the_root_in_the_max_risk_command(self) -> None:
        text = "\n".join(render.attention_item_lines(plan_item(), root=ROOT))
        self.assertIn(f"forgecommand --root {QUOTED} setup setting max_risk --endpoint local-server-1 --set MEDIUM", text)
        self.assertIn(f"forgecommand --root {QUOTED} setup endpoint add-roles local-server-1", text)

    def test_the_plan_view_without_a_root_is_as_stored(self) -> None:
        text = "\n".join(render.attention_item_lines(plan_item()))
        self.assertIn(MAX_RISK, text)
        self.assertNotIn("--root", text)

    def test_a_stopped_step_of_a_set_names_the_root_in_the_cancel_command(self) -> None:
        result = {"set_id": "set-1", "group_id": "group-1", "state_label": "waiting", "state": "BLOCKED", "set_digest": "d" * 64, "can": {},
                  "blocked": [{"task_id": "task-1", "title": "Step", "repository_id": "docs", "state": "FAILED"}]}
        with_root = render.render(("changeset", "show"), result, root=ROOT)
        self.assertIn(f"forgecommand --root {QUOTED} task cancel task-1 --reason", with_root)
        without = render.render(("changeset", "show"), result)
        self.assertIn("forgecommand task cancel task-1 --reason", without)
        self.assertNotIn("--root", without)

    def test_the_cancel_command_in_the_next_list_of_a_result_names_the_root(self) -> None:
        result = {"status": "WAITING", "next": [f"Cancel it: {CANCEL}", f"Raise the risk: {MAX_RISK}", f"Give the role: {ADD_ROLES}"]}
        text = render.render(("task", "show"), result, root=ROOT)
        for word in ("task cancel task-1", "setup setting max_risk --endpoint local-server-1", "setup endpoint add-roles local-server-1"):
            self.assertIn(f"forgecommand --root {QUOTED} {word}", text)

    def test_the_stored_plan_words_and_the_digest_do_not_take_the_root(self) -> None:
        record = {"schema": work_plans.SCHEMA, "plan_id": "plan-1", "principal_id": "p", "request": "r", "repository_id": "docs", "risk": "MEDIUM",
                  "created_at": "a", "expires_at": "b", "view": plan_item()["summary"]["plan"]["view"], "prepared": {}}
        before = work_plans.plan_digest(record)
        render.attention_item_lines(plan_item(), root=ROOT)      # presenting words never changes the stored record
        self.assertEqual(before, work_plans.plan_digest(record))
        self.assertNotIn("--root", record["view"]["dispatch"])


if __name__ == "__main__":
    unittest.main()
