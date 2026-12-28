"""F-086: a SHADOW approval is settled for `status` and `task show` the same way it is for `attention` and the request view.

In SHADOW mode an approval is recorded and the task stays in HUMAN_APPROVAL_REQUIRED (nothing is merged).  Every surface must apply the one
rule ``operator_state.approval_record``: a person decided, the task is not waiting on anyone, and the change stays on its branch for them to take.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import unittest
from unittest.mock import patch

from forgecommand import attention, operator_state as ops
from forgecommand.cli import main
from forgecommand.database import read_only_connection
from tests import fast_fixtures
from tests.test_attention import AttentionWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SettledApprovalTests(AttentionWorld):
    def invoke(self, output: str, *argv: str) -> str:
        out = io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": output}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(0, main(["--root", str(self.root), *argv]))
        return out.getvalue()

    def prepare(self, task_id: str = "T1") -> dict:
        evidence = self.candidate(task_id)
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("INSERT INTO branches(repository_id,branch_name,task_id,attempt_id,base_sha,head_sha,state) VALUES(?,?,?,?,?,?,?)",
                    ("example/forgecommand", f"forge/{task_id}", task_id, f"attempt-{task_id}", evidence["base"], evidence["sha"], "VERIFIED"))
        raw.commit()
        return evidence

    def approve(self, task_id: str = "T1") -> None:
        item = next(i for i in self.items() if i.subject == task_id)
        self.decider().submit("task.approve", task_id, {"reason": "the private reason a person gave"}, precondition=item.choice("a").precondition_digest)
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0][0])  # SHADOW: nothing moves

    def operator(self) -> dict:
        return json.loads(self.invoke("json", "status"))["operator"]

    def listed(self, task_id: str = "T1") -> dict | None:
        """The task's entry among the items that are not healthy (a settled task is not listed), as `status` reports it."""
        return next((item for item in self.operator()["items"] if item["subject"] == f"task:{task_id}"), None)

    def test_status_after_a_shadow_approval_is_settled_and_offers_no_approve(self) -> None:
        self.prepare()
        before = self.listed()
        self.assertEqual("NEEDS_OPERATOR_ACTION", before["state"])   # before the approval it still needs a person
        self.assertIn("task approve", before["next_action"])
        self.assertIn("task approve", self.invoke("plain", "status"))
        self.approve()
        self.assertIsNone(self.listed())   # settled: HEALTHY items are not listed
        plain = self.invoke("plain", "status")
        self.assertNotIn("task approve", plain)
        self.assertNotIn("Task T1:", plain)
        self.assertNotIn("A person must decide whether to accept this change", plain)

    def test_the_overall_line_and_counts_follow_the_settled_task(self) -> None:
        self.prepare()
        before = self.operator()["counts"]
        self.approve()
        after = self.operator()["counts"]
        self.assertEqual(before["NEEDS_OPERATOR_ACTION"] - 1, after["NEEDS_OPERATOR_ACTION"])
        self.assertEqual(before["HEALTHY"] + 1, after["HEALTHY"])
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            facts = ops.facts_from_connection(connection)
            self.assertEqual(after["NEEDS_OPERATOR_ACTION"], attention.count_items(connection, self.controller.settings))
        task = next(t for t in facts["tasks"] if t["task_id"] == "T1")
        self.assertTrue(task["approval_recorded"])
        settled = next(i for i in ops.classify(facts) if i["subject"] == "task:T1")
        self.assertEqual((ops.HEALTHY, True), (settled["state"], settled["approval_recorded"]))
        self.assertEqual(ops.HEALTHY, ops.rollup([settled])["state"])

    def test_a_new_entry_into_a_decision_state_needs_a_person_again(self) -> None:
        self.prepare()
        self.approve()
        self.assertIsNone(self.listed())
        with self.db.transaction() as connection:   # the controller moved the task out and back: the old decision no longer covers it
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="re-entered", controller_version="t", policy_version="t",
                          task_id="T1", details={"from": "REWORK", "to": "HUMAN_APPROVAL_REQUIRED"})
        item = self.listed()
        self.assertEqual("NEEDS_OPERATOR_ACTION", item["state"])
        self.assertIn("task approve", item["next_action"])
        self.assertNotIn("approval", json.loads(self.invoke("json", "task", "show", "T1")))
        self.assertIn("task approve", self.invoke("plain", "task", "show", "T1"))

    def test_task_show_names_the_branch_the_commit_the_checkout_and_the_commands(self) -> None:
        evidence = self.prepare()
        before = self.invoke("plain", "task", "show", "T1")
        self.assertIn("waiting for your decision", before)
        self.approve()
        text = self.invoke("plain", "task", "show", "T1")
        for expected in ("A person approved this change", "Approved: by", "SHADOW mode: the approval is recorded and nothing was merged",
                         "Where the change is: branch forge/T1", f"commit {evidence['sha'][:12]}", f"Repository checkout: {self.repo}",
                         f"git -C {self.repo} log -p main..forge/T1", f"git -C {self.repo} merge --ff-only forge/T1", "your own action"):
            self.assertIn(expected, text)
        self.assertNotIn("task approve", text)
        self.assertNotIn("waiting for your decision", text)
        self.assertNotIn("the private reason", text)   # who and when, never the reason
        shown = json.loads(self.invoke("json", "task", "show", "T1"))["approval"]
        self.assertEqual("forge/T1", shown["branch"])
        self.assertEqual(evidence["sha"], shown["commit"])
        self.assertNotIn("reason", json.dumps(shown))

    def test_task_show_without_a_registered_checkout_names_the_controller_worktree(self) -> None:
        self.prepare()
        self.approve()
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("UPDATE repositories SET local_checkout='' WHERE repository_id='example/forgecommand'")
        raw.commit()
        text = self.invoke("plain", "task", "show", "T1")
        self.assertIn("branch forge/T1", text)
        self.assertIn("controller's worktree", text)
        self.assertIn(str(self.repo), text)   # the worktrees row path
        self.assertNotIn("merge --ff-only", text)
        self.assertNotIn("task approve", text)

    def test_the_dashboard_lists_a_settled_task_as_healthy_with_the_same_words(self) -> None:
        from forgecommand.queries import QueryService
        self.prepare()
        service = QueryService(self.controller.settings.database)

        def entry() -> dict:
            return next(row for row in service.project("dashboard")["data"]["needs_attention"] if row["task_id"] == "T1")

        self.assertEqual("NEEDS_OPERATOR_ACTION", entry()["operator_state"])
        self.assertNotIn("approval_recorded", entry())
        self.approve()
        settled = entry()   # still listed: the attention predicate is unchanged, so the JSON stays additive
        self.assertEqual("HEALTHY", settled["operator_state"])
        self.assertTrue(settled["approval_recorded"])
        self.assertEqual("forgecommand task show T1", settled["next_action"])
        self.assertIn("A person approved this change", settled["operator_reason"])
        self.assertNotIn("task approve", json.dumps(settled))

    def test_tasks_and_blockers_do_not_count_a_settled_task_as_waiting_for_a_decision(self) -> None:
        self.prepare()
        for command in ("tasks", "blockers"):
            self.assertIn("1 task is waiting for your decision", self.invoke("plain", command), command)
            self.assertNotIn("approved in SHADOW", self.invoke("plain", command), command)
        self.approve()
        for command in ("tasks", "blockers"):
            text = self.invoke("plain", command)
            self.assertNotIn("waiting for your decision", text, command)
            self.assertIn("- T1: approved, not merged (SHADOW mode)", text, command)
            self.assertIn("1 approved in SHADOW mode (on their branches; nothing was merged; `forgecommand task show T1` says where)", text, command)
            rows = json.loads(self.invoke("json", command))
            self.assertTrue(next(row for row in rows if row["task_id"] == "T1")["approval_recorded"], command)   # additive field
            self.assertTrue(all("approval_recorded" not in row for row in rows if row["task_id"] != "T1"), command)
        with self.db.transaction() as connection:   # a new entry into the decision state needs a person again
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="re-entered", controller_version="t", policy_version="t",
                          task_id="T1", details={"from": "REWORK", "to": "HUMAN_APPROVAL_REQUIRED"})
        text = self.invoke("plain", "tasks")
        self.assertIn("1 task is waiting for your decision", text)
        self.assertNotIn("(approved)", text)

    def test_the_task_counts_read_an_approved_task_as_approved_not_merged(self) -> None:
        def count_line(text: str) -> str:
            return next(line for line in text.splitlines() if line.startswith("Tasks:"))

        self.prepare()
        self.assertIn("human approval required", count_line(self.invoke("plain", "status")))
        self.assertIn("human approval required", count_line(self.invoke("plain", "tasks")))
        stored = json.loads(self.invoke("json", "status"))["tasks"]
        self.approve()
        words = "approved, not merged (SHADOW mode)"
        status_line = count_line(self.invoke("plain", "status"))
        self.assertIn(f"1 {words}", status_line)
        self.assertNotIn("human approval required", status_line)
        tasks_text = self.invoke("plain", "tasks")
        self.assertIn(f"1 {words}", count_line(tasks_text))
        self.assertNotIn("human approval required", tasks_text)
        self.assertIn(f"- T1: {words}", tasks_text)
        status_json = json.loads(self.invoke("json", "status"))
        self.assertEqual(stored, status_json["tasks"])   # the stored states stay as they were
        self.assertEqual(1, status_json["tasks_effective"]["APPROVED_NOT_MERGED"])
        self.assertEqual(stored["HUMAN_APPROVAL_REQUIRED"] - 1, status_json["tasks_effective"].get("HUMAN_APPROVAL_REQUIRED", 0))
        self.assertEqual(sum(stored.values()), sum(status_json["tasks_effective"].values()))

    def test_the_work_page_and_status_json_share_one_effective_count(self) -> None:
        from forgecommand.operator_state import effective_task_counts
        self.prepare()
        self.approve()
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            stored = {r["state"]: r["count"] for r in connection.execute("SELECT state,COUNT(*) count FROM tasks GROUP BY state")}
            effective = effective_task_counts(connection, stored)
        self.assertEqual(effective, json.loads(self.invoke("json", "status"))["tasks_effective"])
        self.assertEqual(1, effective["APPROVED_NOT_MERGED"])

    def test_outside_a_recorded_approval_nothing_changes(self) -> None:
        self.assertEqual("NEEDS_OPERATOR_ACTION", ops.classify_task("T1", "HUMAN_APPROVAL_REQUIRED")["state"])
        self.assertEqual("NEEDS_OPERATOR_ACTION", ops.classify_task("T1", "PUBLICATION_REVIEW_REQUIRED")["state"])
        self.assertIn("task approve", ops.classify_task("T1", "HUMAN_APPROVAL_REQUIRED", approval_recorded=False)["next_action"])
        # the fact only settles the two decision states: any other state ignores it
        self.assertEqual("FAILED", ops.classify_task("T1", "FAILED", approval_recorded=True)["state"])
        self.prepare()
        self.ready_for_review("T2", state="READY_FOR_INTEGRATION")
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            facts = ops.facts_from_connection(connection)
        self.assertNotIn("approval_recorded", next(t for t in facts["tasks"] if t["task_id"] == "T2"))
        self.assertEqual(False, next(t for t in facts["tasks"] if t["task_id"] == "T1")["approval_recorded"])
        self.assertNotIn("approval", json.loads(self.invoke("json", "task", "show", "T2")))

    def test_attention_and_status_use_the_same_rule(self) -> None:
        self.prepare()
        self.approve()
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            self.assertTrue(attention._approval_recorded(connection, "T1"))
            self.assertTrue(ops.approval_recorded(connection, "T1"))
            self.assertEqual(0, attention.count_items(connection, self.controller.settings))


class SettledObjectiveTests(AttentionWorld):
    """The follow-up of F-086: an objective whose step a person approved in SHADOW mode is settled too, in every view that shows its status."""

    invoke, prepare, approve = SettledApprovalTests.invoke, SettledApprovalTests.prepare, SettledApprovalTests.approve   # the same SHADOW fixture, without rerunning its tests

    def objective(self, *task_ids: str, plan_id: str = "plan-1") -> str:
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("INSERT INTO objective_plans(plan_id,schema_version,brief_id,brief_digest,repository_id,context_id,context_digest,planner_identity,status,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)", (plan_id, "1.0", "brief-1", "d" * 64, "example/forgecommand", "ctx", "c" * 64, "planner", "ACTIVE", "2026-10-07T00:00:00+00:00"))
        for position, task_id in enumerate(task_ids):
            raw.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status,task_type,title,read_scope_json,required_inputs_json,outputs_json) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (plan_id, f"n{position}", task_id, position, "[]", "{}", "READY", "implementation", f"step {task_id}", "[]", "[]", "[]"))
        raw.commit()
        return plan_id

    def summary(self, plan_id: str = "plan-1") -> dict:
        return self.controller.objective_summary(plan_id)

    def test_an_objective_waiting_for_a_decision_still_says_so_until_the_approval_is_recorded_then_it_is_settled(self) -> None:
        self.prepare()
        plan_id = self.objective("T1")
        waiting = self.summary(plan_id)
        self.assertEqual(("APPROVAL_REQUIRED", "ACTIVE"), (waiting["status"], waiting["stored_status"]))
        self.assertNotIn("approved_tasks", waiting)
        self.assertNotIn("approval_recorded", waiting["tasks"][0])
        self.approve()
        settled = self.summary(plan_id)
        self.assertEqual(("APPROVED_NOT_MERGED", "ACTIVE"), (settled["status"], settled["stored_status"]), "the stored value is unchanged; the effective one is settled")
        self.assertEqual(["T1"], settled["approved_tasks"])
        self.assertTrue(settled["tasks"][0]["approval_recorded"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", settled["tasks"][0]["task_state"], "SHADOW: the step stays in its decision state, nothing is merged")

    def test_a_new_entry_into_the_decision_state_makes_the_objective_wait_for_a_person_again(self) -> None:
        self.prepare()
        plan_id = self.objective("T1")
        self.approve()
        self.assertEqual("APPROVED_NOT_MERGED", self.summary(plan_id)["status"])
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="re-entered", controller_version="t", policy_version="t",
                          task_id="T1", details={"from": "REWORK", "to": "HUMAN_APPROVAL_REQUIRED"})
        self.assertEqual("APPROVAL_REQUIRED", self.summary(plan_id)["status"])

    def test_one_approved_and_one_unapproved_step_still_wait_for_a_person(self) -> None:
        self.prepare("T1")
        self.ready_for_review("T2", state="HUMAN_APPROVAL_REQUIRED")
        plan_id = self.objective("T1", "T2")
        self.approve("T1")
        mixed = self.summary(plan_id)
        self.assertEqual("APPROVAL_REQUIRED", mixed["status"])
        self.assertEqual(["T1"], mixed["approved_tasks"])

    def test_a_step_that_is_not_settled_keeps_the_objective_on_its_stored_status(self) -> None:
        self.prepare("T1")
        self.ready_for_review("T2", state="READY")
        plan_id = self.objective("T1", "T2")
        self.approve("T1")
        self.assertEqual("ACTIVE", self.summary(plan_id)["status"], "a step still to run: the objective is not settled")

    def test_a_failed_step_still_wins_over_an_approved_one(self) -> None:
        self.prepare("T1")
        self.ready_for_review("T3", state="FAILED")
        plan_id = self.objective("T1", "T3")
        self.approve("T1")
        self.assertEqual("TERMINAL_WITH_FAILURE", self.summary(plan_id)["status"])

    def test_the_status_function_keeps_every_other_rule(self) -> None:
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            def rule(stored, *states):
                return ops.objective_effective_status(stored, [(f"X{index}", state) for index, state in enumerate(states)], connection)[0]
            self.assertEqual("COMPLETE_LOCALLY", rule("ACTIVE", "READY_FOR_MANUAL_PUBLICATION", "READY_FOR_MANUAL_PUBLICATION"))
            self.assertEqual("ACCEPTED", rule("ACTIVE", "ACCEPTED", "ACCEPTED"))
            self.assertEqual("APPROVAL_REQUIRED", rule("ACTIVE", "ACCEPTED", "PUBLICATION_REVIEW_REQUIRED"))
            self.assertEqual("TERMINAL_WITH_FAILURE", rule("ACTIVE", "ACCEPTED", "CANCELED"))
            self.assertEqual("ACTIVE", rule("ACTIVE", "RUNNING", "QUEUED"))
            self.assertEqual("ACTIVE", rule("ACTIVE"))
            self.assertIn(ops.APPROVED_NOT_MERGED, ops.OBJECTIVE_TERMINAL_STATUSES)

    def test_the_objective_commands_and_the_read_only_api_show_the_settled_status(self) -> None:
        from forgecommand.queries import QueryService
        self.prepare()
        plan_id = self.objective("T1")
        service = QueryService(self.controller.settings.database, settings_provider=lambda: self.controller.settings)
        self.assertEqual("APPROVAL_REQUIRED", service.project("objective", identifier=plan_id)["data"]["effective_status"])
        self.assertEqual("APPROVAL_REQUIRED", next(row for row in service.project("objectives")["data"] if row["plan_id"] == plan_id)["effective_status"])
        self.approve()
        shown = service.project("objective", identifier=plan_id)["data"]
        self.assertEqual(("ACTIVE", "APPROVED_NOT_MERGED", ["T1"]), (shown["status"], shown["effective_status"], shown["approved_tasks"]))
        listed = next(row for row in service.project("objectives")["data"] if row["plan_id"] == plan_id)
        self.assertEqual(("ACTIVE", "APPROVED_NOT_MERGED"), (listed["status"], listed["effective_status"]))
        cli_show = json.loads(self.invoke("json", "objective", "show", plan_id))
        self.assertEqual(("APPROVED_NOT_MERGED", ["T1"]), (cli_show["status"], cli_show["approved_tasks"]))
        cli_list = json.loads(self.invoke("json", "objective", "list"))
        self.assertEqual("APPROVED_NOT_MERGED", next(row for row in cli_list if row["plan_id"] == plan_id)["status"])
        plain = self.invoke("plain", "objective", "show", plan_id)
        self.assertIn("approved by a person; nothing was merged", plain)
        self.assertIn("forgecommand task show T1", plain)


if __name__ == "__main__":
    unittest.main()
