"""Stage 17b.3b repair cycle, areas 2 and 3: the set decision, its recovery and its authority.

B4: a set can be approved again after a member was planned again or a step was replaced (the decision is recorded once for each exact state).
B5: a step run on a change that was sent back or replaced never lets the set be approved.
S6: a member that left the group, or was unregistered, blocks the set and the approval.
S9, S10, S11: one answer for an unknown and an unshared set; the words name commands that exist and the real ids.
S17, S18, S19: replaced steps do not start, a repeated confirm makes one result, a replaced step waiting for a decision is cancelled.
"""
from __future__ import annotations

import json
import unittest
from typing import Any
from unittest.mock import patch

from forgecommand import change_sets
from forgecommand.errors import ConductorError, PlanDefect
from tests import fast_fixtures
from tests.account_world import SECOND
from tests.group_world import GROUP, MEMBERS, GroupWorld, node
from tests.intent_world import REPOSITORY


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RepairWorld(GroupWorld):
    def set_view(self, device: str, set_id: str) -> dict[str, Any]:
        status, body = self.read(device, f"/api/v1/change-sets/{set_id}")
        self.assertEqual(200, status, body)
        return body["set"]

    def decide(self, device: str, intent: str, set_id: str, params: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        view = self.service.requests.change_sets().show(set_id)
        return self.attempt(device, intent, set_id, {"set_digest": view["set_digest"], **(params or {})})

    def ready_set(self) -> dict:
        made = self.confirmed_set()
        for task in made["tasks"]:
            self.waiting_for_decision(task["task_id"])
        return made

    def derived(self, set_id: str) -> dict[str, Any]:
        with self.db.transaction(immediate=False) as connection:
            return change_sets.derive(connection, set_id)

    def derived_with_controller(self, set_id: str) -> dict[str, Any]:
        with self.db.transaction(immediate=False) as connection:
            return change_sets.derive(connection, set_id, controller=self.controller)

    def approve(self, set_id: str) -> None:
        status, body = self.decide("dana-phone", "changeset.approve", set_id)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def stop(self, task_id: str) -> None:
        """The step stopped because its plan asks for something the sandbox refuses (what makes only a corrected plan help)."""
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='STALLED' WHERE task_id=?", (task_id,))
            repository = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()[0]
            self.db.audit(connection, actor="controller", event_type="PLAN_DEFECT_FOUND", reason="the plan asks for something the sandbox refuses", controller_version="v", policy_version="p",
                          task_id=task_id, repository_id=repository, details={"kind": "check", "command": "make test", "detail": "x"})

    def replan(self, task_id: str, directions: str = "Use `python3 -m py_compile` as the check.") -> dict[str, Any]:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.attempt("bob-phone", "task.retry_with_directions", task_id, {"directions": directions})
            self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
            plan = self.plan(body["result"]["plan_id"], self.people["dana-phone"])
            self.assertEqual("READY", plan["status"], plan)
            return self.confirm_group("dana-phone", {"plan": plan})


class SecondApprovalTests(RepairWorld):
    def test_b4_a_set_whose_step_was_replaced_after_an_approval_can_be_approved_again(self) -> None:
        made = self.ready_set()
        set_id = made["set_id"]
        self.approve(set_id)
        self.assertEqual("APPROVED", self.derived(set_id)["state"])
        self.waiting_for_decision(made["tasks"][0]["task_id"], attempt=2)         # a step finished again: a new state of the set
        self.assertEqual("READY", self.derived(set_id)["state"], "the earlier approval was of a different state")
        self.approve(set_id)
        decisions = [(row["round"], row["decision"]) for row in self.db.query("SELECT round,decision FROM change_set_decisions WHERE set_id=? ORDER BY decision_id", (set_id,))]
        self.assertEqual([(1, "APPROVED"), (1, "APPROVED")], decisions)
        self.assertEqual("APPROVED", self.derived(set_id)["state"])

    def test_b4_a_member_planned_again_after_an_approval_is_approved_again_with_its_own_decision(self) -> None:
        made = self.ready_set()
        set_id = made["set_id"]
        self.approve(set_id)
        second = next(task for task in made["tasks"] if task["repository_id"] == REPOSITORY)
        self.stop(second["task_id"])
        confirmed = self.replan(second["task_id"])
        self.assertEqual(2, confirmed["version"])
        self.assertEqual("COLLECTING", self.derived(set_id)["state"], "the new plan's step has not been decided")
        fresh = next(task for task in self.tasks_of(set_id) if task["repository_id"] == REPOSITORY and task["version"] == 2)
        self.waiting_for_decision(fresh["task_id"])
        view = self.derived(set_id)
        self.assertEqual("READY", view["state"], "the earlier approval does not cover the new step")
        self.approve(set_id)
        self.assertEqual(2, len(self.audit("CHANGE_SET_APPROVED")))
        self.assertEqual("APPROVED", self.derived(set_id)["state"])

    def test_b4_steps_passing_through_integration_states_after_a_replan_do_not_show_as_approved(self) -> None:
        made = self.ready_set()
        set_id = made["set_id"]
        self.approve(set_id)
        second = next(task for task in made["tasks"] if task["repository_id"] == REPOSITORY)
        self.stop(second["task_id"])
        self.replan(second["task_id"])
        fresh = next(task for task in self.tasks_of(set_id) if task["repository_id"] == REPOSITORY and task["version"] == 2)
        self.set_state(fresh["task_id"], "AUTOMATED_REVIEW")                        # a moved-on state without an approval of this attempt
        self.assertNotEqual("APPROVED", self.derived(set_id)["state"])
        status, body = self.decide("dana-phone", "changeset.approve", set_id)
        self.assertEqual("FAILED", body["outcome"], "nothing is recorded as already approved when it was not")


class StaleDependentTests(RepairWorld):
    def two_steps_in_one_repository(self) -> dict:
        self.planned[REPOSITORY] = [node("first", "Update the data model", "Rename the shared field"),
                                    node("second", "Update the callers", "Use the new field name", after=["first"])]
        return self.confirmed_set()

    def test_b5_a_step_run_on_a_change_that_was_sent_back_does_not_let_the_set_be_approved(self) -> None:
        made = self.two_steps_in_one_repository()
        by_node = {task["node_id"]: task for task in made["tasks"] if task["repository_id"] == REPOSITORY}
        other = next(task for task in made["tasks"] if task["repository_id"] == SECOND)
        first, dependent = by_node["first"], by_node["second"]
        old = self.waiting_for_decision(first["task_id"])
        self.set_state(other["task_id"], "FAILED")
        # the dependent starts on the reviewed change of the first step
        self.set_state(dependent["task_id"], "READY")
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            packet = self.controller.create_attempt(dependent["task_id"])
        self.assertEqual(old, packet["base_sha"])
        self.set_state(dependent["task_id"], "RUNNING")
        # a person rejects the set while the dependent is still running: the first step goes back
        status, body = self.decide("fay-phone", "changeset.reject", made["set_id"], {"directions": "Keep the old name as an alias."})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("QUEUED", self.state_of(first["task_id"]))
        # the first step is redone (a new candidate) while the dependent finishes on the old one
        self.set_state(first["task_id"], "RUNNING")
        self.waiting_for_decision(first["task_id"], attempt=2)
        self.waiting_for_decision(other["task_id"], attempt=2)
        self.set_state(dependent["task_id"], "HUMAN_APPROVAL_REQUIRED")
        view = self.derived(made["set_id"])
        self.assertNotEqual("READY", view["state"], "the dependent carries the change that was sent back")
        self.assertEqual([dependent["task_id"]], [step["task_id"] for step in view["stale_steps"]])
        shown = self.service.requests.change_sets().show(made["set_id"])
        self.assertIn("sent back or replaced", shown["words"])
        status, body = self.decide("dana-phone", "changeset.approve", made["set_id"])
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("sent back or replaced", body["error"]["message"])
        self.assertEqual([], self.audit("TASK_APPROVED"))
        status, body = self.decide("fay-phone", "changeset.reject", made["set_id"], {"directions": "Redo the callers on the new change."})   # the way out: send the stale step back too
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertIn(dependent["task_id"], body["result"]["sent_back"])

    def test_b5_a_step_built_on_a_change_that_still_stands_is_not_stale(self) -> None:
        made = self.two_steps_in_one_repository()
        by_node = {task["node_id"]: task for task in made["tasks"] if task["repository_id"] == REPOSITORY}
        other = next(task for task in made["tasks"] if task["repository_id"] == SECOND)
        self.waiting_for_decision(by_node["first"]["task_id"])
        self.set_state(by_node["second"]["task_id"], "READY")
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.controller.create_attempt(by_node["second"]["task_id"])
        self.waiting_for_decision(by_node["second"]["task_id"], attempt=2, built_from=self.db.query("SELECT base_sha FROM attempts WHERE task_id=?", (by_node["second"]["task_id"],))[0][0])
        self.waiting_for_decision(other["task_id"])
        view = self.derived(made["set_id"])
        self.assertEqual([], view["stale_steps"])


class MembershipTests(RepairWorld):
    def test_s6_a_member_taken_out_of_the_group_blocks_the_set_and_the_approval(self) -> None:
        made = self.ready_set()
        self.groups.set_members(GROUP, [SECOND], add=False, actor="test")
        view = self.derived(made["set_id"])
        self.assertEqual("BLOCKED", view["state"])
        self.assertIn("no longer part of the group", view["blocked_steps"][0]["lost"])
        shown = self.service.requests.change_sets().show(made["set_id"])
        self.assertIn("no longer part of the group", shown["words"])
        status, body = self.decide("dana-phone", "changeset.approve", made["set_id"])
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual([], self.audit("TASK_APPROVED"))

    def test_s6_a_repository_unregistered_later_blocks_the_set(self) -> None:
        made = self.ready_set()
        removed = self.controller.registry.repositories.pop(SECOND)             # the registry no longer knows the repository
        try:
            view = self.derived_with_controller(made["set_id"])
        finally:
            self.controller.registry.repositories[SECOND] = removed
        self.assertEqual("BLOCKED", view["state"])
        self.assertIn("no longer registered", view["blocked_steps"][0]["lost"])

    def test_s6_a_group_deleted_and_made_again_is_a_different_group(self) -> None:
        made = self.ready_set()
        self.groups.delete(GROUP, actor="test")
        self.groups.create(GROUP, "Example group again", actor="test")
        self.groups.set_members(GROUP, MEMBERS, add=True, actor="test")
        self.assertEqual("BLOCKED", self.derived(made["set_id"])["state"])


class ReadingTests(RepairWorld):
    def new_person(self, name: str, device: str) -> None:
        self.accounts.create(name, "operator", actor="test")
        self.people[device], _ = self.token_principal(device, "human", *__import__("tests.test_dashboard_actions", fromlist=["ACTION_SCOPES"]).ACTION_SCOPES)
        self.accounts.attach(device, name, actor="test")

    def test_s9_an_unknown_set_and_one_that_is_not_shared_read_the_same(self) -> None:
        made = self.ready_set()
        self.new_person("Gus", "gus-phone")
        status_known, body_known = self.read("gus-phone", f"/api/v1/change-sets/{made['set_id']}")
        status_unknown, body_unknown = self.read("gus-phone", "/api/v1/change-sets/set-0000000000000000")
        self.assertEqual(status_known, status_unknown, (body_known, body_unknown))
        self.assertEqual(body_known.get("message") or body_known, body_unknown.get("message") or body_unknown)

    def test_s8_the_precondition_of_a_set_decision_is_given_only_to_a_reader_of_every_repository(self) -> None:
        made = self.ready_set()
        self.new_person("Gus", "gus-phone")
        path = "/api/v1/intents/precondition?type=changeset.approve&target="
        status_known, body_known = self.read("gus-phone", path + made["set_id"])
        status_unknown, body_unknown = self.read("gus-phone", path + "set-0000000000000000")
        self.assertEqual((403, 403), (status_known, status_unknown), (body_known, body_unknown))
        self.assertEqual(body_known.get("message"), body_unknown.get("message"), "a set that does not exist reads the same as one that is not shared")
        self.assertNotIn(made["set_id"], json.dumps(body_known))
        self.assertNotIn("set_digest", json.dumps(body_known))
        status, body = self.read("dana-phone", path + made["set_id"])
        self.assertEqual(200, status, body)

    def test_s9_a_decision_by_someone_without_a_share_reads_the_same_for_unknown_and_unshared_sets(self) -> None:
        made = self.ready_set()
        self.new_person("Gus", "gus-phone")
        shared = self.blind(self.people["gus-phone"], "changeset.approve", made["set_id"], {"set_digest": "a" * 64})
        unknown = self.blind(self.people["gus-phone"], "changeset.approve", "set-0000000000000000", {"set_digest": "a" * 64})
        self.assertEqual(shared[0], unknown[0])
        self.assertEqual(shared[1].get("message"), unknown[1].get("message"))

    def test_s10_s11_the_words_name_commands_that_exist_and_the_real_ids(self) -> None:
        made = self.confirmed_set()
        first, second = made["tasks"]
        self.waiting_for_decision(second["task_id"])
        self.set_state(first["task_id"], "STALLED")
        shown = self.service.requests.change_sets().show(made["set_id"])
        self.assertIn(f"forgecommand task show {first['task_id']}", shown["words"])
        self.assertIn(f"forgecommand task retry-with-directions {first['task_id']}", shown["words"])
        self.assertIn(f"forgecommand changeset reject {made['set_id']}", shown["words"])
        status, body = self.decide("dana-phone", "changeset.approve", made["set_id"])
        self.assertIn(f"forgecommand task show {first['task_id']}", body["error"]["message"])
        with self.assertRaises(ConductorError) as caught:
            self.service.requests.change_sets().resolve("rq-doesnotexist00")
        self.assertNotIn("request list", str(caught.exception))
        self.assertIn("forgecommand attention", str(caught.exception))
        old = shown["set_digest"]
        self.waiting_for_decision(second["task_id"], attempt=2)
        status, body = self.attempt("dana-phone", "changeset.approve", made["set_id"], {"set_digest": old})
        self.assertIn(f"forgecommand changeset show {made['set_id']}", body["error"]["message"])

    def test_a_set_with_no_step_is_blocked_and_says_so(self) -> None:
        made = self.ready_set()
        with self.db.transaction() as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("DELETE FROM plan_nodes WHERE plan_id IN (SELECT objective_plan_id FROM work_set_members WHERE set_id=?)", (made["set_id"],))
        view = self.derived(made["set_id"])
        self.assertEqual("BLOCKED", view["state"])
        self.assertIn("no step to decide", change_sets.words_for(view, "SHADOW"))


class RecordedBaseTests(RepairWorld):
    def test_the_base_recorded_for_each_member_is_the_one_the_plan_was_made_against(self) -> None:
        made = self.confirmed_set()
        snapshot = {item["repository_id"]: item["base_sha"] for item in json.loads(self.db.query("SELECT members_json FROM work_sets WHERE set_id=?", (made["set_id"],))[0][0])}
        recorded = {row["repository_id"]: row["base_sha"] for row in self.db.query("SELECT repository_id,base_sha FROM work_set_members WHERE set_id=?", (made["set_id"],))}
        self.assertEqual({repository: snapshot[repository] for repository in recorded}, recorded)

    def test_a_repository_that_moved_on_before_the_plan_was_confirmed_is_not_confirmed_with_a_different_base(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
            checkout = self.controller.registry.get(SECOND).local_checkout
            (checkout / "moved.md").write_text("the repository moved on\n")
            self.git_in(SECOND, "add", "moved.md")
            self.git_in(SECOND, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "moved on")
            status, _h, body = self.act("work.confirm", asked["plan"]["plan_id"], {"plan_digest": asked["plan"]["plan_digest"]}, self.people["dana-phone"])
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("changed since", body["error"]["message"])
        self.assertEqual([], self.db.query("SELECT * FROM work_sets"))


class ReviewedDependencyTests(RepairWorld):
    def two_steps(self) -> tuple[dict, dict]:
        self.planned[REPOSITORY] = [node("first", "Update the data model", "Rename the shared field"),
                                    node("second", "Update the callers", "Use the new field name", after=["first"])]
        made = self.confirmed_set()
        by_node = {task["node_id"]: task for task in made["tasks"] if task["repository_id"] == REPOSITORY}
        return by_node["first"], by_node["second"]

    def test_s16_a_step_counts_as_reviewed_only_when_the_controllers_own_integration_passed_for_that_commit(self) -> None:
        from forgecommand import dependency_state
        first, second = self.two_steps()
        self.waiting_for_decision(first["task_id"], simulated=False)                 # at its decision by another road (no integration passed)
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual([first["task_id"]], [item.task_id for item in dependency_state.unmet(connection, second["task_id"], shadow=False)])
        self.set_state(first["task_id"], "RUNNING")
        self.waiting_for_decision(first["task_id"], attempt=2, simulated=True)
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual([], dependency_state.unmet(connection, second["task_id"], shadow=False))
            self.assertEqual("reviewed", dependency_state.resolve(connection, second["task_id"], shadow=False)[0].kind)

    def test_the_attempt_limit_of_a_step_is_the_one_its_repositorys_policy_gives(self) -> None:
        from types import SimpleNamespace
        made = self.confirmed_set()
        stub = SimpleNamespace(_compose_repository_policy=lambda connection, repository: SimpleNamespace(limit=lambda name, stored: 1))
        with self.db.transaction(immediate=False) as connection:
            steps = change_sets.steps_of(connection, made["set_id"], limit_of=change_sets.attempt_limit_reader(stub))
            stored = change_sets.steps_of(connection, made["set_id"])
        self.assertEqual({1}, {step["attempts_allowed"] for step in steps})
        self.assertNotEqual({1}, {step["attempts_allowed"] for step in stored})


class ReplacedStepTests(RepairWorld):
    def test_s17_a_step_of_a_replaced_plan_never_starts(self) -> None:
        made = self.confirmed_set()
        second = next(task for task in made["tasks"] if task["repository_id"] == REPOSITORY)
        self.stop(second["task_id"])
        self.replan(second["task_id"])
        self.set_state(second["task_id"], "READY")                                  # (even if something put the replaced step back to ready)
        self.controller.__dict__.pop("dispatch_task", None)                          # (the page tests stand in for it; this one needs the real thing)
        self.controller.herdr.health = lambda: {"healthy": True}
        with patch("forgecommand.controller.endpoint_healthy", return_value=True), self.assertRaises(PlanDefect) as caught:
            self.controller.dispatch_task(second["task_id"])
        self.assertIn("replaced by a corrected plan", str(caught.exception))

    def test_s19_a_replaced_step_that_waits_for_a_decision_is_cancelled_and_does_not_linger(self) -> None:
        self.planned[REPOSITORY] = [node("first", "Update the data model", "Rename the shared field", scope="docs/model/**"),
                                    node("second", "Update the callers", "Use the new field name", scope="docs/callers/**")]
        made = self.confirmed_set()
        by_node = {task["node_id"]: task for task in made["tasks"] if task["repository_id"] == REPOSITORY}
        self.stop(by_node["second"]["task_id"])                                      # this one stopped, so the member is planned again
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.attempt("bob-phone", "task.retry_with_directions", by_node["second"]["task_id"], {"directions": "Use `python3 -m py_compile` as the check."})
            self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
            plan = self.plan(body["result"]["plan_id"], self.people["dana-phone"])
            self.waiting_for_decision(by_node["first"]["task_id"])                   # meanwhile the other step of the old plan reaches its decision
            self.confirm_group("dana-phone", {"plan": plan})
        self.assertIn(self.state_of(by_node["first"]["task_id"]), {"CANCELED", "CANCEL_REQUESTED"}, "the replaced step does not stay for ever at a decision nobody can make")
        self.assertTrue([row for row in self.audit("TASK_STATE_CHANGED") if row["task_id"] == by_node["first"]["task_id"]])
        view = self.derived(made["set_id"])
        self.assertNotIn(by_node["first"]["task_id"], [step["task_id"] for step in view["steps"]], "and the set lists only the plan in force")

    def test_s18_a_repeated_confirm_of_a_group_plan_returns_the_set_it_made_even_when_both_passed_the_first_look(self) -> None:
        made = self.confirmed_set()
        plan = next(item for item in self.service.work_plans.list() if item["request_id"] == made["request_id"])
        prepared = self.service.work_plans._rebuild_group(plan["plan_id"], self.service.work_plans._load(plan["plan_id"]))
        run_service = self.service.work_plans._run_service_provider()
        real = self.controller.db.query

        def blind(sql, *args, **kwargs):      # the other confirm had not yet written its set when this one looked
            return [] if "FROM work_sets WHERE request_id" in sql else real(sql, *args, **kwargs)
        with patch.object(self.controller.db, "query", side_effect=blind):
            replay = run_service.commit_group(prepared, request_id=made["request_id"], created_by="bob-phone", actor="bob-phone")
        self.assertTrue(replay["replayed"], replay)
        self.assertEqual(made["set_id"], replay["set_id"])
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM work_sets")))
        self.assertEqual((6, 2, 2), self.counts(), "nothing was written twice")

    def test_s18_a_repeated_confirm_of_a_member_plan_makes_one_version(self) -> None:
        made = self.confirmed_set()
        second = next(task for task in made["tasks"] if task["repository_id"] == REPOSITORY)
        self.stop(second["task_id"])
        confirmed = self.replan(second["task_id"])
        versions = self.db.query("SELECT COUNT(*) FROM work_set_members WHERE set_id=? AND repository_id=?", (made["set_id"], REPOSITORY))[0][0]
        self.assertEqual(2, versions)
        record = next(item for item in self.service.work_plans.list() if item["request_id"] == made["request_id"] and item["plan_id"] == confirmed["plan_id"])
        prepared = self.service.work_plans._rebuild(confirmed["plan_id"], self.service.work_plans._load(record["plan_id"]))
        run_service = self.service.work_plans._run_service_provider()
        again = run_service.commit_member_replan(prepared, set_id=made["set_id"], repository_id=REPOSITORY, request_id=made["request_id"], created_by="bob-phone", actor="bob-phone")
        self.assertTrue(again.get("replayed"), again)
        self.assertEqual(2, again["version"])
        self.assertEqual(2, self.db.query("SELECT COUNT(*) FROM work_set_members WHERE set_id=? AND repository_id=?", (made["set_id"], REPOSITORY))[0][0], "still two versions")


if __name__ == "__main__":
    unittest.main()
