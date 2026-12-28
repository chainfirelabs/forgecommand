"""Stage 17b.3b (D-041, D-042): work across a group's repositories, planned by one call that sees every member, persisted as one set, decided once for the whole set.

Everything goes over HTTP with tokens as the dashboard sends it, against a throwaway controller root, real Git repositories and fake planners/workers.  Nothing here names a real model,
tool or host: ``example-group``, ``acme/second``, ``acme/third``.
"""
from __future__ import annotations

import dataclasses
import json
import os
import unittest
from unittest.mock import patch

from forgecommand.change_sets import ChangeSets
from types import SimpleNamespace

from forgecommand import stopped_work, task_holds, work_plans
from forgecommand.approval_advice_service import ApprovalAdviceService
from forgecommand.cloud_access import CloudAccess
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.errors import ConductorError, PlanDefect
from forgecommand.run import RunService, group_intent_digests
from forgecommand.structured_agents import Clarification, StructuredAgentUnavailable

from forgecommand.group_planning import is_group_request
from tests import fast_fixtures, job_world
from tests.document_world import DocumentMixin
from tests.group_world import FOURTH, GROUP, MEMBERS, THIRD, GroupWorld, node
from tests.intent_world import REPOSITORY
from tests.account_world import SECOND
from tests.test_documents import PNG


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PlanningTests(GroupWorld):
    def test_a_policy_configuration_failure_after_group_planning_blocks_the_whole_group(self) -> None:
        from forgecommand.beta_execution_policy import PROFILE_PATH

        def corrupt_policy(_request, answer):
            path = self.controller.settings.root / PROFILE_PATH
            body = json.loads(path.read_text(encoding="utf-8"))
            body["execution_policy"]["profiles"] = None
            path.write_text(json.dumps(body), encoding="utf-8")
            return answer

        self.raw_answer = corrupt_policy
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
        self.assertEqual("BLOCKED", asked["plan"]["status"], asked["plan"])
        self.assertIn("execution policy changed or became unavailable", asked["plan"]["reason"])
        self.assertEqual(1, len(self.group_requests))
        self.assertEqual((4, 0, 0), self.counts())

    def test_an_invalid_member_step_replans_the_whole_group_before_review(self) -> None:
        def first_invalid(_request, answer):
            if len(self.group_requests) == 1:
                member = answer["members"][0]
                member["plan_spec"]["nodes"][0]["task_type"] = "deployment_validation"
            return answer

        self.raw_answer = first_invalid
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
        self.assertEqual("READY", asked["plan"]["status"], asked["plan"])
        self.assertEqual(2, len(self.group_requests))
        feedback = " ".join(self.group_requests[1].context["plan_feedback"])
        self.assertIn("deployment_validation", feedback)
        self.assertIn(SECOND, feedback)
        self.assertEqual((4, 0, 0), self.counts(), "nothing exists until the corrected group plan is confirmed")

    def test_one_planner_call_sees_every_member_and_the_plan_shows_each_members_steps_side_by_side(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
        plan = asked["plan"]
        self.assertEqual("READY", plan["status"], plan)
        self.assertEqual(1, len(self.group_requests), "one planner call for the whole group")
        request = self.group_requests[0]
        self.assertTrue(is_group_request(request))
        self.assertEqual(sorted(MEMBERS), sorted(item["repository_id"] for item in request.context["group"]["members"]))
        self.assertEqual({THIRD}, {item["repository_id"] for item in request.context["group"]["members"]} - {REPOSITORY, SECOND})
        group = plan["view"]["group"]
        self.assertEqual(GROUP, group["group_id"])
        by_repository = {member["repository_id"]: member for member in group["members"]}
        self.assertEqual({REPOSITORY: 1, SECOND: 1, THIRD: 0}, {name: member["task_count"] for name, member in by_repository.items()})
        self.assertFalse(by_repository[THIRD]["has_steps"])
        self.assertEqual(2, plan["view"]["task_count"])
        self.assertEqual({REPOSITORY, SECOND}, {task["repository_id"] for task in plan["view"]["tasks"]})
        self.assertEqual((4, 0, 0), self.counts(), "nothing exists until the plan is confirmed")


class AskingAndAuthorityTests(GroupWorld):
    def submit(self, device: str, **params: object) -> tuple[int, dict]:
        status, _h, body = self.act("work.submit", "work", {"request": "Rename the shared field in both services", "risk": "LOW", **params}, self.people[device])
        return status, body

    def nothing_was_created(self) -> None:
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual([], self.service.requests._all())

    def test_asking_across_a_group_needs_edit_on_every_member_and_says_which_one_is_missing(self) -> None:
        status, body = self.submit("erin-phone", group_id=GROUP, kind="WORK")   # Erin may edit two of the three
        self.assertEqual((403, "forbidden"), (status, body["error"]), body)
        self.assertIn("every repository in it", body["message"])
        self.assertIn(THIRD, body["message"])
        self.assertNotIn(SECOND, body["message"], "only the repositories Erin lacks access on are named")
        self.nothing_was_created()
        status, body = self.submit("carol-phone", group_id=GROUP, kind="WORK")   # a device that belongs to nobody
        self.assertEqual(403, status, body)
        self.assertIn("forgecommand account attach carol-phone --account", body["message"])
        self.nothing_was_created()
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            for device in ("bob-phone", "alice-phone", "root-phone"):
                status, body = self.submit(device, group_id=GROUP, kind="WORK")
                self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), (device, body))

    def test_the_request_form_offers_only_the_groups_the_person_may_ask_across(self) -> None:
        offered = {device: [group["group_id"] for group in self.get("/api/v1/session", self.people[device])[2]["groups"]] for device in ("bob-phone", "erin-phone", "carol-phone", "root-phone")}
        self.assertEqual({"bob-phone": [GROUP], "erin-phone": [], "carol-phone": [], "root-phone": [GROUP]}, offered)
        group = self.get("/api/v1/session", self.people["bob-phone"])[2]["groups"][0]
        self.assertEqual(sorted(MEMBERS), group["members"])
        self.assertEqual("Example group", group["label"])

    def test_the_submission_facts_describe_only_the_groups_the_reader_may_ask_across(self) -> None:
        """A-3: another group's members are never shown, and a change to a group the reader cannot use does not move their digest."""
        def reading(device: str) -> dict:
            status, _headers, body = self.get("/api/v1/intents/precondition?type=work.submit&target=work", self.people[device])
            self.assertEqual(200, status, body)
            return body
        bob, erin = reading("bob-phone"), reading("erin-phone")
        self.assertEqual([GROUP], [group["group_id"] for group in bob["facts"]["groups"]])
        self.assertEqual(sorted(MEMBERS), bob["facts"]["groups"][0]["members"])
        self.assertEqual([], erin["facts"]["groups"])
        self.assertNotIn(MEMBERS[0], json.dumps(erin))
        self.groups.set_members(GROUP, [FOURTH], add=True, actor="test")
        self.assertEqual(erin["precondition_digest"], reading("erin-phone")["precondition_digest"])
        self.assertNotEqual(bob["precondition_digest"], reading("bob-phone")["precondition_digest"])

    def test_group_cloud_choice_rejects_a_membership_change_after_review(self) -> None:
        reviewed = self.get("/api/v1/session", self.people["root-phone"])[2]["groups"][0]
        self.groups.set_members(GROUP, [FOURTH], add=True, actor="test")
        status, body = self.submit("root-phone", group_id=GROUP, kind="WORK", allow_cloud=True,
                                   group_snapshot={"group_id": reviewed["group_id"], "created_event": reviewed["created_event"], "members": reviewed["members"]})
        self.assertEqual(422, status, body)
        self.assertIn("members changed", body["error"]["message"])
        self.assertEqual([], self.service.requests._all())

    def test_only_work_is_planned_across_a_group_and_cloud_is_the_groups_own_action(self) -> None:
        for params, words in (({"kind": "QUESTION"}, "planned as work"), ({"kind": "AUTO"}, "planned as work"), ({"kind": "WORK", "allow_cloud": True}, "Review the group's members before choosing cloud planning")):
            with self.subTest(params):
                status, body = self.submit("bob-phone", group_id=GROUP, **params)
                self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
                self.assertIn(words, body["error"]["message"])
        status, body = self.submit("bob-phone", group_id=GROUP, repository_id=REPOSITORY, kind="WORK")
        self.assertEqual(400, status, body)
        self.assertIn("either params.group_id or params.repository_id", body["message"])
        status, body = self.submit("bob-phone", group_id="Not A Group!", kind="WORK")
        self.assertEqual(400, status, body)
        self.nothing_was_created()

    def test_a_group_with_no_member_or_too_many_is_refused_plainly(self) -> None:
        self.groups.create("empty-group", "Empty", actor="test")
        def words(status, body):
            return body.get("message") or body["error"]["message"]   # (refused at the door for a person, at the controller for an administrator: the words are the same)
        status, body = self.submit("alice-phone", group_id="empty-group", kind="WORK")
        self.assertIn("has no repositories yet", words(status, body))
        status, body = self.submit("alice-phone", group_id="no-such-group", kind="WORK")
        self.assertIn("There is no group called", words(status, body))
        with patch("forgecommand.group_planning.MAX_GROUP_MEMBERS", 2):
            for device in ("alice-phone", "root-phone"):
                status, body = self.submit(device, group_id=GROUP, kind="WORK")
                self.assertIn("has 3 repositories", words(status, body))
                self.assertIn("at most 2", words(status, body))
        self.nothing_was_created()

    def test_confirming_needs_approve_on_every_member_and_the_askers_own_request_does_not_count(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")                       # Bob asked: he holds edit on all three, and it is his own request
            for device in ("bob-phone", "fay-phone"):
                status, body = self.attempt(device, "work.confirm", asked["plan"]["plan_id"], {"plan_digest": asked["plan"]["plan_digest"]})
                self.assertEqual((403, "forbidden"), (status, body["error"]), (device, body))
                self.assertIn("approve access on every one", body["message"])
                self.assertIn("never gives approve access", body["message"])
            self.assertEqual((4, 0, 0), self.counts())
            self.accounts.revoke(THIRD, "Dana", actor="test")          # Dana approves two of the three: not enough, and the plan is not even shown to her
            status, body = self.blind(self.people["dana-phone"], "work.confirm", asked["plan"]["plan_id"], {"plan_digest": asked["plan"]["plan_digest"]})
            self.assertEqual(403, status, body)
            self.assertEqual((4, 0, 0), self.counts())
            self.accounts.grant(THIRD, "Dana", "approve", actor="test")
            status, body = self.attempt("alice-phone", "work.confirm", asked["plan"]["plan_id"], {"plan_digest": asked["plan"]["plan_digest"]})   # Alice owns all three
            self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_a_device_without_a_person_cannot_confirm_or_approve(self) -> None:
        robot_token, _ = self.token_principal("deploy-robot", "automation", "read", "work:submit", "task:review")
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
            status, body = self.blind(robot_token, "work.confirm", asked["plan"]["plan_id"], {"plan_digest": asked["plan"]["plan_digest"]})
            self.assertEqual(403, status, body)
            made = self.confirmed_set()
        for task in made["tasks"]:
            self.waiting_for_decision(task["task_id"])
        view = self.service.requests.change_sets().show(made["set_id"])
        status, body = self.blind(robot_token, "changeset.approve", made["set_id"], {"set_digest": view["set_digest"]})
        self.assertEqual(403, status, body)
        self.assertEqual([], self.db.query("SELECT * FROM change_set_decisions"))

    def test_a_repository_added_to_the_group_later_is_never_part_of_the_set_and_gains_nothing(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
            self.groups.set_members(GROUP, [FOURTH], add=True, actor="test")        # an administrator adds a fourth repository after the work was asked for
            result = self.confirm_group("dana-phone", asked)
        row = self.db.query("SELECT members_json FROM work_sets WHERE set_id=?", (result["set_id"],))[0]
        self.assertEqual(sorted(MEMBERS), [item["repository_id"] for item in json.loads(row["members_json"])])
        self.assertNotIn(FOURTH, {task["repository_id"] for task in self.tasks_of(result["set_id"])})
        self.assertEqual(sorted(MEMBERS), sorted(item["repository_id"] for item in self.group_requests[0].context["group"]["members"]))
        for task in self.tasks_of(result["set_id"]):
            self.waiting_for_decision(task["task_id"])
        self.accounts.create("Hana", "operator", actor="test")                       # approve on the new member only: no say in a set that does not include it
        self.people["hana-phone"], _ = self.token_principal("hana-phone", "human", *__import__("tests.test_dashboard_actions", fromlist=["ACTION_SCOPES"]).ACTION_SCOPES)
        self.accounts.attach("hana-phone", "Hana", actor="test")
        self.accounts.grant(FOURTH, "Hana", "approve", actor="test")
        status, body = self.blind(self.people["hana-phone"], "changeset.approve", result["set_id"], {"set_digest": "a" * 64})
        self.assertEqual(403, status, body)
        status, body = self.decide("dana-phone", "changeset.approve", result["set_id"])     # Dana holds approve on the three it was asked for, and not on the fourth
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)


class ConfirmAndPersistTests(GroupWorld):
    def test_confirming_writes_every_members_objective_the_set_and_the_links_in_one_go(self) -> None:
        made = self.confirmed_set()
        set_id = made["set_id"]
        self.assertRegex(set_id, r"^set-[0-9a-f]{16}$")
        self.assertEqual((6, 2, 2), self.counts(), "two objective plans (one per member that has steps) and their tasks")
        row = self.db.query("SELECT * FROM work_sets WHERE set_id=?", (set_id,))[0]
        self.assertEqual((made["request_id"], GROUP), (row["request_id"], row["group_id"]))
        snapshot = json.loads(row["members_json"])
        self.assertEqual(sorted(MEMBERS), [item["repository_id"] for item in snapshot])
        members = [dict(item) for item in self.db.query("SELECT repository_id,version FROM work_set_members WHERE set_id=? ORDER BY repository_id", (set_id,))]
        self.assertEqual([{"repository_id": SECOND, "version": 1}, {"repository_id": REPOSITORY, "version": 1}], sorted(members, key=lambda item: item["repository_id"] != SECOND))
        self.assertEqual({SECOND, REPOSITORY}, {task["repository_id"] for task in made["tasks"]})
        self.assertTrue(self.db.query("SELECT 1 FROM audit_events WHERE event_type='WORK_SET_CREATED'"))
        view = self.get(f"/api/v1/requests/{made['request_id']}", self.people["bob-phone"])[2]["request"]
        self.assertEqual(set_id, view["set"]["set_id"])
        self.assertEqual({REPOSITORY, SECOND}, {task["repository_id"] for task in view["tasks"]})
        self.assertEqual(GROUP, view["group"]["group_id"])


class DecisionTests(GroupWorld):
    def ready_set(self) -> dict:
        made = self.confirmed_set()
        for task in made["tasks"]:
            self.waiting_for_decision(task["task_id"])
        made["main"] = {repository: self.git_in(repository, "rev-parse", "main") for repository in MEMBERS}
        return made

    def test_the_set_is_collecting_until_every_step_waits_and_then_one_approval_in_shadow_records_every_step_and_merges_nothing(self) -> None:
        made = self.confirmed_set()
        set_id = made["set_id"]
        self.assertEqual("COLLECTING", self.set_view("bob-phone", set_id)["state"])
        status, body = self.decide("dana-phone", "changeset.approve", set_id)
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("not ready for a decision", body["error"]["message"])
        first, second = made["tasks"]
        self.waiting_for_decision(first["task_id"])
        self.assertEqual("COLLECTING", self.set_view("bob-phone", set_id)["state"], "one step waiting is not enough")
        self.waiting_for_decision(second["task_id"])
        before = {repository: self.git_in(repository, "rev-parse", "main") for repository in MEMBERS}
        view = self.set_view("dana-phone", set_id)
        self.assertEqual("READY", view["state"])
        self.assertEqual({REPOSITORY, SECOND, THIRD}, {member["repository_id"] for member in view["members"]})
        self.assertEqual([], [member for member in view["members"] if member["repository_id"] == THIRD and member["steps"]], "the member with nothing to change has no steps")
        status, body = self.decide("dana-phone", "changeset.approve", set_id)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("APPROVED", self.set_view("dana-phone", set_id)["state"])
        approvals = [json.loads(row["details_json"]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_APPROVED' ORDER BY audit_id")]
        self.assertEqual(2, len(approvals), "an approval is recorded for every member step")
        self.assertEqual({set_id}, {item["set_id"] for item in approvals})
        self.assertTrue(all(item["rollout_mode"] == "SHADOW" and item["state_unchanged"] for item in approvals))
        for task in made["tasks"]:
            self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state_of(task["task_id"]), "a SHADOW approval never changes the step's state")
        decision = self.db.query("SELECT * FROM change_set_decisions WHERE set_id=?", (set_id,))[0]
        self.assertEqual((1, "APPROVED", "SHADOW"), (decision["round"], decision["decision"], decision["rollout_mode"]))
        self.assertEqual(before, {repository: self.git_in(repository, "rev-parse", "main") for repository in MEMBERS}, "nothing merged anywhere")
        for task in made["tasks"]:   # every view that shows a single step's approval works unchanged
            detail = self.controller.task_detail(task["task_id"])
            self.assertTrue(detail["approval"]["recorded"])
            self.assertEqual("SHADOW", detail["approval"]["rollout_mode"])

    def test_rejecting_sends_every_changed_step_back_with_the_directions_and_the_set_becomes_ready_again(self) -> None:
        made = self.ready_set()
        set_id = made["set_id"]
        status, body = self.decide("fay-phone", "changeset.reject", set_id, {"directions": "Keep the old name as an alias for one release."})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("REJECTED", self.set_view("fay-phone", set_id)["state"])
        for task in made["tasks"]:
            self.assertEqual("QUEUED", self.state_of(task["task_id"]), "returned for rework and queued again within the attempt limit")
        recorded = [json.loads(row["details_json"]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_DIRECTIONS_RECORDED' ORDER BY audit_id")]
        self.assertEqual([2, 2], [item["for_attempt"] for item in recorded])
        self.assertTrue(all("alias" in item["directions"] for item in recorded))
        self.assertEqual("REJECTED", self.db.query("SELECT decision FROM change_set_decisions WHERE set_id=?", (set_id,))[0]["decision"])
        self.assertEqual(made["main"], {repository: self.git_in(repository, "rev-parse", "main") for repository in MEMBERS})
        for task in made["tasks"]:   # the second attempt finishes and waits again
            self.set_state(task["task_id"], "RUNNING")
            self.waiting_for_decision(task["task_id"], attempt=2)
        again = self.set_view("dana-phone", set_id)
        self.assertEqual(("READY", 2), (again["state"], again["round"]))
        status, body = self.decide("dana-phone", "changeset.approve", set_id)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(["REJECTED", "APPROVED"], [row["decision"] for row in self.db.query("SELECT decision FROM change_set_decisions WHERE set_id=? ORDER BY decision_id", (set_id,))])

    def test_rejecting_the_set_cancels_nothing_it_goes_to_rework_with_direction(self) -> None:
        """FC-31.2: rejection is a direction, never a cancel: each changed step passes through REWORK, and no cancel is requested or recorded."""
        made = self.ready_set()
        status, body = self.decide("fay-phone", "changeset.reject", made["set_id"], {"directions": "Keep the old name as an alias for one release."})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual([], self.audit("TASK_CANCEL_REQUESTED"))
        for task in made["tasks"]:
            moves = [json.loads(row["details_json"])["to"] for row in self.db.query("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' ORDER BY audit_id", (task["task_id"],))]
            self.assertIn("REWORK", moves)
            self.assertFalse({"CANCEL_REQUESTED", "CANCELED"} & set(moves), moves)
            self.assertNotEqual("CANCELED", self.state_of(task["task_id"]))
        self.assertEqual([], self.audit("REQUEST_CANCELLED"))

    def test_a_decision_on_a_stale_digest_is_refused_and_nothing_is_recorded(self) -> None:
        made = self.ready_set()
        sets = self.service.requests.change_sets()
        old = sets.show(made["set_id"])["set_digest"]
        self.waiting_for_decision(made["tasks"][0]["task_id"], attempt=2)             # a step finished again: the set is not what the person looked at
        self.assertNotEqual(old, sets.show(made["set_id"])["set_digest"])
        status, body = self.attempt("dana-phone", "changeset.approve", made["set_id"], {"set_digest": old})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("changed after you looked", body["error"]["message"])
        self.assertEqual([], self.audit("TASK_APPROVED"))
        self.assertEqual([], self.db.query("SELECT * FROM change_set_decisions"))
        status, body = self.attempt("fay-phone", "changeset.reject", made["set_id"], {"set_digest": old, "directions": "Do it again."})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state_of(made["tasks"][0]["task_id"]))

    def test_a_blocked_set_cannot_be_approved_but_can_be_rejected(self) -> None:
        made = self.confirmed_set()
        first, second = made["tasks"]
        self.waiting_for_decision(second["task_id"])
        status, body = self.attempt("alice-phone", "task.cancel", first["task_id"], {"reason": "Canceled in the test"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        view = self.set_view("dana-phone", made["set_id"])
        self.assertEqual("BLOCKED", view["state"])
        self.assertEqual([first["task_id"]], [item["task_id"] for item in view["blocked"]])
        self.assertIn("Nothing lands until the whole set is approved", view["words"])
        status, body = self.decide("dana-phone", "changeset.approve", made["set_id"])
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("has stopped", body["error"]["message"])
        self.assertEqual([], self.audit("TASK_APPROVED"))
        status, body = self.decide("dana-phone", "changeset.reject", made["set_id"], {"directions": "Start the first service again."})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("QUEUED", self.state_of(second["task_id"]))

    def test_task_approve_and_reject_on_a_member_are_refused_with_words_pointing_to_the_set(self) -> None:
        made = self.ready_set()
        for intent, params in (("task.approve", {"reason": "ok"}), ("task.reject", {"reason": "no"})):
            with self.subTest(intent):
                status, body = self.attempt("dana-phone", intent, made["tasks"][0]["task_id"], params)
                self.assertEqual("FAILED", body["outcome"], body)
                self.assertIn("one step of a set of work across the repository group", body["error"]["message"])
                self.assertIn(f"forgecommand changeset show {made['set_id']}", body["error"]["message"])
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state_of(made["tasks"][0]["task_id"]))
        self.assertEqual([], self.audit("TASK_APPROVED"))

    def test_approving_needs_approve_on_every_member_and_rejecting_needs_review_on_every_member(self) -> None:
        made = self.ready_set()
        sets = self.service.requests.change_sets()
        digest = sets.show(made["set_id"])["set_digest"]
        def blind(device, intent, params):
            return self.blind(self.people[device], intent, made["set_id"], {"set_digest": digest, **params})
        status, body = blind("bob-phone", "changeset.approve", {})            # the asker: edit on all three, and it is his own request
        self.assertEqual((403, "forbidden"), (status, body["error"]), body)
        self.assertIn("approve access on every one", body["message"])
        status, body = blind("fay-phone", "changeset.approve", {})            # review is not approve
        self.assertEqual(403, status, body)
        status, body = blind("bob-phone", "changeset.reject", {"directions": "No."})   # edit is not review
        self.assertEqual(403, status, body)
        status, body = blind("erin-phone", "changeset.reject", {"directions": "No."})
        self.assertEqual(403, status, body)
        self.assertEqual([], self.db.query("SELECT * FROM change_set_decisions"))
        self.accounts.revoke(THIRD, "Dana", actor="test")                      # the least level over the members decides
        status, body = blind("dana-phone", "changeset.approve", {})
        self.assertEqual(403, status, body)
        self.accounts.grant(THIRD, "Dana", "approve", actor="test")
        status, body = self.decide("fay-phone", "changeset.reject", made["set_id"], {"directions": "Use the alias."})   # review on all three is enough to reject
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_outside_shadow_mode_one_refusal_refuses_the_whole_set(self) -> None:
        made = self.ready_set()
        self.controller.settings = dataclasses.replace(self.controller.settings, rollout_mode="CHANGE_REQUEST")
        status, body = self.decide("dana-phone", "changeset.approve", made["set_id"])
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("approval refused", body["error"]["message"])
        for task in made["tasks"]:
            self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state_of(task["task_id"]))
        self.assertEqual([], self.audit("TASK_APPROVED"))
        self.assertEqual([], self.db.query("SELECT * FROM change_set_decisions"))

    def test_recovery_after_a_restart_derives_the_same_set_state(self) -> None:
        made = self.ready_set()
        before = self.service.requests.change_sets().show(made["set_id"])
        status, body = self.decide("dana-phone", "changeset.approve", made["set_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        approved = self.service.requests.change_sets().show(made["set_id"])
        restarted = Controller.from_root(self.root)
        again = ChangeSets(controller_provider=lambda: restarted).show(made["set_id"])
        self.assertEqual((approved["state"], approved["set_digest"], approved["round"]), (again["state"], again["set_digest"], again["round"]))
        self.assertEqual(("READY", "APPROVED"), (before["state"], again["state"]))
        self.assertEqual([item["task_id"] for member in approved["members"] for item in member["steps"]], [item["task_id"] for member in again["members"] for item in member["steps"]])


class PlanTransactionAndReplayTests(GroupWorld):
    def test_a_failure_while_persisting_the_set_leaves_no_member_objective_behind_and_the_plan_can_be_confirmed_again(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
            original, calls = self.controller.persist_objective, []

            def flaky(connection, prepared, **kwargs):
                calls.append(prepared.plan.repository_id)
                if len(calls) == 2:
                    raise ConductorError("the disk is full")      # the second member's objective cannot be written
                return original(connection, prepared, **kwargs)
            self.controller.persist_objective = flaky
            status, _h, body = self.act("work.confirm", asked["plan"]["plan_id"], {"plan_digest": asked["plan"]["plan_digest"]}, self.people["dana-phone"])
            self.assertEqual("FAILED", body["outcome"], body)
            self.assertIn("Nothing was started", body["error"]["message"])
            self.assertEqual(2, len(calls), "both members were attempted inside the one transaction")
            self.assertEqual((4, 0, 0), self.counts(), "no member objective, task or run intent was left behind")
            for table in ("work_sets", "work_set_members", "plan_specs", "structured_invocations"):
                self.assertEqual([], self.db.query(f"SELECT * FROM {table}"), table)
            self.assertEqual("READY", self.plan(asked["plan"]["plan_id"], self.people["dana-phone"])["status"], "the plan is still there to confirm")
            del self.controller.persist_objective
            result = self.confirm_group("dana-phone", asked)
        self.assertEqual(2, len(self.tasks_of(result["set_id"])))

    def test_the_run_intent_covers_the_group_its_created_event_the_sorted_members_with_their_commits_and_the_request(self) -> None:
        base = dict(group_id=GROUP, created_event=7, members=[("a/one", "1" * 40), ("a/two", "2" * 40)], prompt="Rename it", context={"x": 1}, risk="LOW", local_only=False,
                    submission_id=None, feedback=())
        key, _context, per_member = group_intent_digests(**base)
        again, _c, _p = group_intent_digests(**{**base, "members": [("a/two", "2" * 40), ("a/one", "1" * 40)]})
        self.assertEqual(key, again, "the order the members are listed in does not matter")
        self.assertEqual({"a/one", "a/two"}, set(per_member))
        self.assertEqual(2, len(set(per_member.values())))
        for change in ({"group_id": "other-group"}, {"created_event": 8}, {"members": [("a/one", "1" * 40), ("a/two", "3" * 40)]}, {"members": [("a/one", "1" * 40)]},
                       {"prompt": "Rename it twice"}, {"context": {"x": 2}}, {"risk": "HIGH"}, {"feedback": ("a direction",)}):
            with self.subTest(change):
                self.assertNotEqual(key, group_intent_digests(**{**base, **change})[0])

    def replay_of(self, work_plan_id: str, request_id: str) -> dict:
        """Commit a confirmed group plan again (the same request), as a retry after a lost answer would."""
        record = self.service.work_plans._load(work_plan_id)
        prepared = self.service.work_plans._rebuild_group(work_plan_id, record)
        return self.run_service.commit_group(prepared, request_id=request_id, created_by="bob-phone", actor="bob-phone")

    def test_the_same_request_for_the_same_group_is_the_same_run_and_a_replay_returns_the_set_it_made(self) -> None:
        made = self.confirmed_set()
        wp = next(item for item in self.service.work_plans.list() if item["request_id"] == made["request_id"])
        created = self.groups._created_event(GROUP)
        again = self.run_service.prepare_group("Rename the shared field in both services", group_id=GROUP, created_event=created, members=sorted(MEMBERS), risk="LOW",
                                              submission_id=wp["plan_id"], check_gate=True)
        self.assertEqual("ALREADY_PLANNED", again.status, again.body)
        other_group = self.run_service.prepare_group("Rename the shared field in both services", group_id=GROUP, created_event=created + 1, members=sorted(MEMBERS), risk="LOW",
                                                    submission_id=wp["plan_id"], check_gate=True)
        self.assertEqual("PREPARED_GROUP", other_group.status, "a group that was deleted and made again is a different group")
        replay = self.replay_of(wp["plan_id"], made["request_id"])
        self.assertTrue(replay["replayed"])
        self.assertEqual(made["set_id"], replay["set_id"])
        self.assertEqual((6, 2, 2), self.counts(), "nothing was written twice")

    def test_a_replayed_high_risk_set_reads_whether_a_template_hold_is_on_each_member(self) -> None:
        """R24-PLAN-STATUS-WORDS: a replay starts nothing, but it still says whether a plan template's hold is on the plan; it never assumes none is."""
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone", risk="HIGH")
            made = self.confirm_group("dana-phone", asked)
        self.assertIs(False, made["template_held"])
        rows = self.db.query("SELECT m.objective_plan_id,pn.task_id FROM work_set_members m JOIN plan_nodes pn ON pn.plan_id=m.objective_plan_id WHERE m.set_id=?", (made["set_id"],))
        with self.db.transaction() as connection:      # the hold a plan template's confirmation writes, through the product's own call
            for plan_id in sorted({str(row["objective_plan_id"]) for row in rows}):
                task_holds.hold_template_high_risk(connection, self.controller, [str(row["task_id"]) for row in rows if str(row["objective_plan_id"]) == plan_id], plan_id)
        wp = next(item for item in self.service.work_plans.list() if item["request_id"] == asked["request_id"])
        replay = self.replay_of(wp["plan_id"], asked["request_id"])
        self.assertTrue(replay["replayed"])
        self.assertIs(True, replay["template_held"])
        self.assertTrue(replay["members"])
        self.assertTrue(all(member["template_held"] is True for member in replay["members"]), replay["members"])

    def test_two_submissions_of_the_same_words_for_the_same_group_state_get_their_own_tasks(self) -> None:
        """FC-21.5 (D-066): a second submission is its own work, so its member plans and tasks are not the first one's."""
        first, second = self.confirmed_set(), self.confirmed_set()
        self.assertNotEqual(first["set_id"], second["set_id"])
        one, two = {row["task_id"] for row in first["tasks"]}, {row["task_id"] for row in second["tasks"]}
        self.assertEqual((2, 2), (len(one), len(two)))
        self.assertFalse(one & two)
        plans = {row[0] for row in self.db.query("SELECT objective_plan_id FROM work_set_members WHERE set_id IN (?,?)", (first["set_id"], second["set_id"]))}
        self.assertEqual(4, len(plans), "each set's two member plans are their own")

    def test_a_group_that_changed_before_the_plan_was_confirmed_is_not_confirmed(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
            self.groups.set_members(GROUP, [SECOND], add=False, actor="test")    # a repository was taken out of the group meanwhile
            status, _h, body = self.act("work.confirm", asked["plan"]["plan_id"], {"plan_digest": asked["plan"]["plan_digest"]}, self.people["root-phone"])
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("The group changed after this plan was made", body["error"]["message"])
        self.assertEqual((4, 0, 0), self.counts())


class RunningTheSetTests(GroupWorld):
    def setUp(self) -> None:
        super().setUp()
        self.started: list[str] = []

        def start(task_id: str) -> dict:
            self.started.append(task_id)
            self.set_state(task_id, "RUNNING")                               # a real dispatch moves the step out of READY, so the next plan sees it as active
            return {"task_id": task_id, "state": "RUNNING"}
        self.controller.dispatch_task = start

    def set_worker_limit(self, limit: int) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body["worker_limit"] = limit
        path.write_text(json.dumps(body))
        self.controller.settings = Settings.from_root(self.root)

    def test_steps_of_different_repositories_run_at_the_same_time_within_the_worker_limit(self) -> None:
        self.set_worker_limit(2)
        made = self.confirmed_set()
        self.assertEqual(sorted(task["task_id"] for task in made["tasks"]), sorted(self.started), "one step in each repository started together")
        self.assertEqual({SECOND, REPOSITORY}, {self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,))[0]["repository_id"] for task_id in self.started})

    def test_the_worker_limit_bounds_how_many_start(self) -> None:
        self.set_worker_limit(1)
        made = self.confirmed_set()
        self.assertEqual(1, len(self.started))
        waiting = [task for task in made["tasks"] if task["task_id"] not in self.started]
        self.assertEqual(["READY"], [self.state_of(task["task_id"]) for task in waiting])

    def test_a_step_that_depends_on_another_in_its_own_repository_builds_on_its_reviewed_change(self) -> None:
        self.planned[REPOSITORY] = [node("first", "Add the new field", "Add the field"), node("second", "Use the new field", "Use the field", after=["first"])]
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            made = self.confirmed_set()
            by_node = {task["node_id"]: task["task_id"] for task in made["tasks"] if task["repository_id"] == REPOSITORY}
            first, second = by_node["first"], by_node["second"]
            self.assertEqual("QUEUED", self.state_of(second))
            self.assertEqual([], self.controller.refresh_ready(), "nothing is waiting for the next pass yet")
            self.set_state(first, "RUNNING")
            candidate = self.waiting_for_decision(first)                             # the first step passed its checks and review and waits for the set decision
            self.assertEqual([second], self.controller.refresh_ready())               # the set's second step may start from that change
            del self.controller.dispatch_task
            packet = self.controller.create_attempt(second)
        self.assertEqual(candidate, packet["base_sha"])
        self.assertEqual("reviewed", packet["dependencies"][0]["satisfied_by"])
        self.assertEqual("COLLECTING", self.set_view("dana-phone", made["set_id"])["state"], "the set waits for the second step too")
        other = next(task for task in made["tasks"] if task["repository_id"] == SECOND)
        self.waiting_for_decision(other["task_id"])
        self.set_state(second, "RUNNING")
        self.waiting_for_decision(second, built_from=candidate, attempt=2)       # (attempt 1 is the one created above)
        self.assertEqual("READY", self.set_view("dana-phone", made["set_id"])["state"])
        status, body = self.decide("dana-phone", "changeset.approve", made["set_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(3, len(self.audit("TASK_APPROVED")), "every step of every member is approved together")

    def test_a_repository_taken_out_of_the_group_stops_its_steps_with_plain_words_and_the_others_carry_on(self) -> None:
        made = self.confirmed_set()
        del self.controller.dispatch_task
        self.groups.set_members(GROUP, [SECOND], add=False, actor="test")
        second = next(task for task in made["tasks"] if task["repository_id"] == SECOND)
        first = next(task for task in made["tasks"] if task["repository_id"] == REPOSITORY)
        self.set_state(second["task_id"], "READY")
        with self.assertRaises(PlanDefect):
            self.controller.dispatch_task(second["task_id"])
        self.assertEqual("STALLED", self.state_of(second["task_id"]))
        self.assertEqual([], self.db.query("SELECT * FROM attempts WHERE task_id=?", (second["task_id"],)))
        with self.db.transaction(immediate=False) as connection:
            summary = stopped_work.describe(connection, second["task_id"])
        self.assertEqual("PLAN_DEFECT", summary["cause"])
        self.assertIn("no longer part of that group", summary["what"])
        self.assertIn("ask for the work again for the group as it is now", summary["retry"]["blocked_words"])
        self.assertIn("Cancel the step", " ".join(summary["help"]))
        self.assertNotEqual("STALLED", self.state_of(first["task_id"]), "the other repositories' steps are unaffected")
        self.assertEqual("BLOCKED", self.set_view("dana-phone", made["set_id"])["state"], "the set cannot be approved while a step has stopped")

    def test_a_repository_unregistered_later_stops_its_steps_too(self) -> None:
        made = self.confirmed_set()
        del self.controller.dispatch_task
        second = next(task for task in made["tasks"] if task["repository_id"] == SECOND)
        self.set_state(second["task_id"], "READY")
        removed = self.controller.registry.repositories.pop(SECOND)             # the registry no longer knows the repository
        try:
            with self.assertRaises(PlanDefect) as caught:
                self.controller.dispatch_task(second["task_id"])
        finally:
            self.controller.registry.repositories[SECOND] = removed
        self.assertIn("no longer registered", str(caught.exception))
        self.assertEqual("STALLED", self.state_of(second["task_id"]))


class ValidationTests(GroupWorld):
    def planned_as(self, tamper) -> dict:
        self.raw_answer = tamper
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            plan = self.ask_group("bob-phone")["plan"]
        self.assertNotEqual("READY", plan["status"], plan)
        self.assertEqual((4, 0, 0), self.counts())
        self.assertIsNone(plan["view"], "no plan was shown")
        return plan

    def test_a_dependency_across_repositories_is_refused(self) -> None:
        self.planned[REPOSITORY] = [node("change-b", "Add the new field", "Add the field")]
        def tamper(request, answer):
            second = next(item for item in answer["members"] if item["repository_id"] == SECOND)
            second["plan_spec"]["nodes"][0]["dependencies"] = ["change-b"]       # a step of the second repository waits for a step of the first
            return answer
        plan = self.planned_as(tamper)
        self.assertIn("depends on a step of another repository", plan["reason"])

    def test_a_repository_outside_the_snapshot_is_refused(self) -> None:
        def tamper(request, answer):
            answer["members"][0]["repository_id"] = FOURTH                       # not one of the repositories the work was asked for
            return answer
        plan = self.planned_as(tamper)
        self.assertIn("not one of the group's repositories", plan["reason"])

    def test_a_repository_given_twice_is_refused(self) -> None:
        def tamper(request, answer):
            answer["members"].append(dict(answer["members"][0]))
            return answer
        plan = self.planned_as(tamper)
        self.assertIn("twice", plan["reason"])

    def test_more_than_32_steps_across_the_set_are_refused(self) -> None:
        self.planned[REPOSITORY] = [node(f"r{index}", f"Step {index}", "Work", scope=f"docs/r{index}/**") for index in range(17)]
        self.planned[SECOND] = [node(f"s{index}", f"Step {index}", "Work", scope=f"docs/s{index}/**") for index in range(17)]
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            plan = self.ask_group("bob-phone")["plan"]
        self.assertEqual("FAILED", plan["status"], plan)
        self.assertIn("34 steps in all", plan["reason"])
        self.assertIn("at most 32", plan["reason"])
        self.assertEqual((4, 0, 0), self.counts())

    def test_an_empty_plan_is_refused(self) -> None:
        plan = self.planned_as(lambda request, answer: {"members": []})
        self.assertIn("at least one of the group's repositories", plan["reason"])

    def test_a_plan_that_is_not_in_the_expected_shape_is_refused(self) -> None:
        plan = self.planned_as(lambda request, answer: {"members": [{"repository_id": REPOSITORY, "task_brief": answer["members"][0]["task_brief"]}]})
        self.assertIn("exactly repository_id, task_brief and plan_spec", plan["reason"])

    def test_a_dependency_inside_one_member_works_as_it_always_did(self) -> None:
        self.planned[REPOSITORY] = [node("first", "Add the new field", "Add the field"), node("second", "Use the new field", "Use the field", after=["first"])]
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            plan = self.ask_group("bob-phone")["plan"]
        self.assertEqual("READY", plan["status"], plan)
        self.assertEqual(3, plan["view"]["task_count"])
        deps = {task["node_id"]: task["depends_on"] for task in plan["view"]["tasks"] if task["repository_id"] == REPOSITORY}
        self.assertEqual({"first": [], "second": ["first"]}, deps)


class CloudTests(DocumentMixin, GroupWorld):
    SECRET = "ghp_" + "Z9y8X7w6" * 4

    def test_each_group_planner_route_gets_the_image_form_it_can_read(self) -> None:
        self.codex.accepts_images = True
        self.local_planner.accepts_images = False
        shot = self.uploaded("group-shot.png", PNG, token=self.people["root-phone"])
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("root-phone", allow_cloud=True, document_ids=[shot["document_id"]])
        cloud_request = self.codex.complete.call_args.args[0]
        self.assertTrue(cloud_request.context["request_documents"]["documents"][0]["attached_as_picture"])
        record = json.loads((work_plans.plans_root(self.controller.settings) / f"{asked['plan']['plan_id']}.json").read_text())
        self.assertEqual(cloud_request.digest, record["prepared"]["submission"]["request_digest"])

        self.codex.complete.side_effect = StructuredAgentUnavailable("offline")
        second = self.uploaded("group-shot-2.png", PNG + b"1", token=self.people["root-phone"])
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            fallback = self.ask_group("root-phone", allow_cloud=True, document_ids=[second["document_id"]])
        local_request = self.local_planner.complete.call_args.args[0]
        local_entry = local_request.context["request_documents"]["documents"][0]
        self.assertNotIn("attached_as_picture", local_entry)
        self.assertEqual("(image not readable by this model)", local_entry["note"])
        fallback_record = json.loads((work_plans.plans_root(self.controller.settings) / f"{fallback['plan']['plan_id']}.json").read_text())
        self.assertEqual(local_request.digest, fallback_record["prepared"]["submission"]["request_digest"])

    def test_group_planning_dispatch_uses_the_route_list_that_shaped_the_request(self) -> None:
        """A refreshed list must not send locally shaped shared material to a new cloud route."""
        reads = 0

        def routes():
            nonlocal reads
            reads += 1
            if reads == 1:
                return [job_world.entry(0, self.local_planner, cloud=False)]
            return [job_world.entry(0, self.codex, cloud=True)]

        self.local_planner.accepts_images = False
        self.codex.accepts_images = True
        self.run_service.router = job_world.PlannerRouter(routes)
        shot = self.uploaded("group-snapshot.png", PNG, token=self.people["root-phone"])
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("root-phone", text=f"Rename the shared field. The token is {self.SECRET}",
                                   allow_cloud=True, document_ids=[shot["document_id"]])
        self.assertEqual("READY", asked["plan"]["status"], asked["plan"])
        self.assertEqual(1, reads, "dispatch must use the list captured before shaping the group request")
        self.codex.complete.assert_not_called()
        self.local_planner.complete.assert_called_once()
        sent = self.local_planner.complete.call_args.args[0]
        self.assertIn(self.SECRET, sent.prompt)
        self.assertNotIn("attached_as_picture", sent.context["request_documents"]["documents"][0])

    def test_a_full_length_group_clarification_reaches_the_same_request_reply(self) -> None:
        prefix, tail = "Group question\n", " GROUP_QUESTION_TAIL"
        question = prefix + ("q" * (500 - len(prefix) - len(tail))) + tail
        calls = []

        def planner(request):
            calls.append(request)
            return Clarification((question,)) if len(calls) == 1 else self.plan_for(request)

        self.local_planner.complete.side_effect = planner
        asked = self.ask_group("bob-phone")
        self.assertEqual("NEEDS_CLARIFICATION", asked["plan"]["status"])
        record = json.loads((work_plans.plans_root(self.controller.settings) / f"{asked['plan']['plan_id']}.json").read_text())
        self.assertEqual([question], record["questions"])
        view = self.get(f"/api/v1/requests/{asked['request_id']}", self.people["bob-phone"])[2]["request"]
        self.assertEqual([question], view["questions"])

        status, _headers, body = self.act("request.direction", asked["request_id"], {"direction": "Use the shared interface."}, self.people["bob-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertIn("GROUP_QUESTION_TAIL", calls[1].context["clarification_context"])

    def test_a_group_that_changed_after_submission_keeps_the_work_planning_locally_with_a_note(self) -> None:
        """A-2: answering a clarification after the group's membership changed never fails the work; the receipt is reused and cloud stays off."""
        calls = []

        def planner(request):
            calls.append(request)
            return Clarification(("Which interface?",)) if len(calls) == 1 else self.plan_for(request)

        self.local_planner.complete.side_effect = planner
        asked = self.ask_group("root-phone")
        self.assertEqual("NEEDS_CLARIFICATION", asked["plan"]["status"])
        self.groups.set_members(GROUP, [FOURTH], add=True, actor="test")
        status, _headers, body = self.act("request.direction", asked["request_id"], {"direction": "Use the shared interface."}, self.people["root-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        view = self.get(f"/api/v1/requests/{asked['request_id']}", self.people["root-phone"])[2]["request"]
        self.assertNotEqual("FAILED", view["state"], view)
        self.assertIn("group changed", view["cloud_note"])
        self.assertTrue(view["local_only"])
        for member in MEMBERS:
            decision = CloudAccess(self.db).decision(member, request_id=asked["request_id"])
            self.assertEqual((False, "REQUEST_GROUP_CHANGED"), (decision.allowed, decision.code))

    def test_group_choice_is_request_scoped_and_local_is_explicit_by_default(self) -> None:
        local = self.ask_group("bob-phone")
        local_view = self.get(f"/api/v1/requests/{local['request_id']}", self.people["bob-phone"])[2]["request"]
        self.assertTrue(local_view["local_only"])
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            cloud = self.ask_group("root-phone", allow_cloud=True)
        self.assertFalse(self.get(f"/api/v1/requests/{cloud['request_id']}", self.people["root-phone"])[2]["request"]["local_only"])
        for member in MEMBERS:
            self.assertTrue(CloudAccess(self.db).decision(member, request_id=cloud["request_id"]).allowed)
            self.assertFalse(CloudAccess(self.db).decision(member, request_id=local["request_id"]).allowed)

    def test_a_group_with_one_local_only_member_never_sends_the_plan_or_the_request_to_a_cloud_connection(self) -> None:
        CloudAccess(self.db).revoke([THIRD], actor="test")                        # one member is local-only
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone", text=f"Rename the shared field. The token is {self.SECRET}")
        self.assertEqual("READY", asked["plan"]["status"], asked["plan"])
        self.assertEqual(0, self.codex.complete.call_count, "the cloud planner was never asked")
        self.assertEqual(1, self.local_planner.complete.call_count)
        self.assertIn(self.SECRET, self.group_requests[0].prompt, "the local planner is given the request as it is; nothing was prepared for a cloud route")
        notes = " ".join(asked["plan"]["view"].get("notes") or [])
        self.assertIn("cloud not used", notes)
        view = self.get(f"/api/v1/requests/{asked['request_id']}", self.people["bob-phone"])[2]["request"]
        self.assertTrue(view["local_only"])
        self.assertIn("permission", view["local_only_words"])

    def test_when_every_member_allows_cloud_the_cloud_planner_is_used_and_the_request_is_redacted(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("root-phone", text=f"Rename the shared field. The token is {self.SECRET}", allow_cloud=True)
        self.assertEqual("READY", asked["plan"]["status"], asked["plan"])
        self.assertEqual(1, self.codex.complete.call_count)
        self.assertNotIn(self.SECRET, self.group_requests[0].prompt)

    def test_the_decision_is_read_fresh_before_each_cloud_entry_and_names_the_member(self) -> None:
        entry = SimpleNamespace(cloud=True)
        gate = self.run_service._group_cloud_gate(sorted(MEMBERS))
        self.assertIsNone(gate(entry))
        self.assertIsNone(gate(SimpleNamespace(cloud=False)))
        CloudAccess(self.db).revoke([SECOND], actor="test")                      # revoked between two entries: the next cloud entry is refused
        refusal = gate(entry)
        self.assertEqual("CLOUD_NOT_ALLOWED", refusal[0])
        self.assertIn(SECOND, refusal[1])
        self.assertIsNone(gate(SimpleNamespace(cloud=False)), "a local entry is never held back by the cloud decision")

    def test_a_steering_question_for_a_group_is_judged_by_every_member(self) -> None:
        CloudAccess(self.db).revoke([THIRD], actor="test")
        asked = {}

        class Planner:
            def steer(self, payload, *, timeout_seconds=None):
                asked["cloud"] = False
                return json.dumps({"apply": "next_step", "reason": "ok"})

        class CloudPlanner(Planner):
            def steer(self, payload, *, timeout_seconds=None):
                asked["cloud"] = True
                return json.dumps({"apply": "next_step", "reason": "ok"})
        router = job_world.PairPlannerRouter(CloudPlanner(), Planner())
        service = RunService(self.controller, router=router)
        reply, route = service.steer({"direction": "Keep the old name"}, repository_id=None, repositories=sorted(MEMBERS))
        self.assertFalse(asked["cloud"], "the strictest member decided: the cloud planner was not asked")
        self.assertIn("local planner", route)
        CloudAccess(self.db).grant([THIRD], actor="test")
        service.steer({"direction": "Keep the old name"}, repository_id=None, repositories=sorted(MEMBERS))
        self.assertTrue(asked["cloud"])

    def test_each_steps_automated_review_follows_its_own_repositorys_cloud_decision(self) -> None:
        made = self.confirmed_set()
        CloudAccess(self.db).revoke([SECOND], actor="test")
        gates = {}
        for task in made["tasks"]:
            decision = CloudAccess(self.db).decision(task["repository_id"])
            gates[task["repository_id"]] = decision.allowed
        self.assertEqual({REPOSITORY: True, SECOND: False}, gates, "the review of one step is not held back by another repository's decision")
        advice = ApprovalAdviceService(lambda: self.controller)    # the advice for a step of a set follows its own repository (the plan's strictest-member mode does not apply)
        self.assertFalse(advice._planned_local_only(made["tasks"][0]["task_id"]))


class ReplanOneMemberTests(GroupWorld):
    def stopped_member(self) -> tuple[dict, dict, dict]:
        made = self.confirmed_set()
        first = next(task for task in made["tasks"] if task["repository_id"] == SECOND)         # this repository's step carries on
        second = next(task for task in made["tasks"] if task["repository_id"] == REPOSITORY)    # this repository's step stops
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='STALLED' WHERE task_id=?", (second["task_id"],))
            self.db.audit(connection, actor="controller", event_type="PLAN_DEFECT_FOUND", reason="the plan asks for something the sandbox refuses", controller_version="v", policy_version="p",
                          task_id=second["task_id"], details={"kind": "check", "command": "make test", "detail": "x"})
        return made, first, second

    def test_planning_one_member_again_adds_a_new_version_and_changes_the_digest(self) -> None:
        made, first, second = self.stopped_member()
        self.waiting_for_decision(first["task_id"])
        sets = self.service.requests.change_sets()
        before = sets.show(made["set_id"])
        self.assertEqual("BLOCKED", before["state"])
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, body = self.attempt("bob-phone", "task.retry_with_directions", second["task_id"], {"directions": "Use `python3 -m py_compile` as the check."})
            self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
            self.assertEqual("REPLAN", body["result"]["action"])
            plan_id = body["result"]["plan_id"]
            view = self.get(f"/api/v1/requests/{made['request_id']}", self.people["bob-phone"])[2]["request"]
            self.assertEqual("PLAN_READY", view["state"], view)
            plan = self.plan(plan_id, self.people["dana-phone"])
            self.assertEqual("READY", plan["status"], plan)
            self.assertEqual(REPOSITORY, plan["repository_id"], "only the stopped step's repository is planned again")
            status, body = self.blind(self.people["bob-phone"], "work.confirm", plan_id, {"plan_digest": plan["plan_digest"]})
            self.assertEqual(403, status, "confirming a member's corrected plan needs approve on every member, as for the whole plan")
            confirmed = self.confirm_group("dana-phone", {"plan": plan})
        self.assertEqual(2, confirmed["version"])
        versions = [(row["repository_id"], row["version"]) for row in self.db.query("SELECT repository_id,version FROM work_set_members WHERE set_id=? ORDER BY repository_id,version", (made["set_id"],))]
        self.assertEqual([(REPOSITORY, 1), (REPOSITORY, 2), (SECOND, 1)], sorted(versions, key=lambda item: (item[0] != REPOSITORY, item[0], item[1])))
        after = sets.show(made["set_id"])
        self.assertNotEqual(before["set_digest"], after["set_digest"], "an earlier decision no longer applies")
        self.assertEqual("CANCELED", self.state_of(second["task_id"]), "the member's earlier unfinished step was cancelled, its work kept")
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state_of(first["task_id"]), "the other repositories' steps carry on untouched")
        steps = {step["repository_id"]: step for member in after["members"] for step in member["steps"]}
        self.assertEqual(2, len(steps))
        self.assertEqual("COLLECTING", after["state"])
        old_digest = before["set_digest"]
        with self.db.transaction() as connection:    # a decision recorded for the earlier set never applies to the changed one
            connection.execute("INSERT INTO change_set_decisions(set_id,round,decision,set_digest,rollout_mode,actor,reason,occurred_at) VALUES(?,?,?,?,?,?,?,?)",
                               (made["set_id"], 1, "APPROVED", old_digest, "SHADOW", "someone", "earlier", "2026-10-13T00:00:00+00:00"))
        self.assertEqual("COLLECTING", sets.show(made["set_id"])["state"])


if __name__ == "__main__":
    unittest.main()
