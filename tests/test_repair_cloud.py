"""Stage 17b.3b repair cycle, area 2 (D-041): the request's own material (directions, attached documents) goes to a cloud route only when EVERY member of the group allows it.

B3: the approval recommender and the automated reviewer of a step of group work are not given the request's directions or documents on a cloud route while any member is local-only
(read now, so a later revocation or a later direction counts); the step's own evidence keeps following its own repository.
S5: the asker's own request does not give the asker the approve level over a set member's task; the whole group is judged.
S7: steering for a group fails closed when a member cannot be read.
"""
from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from forgecommand.approval_advice_service import ApprovalAdviceService
from forgecommand.cloud_access import CloudAccess
from forgecommand.errors import ConfigurationError
from forgecommand.steering import Directions
from tests import fast_fixtures
from tests.group_world import GROUP, MEMBERS, THIRD, GroupWorld
from tests.intent_world import REPOSITORY

SECRET = "SECRET-DIRECTION about the third service internals"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RequestMaterialTests(GroupWorld):
    def revoke_member_cloud(self) -> None:
        # A request-scoped receipt is independent of repository-wide grants;
        # create a real repository ledger revoke so the fresh decision gate
        # observes the member becoming local.
        access = CloudAccess(self.db)
        access.grant([THIRD], actor="test")
        access.revoke([THIRD], actor="test")

    def waiting_step(self) -> tuple[dict, dict]:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            made = self.confirmed_set(planner="dana-phone", asker="root-phone", allow_cloud=True)
        Directions(self.db).add(made["request_id"], "root-phone", SECRET, False)
        task = next(item for item in made["tasks"] if item["repository_id"] == REPOSITORY)
        self.waiting_for_decision(task["task_id"])
        return made, task

    def advice_request(self, task_id: str, *, redact: bool) -> dict:
        advice = ApprovalAdviceService(lambda: self.controller)
        with patch.object(type(self.controller), "_review_evidence", return_value=("example-executor", {"changed_files": ["docs/a.md"]})):   # (the candidate's own evidence is not what this is about)
            return advice._request(advice._row(task_id), redact=redact)[0]

    def test_b3_the_recommender_is_not_given_the_requests_material_on_a_cloud_route_while_a_member_is_local_only(self) -> None:
        made, task = self.waiting_step()
        self.revoke_member_cloud()                                                           # revoked after the plan was made
        self.assertTrue(CloudAccess(self.db).decision(REPOSITORY).allowed, "this step's own repository may use the cloud")
        self.assertFalse(self.controller.request_material_cloud_ok(task["task_id"]))
        cloud_bound = self.advice_request(task["task_id"], redact=True)
        self.assertEqual([], cloud_bound["review"]["directions"])
        self.assertEqual([], cloud_bound["documents"])
        self.assertNotIn(SECRET, str(cloud_bound))
        self.assertEqual(["docs/a.md"], cloud_bound["evidence"]["changed_files"], "the step's own evidence is still given")
        local = self.advice_request(task["task_id"], redact=False)
        self.assertIn(SECRET, str(local["review"]["directions"]), "a local route still gets the directions")

    def test_b3_when_every_member_allows_cloud_the_material_goes_redacted_as_before(self) -> None:
        made, task = self.waiting_step()
        self.assertTrue(self.controller.request_material_cloud_ok(task["task_id"]))
        self.assertIn("SECRET-DIRECTION", str(self.advice_request(task["task_id"], redact=True)["review"]["directions"]))

    def test_b3_a_revocation_after_planning_and_a_direction_added_later_both_count(self) -> None:
        made, task = self.waiting_step()
        self.assertTrue(self.controller.request_material_cloud_ok(task["task_id"]))
        self.revoke_member_cloud()                                                           # revoked after the plan was made
        self.assertFalse(self.controller.request_material_cloud_ok(task["task_id"]))
        Directions(self.db).add(made["request_id"], "bob-phone", "A later direction", False)
        self.assertNotIn("later direction", str(self.advice_request(task["task_id"], redact=True)))

    def test_b3_a_step_that_is_not_part_of_a_set_is_judged_by_its_own_repository(self) -> None:
        self.controller.add_task(task_id="plain", repository_id=REPOSITORY, objective="A plain step", risk_class="LOW")
        self.assertTrue(self.controller.request_material_cloud_ok("plain"))

    def test_b3_the_reviewer_is_not_given_the_requests_material_on_a_cloud_route_while_a_member_is_local_only(self) -> None:
        made, task = self.waiting_step()
        self.revoke_member_cloud()
        seen: dict = {}

        def escalate(row, request, reason, ctx, **kwargs):
            seen.update(ctx)
            return {"escalated": reason}
        row = self.db.query("SELECT t.*,a.attempt_id,a.base_sha,a.result_commit_sha FROM tasks t JOIN attempts a ON a.task_id=t.task_id WHERE t.task_id=? ORDER BY a.attempt_number DESC LIMIT 1",
                            (task["task_id"],))[0]
        selector = MagicMock()
        selector.return_value.enabled_adapter.side_effect = ConfigurationError("no reviewer in this test")
        with patch("forgecommand.review_pipeline.ReviewerSelector", selector), patch("forgecommand.review_pipeline.validate_review_packet"), \
                patch.object(type(self.controller), "_review_escalation", side_effect=escalate):
            self.controller._model_review(row, MagicMock(digest="d" * 64), MagicMock(min_tier=None, independence=None), {"evidence": {}}, executor="x", checks_failed=False, local_only=False)
        self.assertIsNone(seen["reviewer_block"], "no request-level material for a cloud-capable review while a member is local-only")


class AuthorityTests(GroupWorld):
    def test_s5_the_askers_own_request_gives_no_approve_over_a_set_members_task(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            made = self.confirmed_set()                                                    # Bob asked locally; Bob has edit only
        task = made["tasks"][0]
        status, body = self.attempt("bob-phone", "task.cancel", task["task_id"], {"reason": "Canceled in the test"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), "an edit holder may cancel work in the group")
        for repository in MEMBERS:
            self.accounts.grant(repository, "Bob", "read", actor="test")                   # edit withdrawn on every member (the asker is still the asker)
        other = made["tasks"][1]
        status, body = self.attempt("bob-phone", "task.cancel", other["task_id"], {"reason": "Canceled in the test"})
        self.assertEqual(403, status, body)

    def test_a_group_with_a_single_member_is_still_judged_by_the_group_cloud_gate(self) -> None:
        from forgecommand.run import RunService
        from tests import job_world
        asked = {"cloud": False}

        class Planner:
            def steer(self, payload, *, timeout_seconds=None):
                return '{"apply": "next_step", "reason": "ok"}'

        class CloudPlanner(Planner):
            def steer(self, payload, *, timeout_seconds=None):
                asked["cloud"] = True
                return '{"apply": "next_step", "reason": "ok"}'
        CloudAccess(self.db).revoke([THIRD], actor="test")
        service = RunService(self.controller, router=job_world.PairPlannerRouter(CloudPlanner(), Planner()))
        _reply, route = service.steer({"direction": "Keep the old name"}, repository_id=None, repositories=[THIRD])
        self.assertFalse(asked["cloud"], "the one member is local-only, so no cloud planner was asked")
        self.assertIn("local planner", route)

    def test_s7_steering_a_group_fails_closed_when_a_member_cannot_be_read(self) -> None:
        from forgecommand.structured_agents import StructuredAgentUnavailable
        from forgecommand.run import RunService
        service = RunService(self.controller)
        original = self.controller.registry.get

        def get(repository_id):
            if repository_id == THIRD:
                raise ConfigurationError("unreadable")
            return original(repository_id)
        with patch.object(self.controller.registry, "get", side_effect=get), self.assertRaises(StructuredAgentUnavailable):
            service.steer({"direction": "Keep the old name"}, repository_id=None, repositories=sorted(MEMBERS))


if __name__ == "__main__":
    unittest.main()
