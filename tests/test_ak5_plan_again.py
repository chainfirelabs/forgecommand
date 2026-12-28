"""FC-ASSIST-KEY AK5: work submitted while no planner is connected says so, points to Admin, and "Ask again" plans the same request once one is.

The cause is recorded structurally (the plan's ``cause``, the request's ``no_planner``), not read back from the reason's words.  "Ask again" changes no cloud choice.
"""
from __future__ import annotations

import json

from forgecommand.agent_routing import NoRoute
from tests import fast_fixtures, job_world
from tests.intent_world import REPOSITORY
from tests.test_cloud_requests import CloudRequestWorld
from tests.test_request_flow import sorted_as

ADMIN_WORDS = ("This request was not planned because no planner is connected. Connect one on the Admin page (Connect an assistant) or assign one, then select Ask again.")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PlanAgainWorld(CloudRequestWorld):
    def setUp(self) -> None:
        super().setUp()
        self.set_connections("off")
        self.run_service.router = job_world.planner_router(clouds=[])      # (the service keeps the run service it first asked for, so the list is changed on it)

    def failed(self, token: str | None = None) -> dict:
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        status, body = self.submit("Tidy the docs", token, kind="WORK", repository_id=REPOSITORY, risk="LOW")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return self.view_as(body["result"]["request_id"], token)

    def connect_planner(self) -> None:
        self.run_service.router = job_world.planner_router(self.local_planner, clouds=[False])


class WordsAndCauseTests(PlanAgainWorld):
    def test_the_reason_does_not_claim_waiting_and_has_no_doubled_period(self) -> None:
        view = self.failed()
        self.assertEqual("FAILED", view["state"])
        self.assertNotIn("..", view["reason"])
        self.assertNotIn("waits", view["reason"])
        self.assertIn("was not planned because no planner is connected or usable", view["reason"])

    def test_the_cause_is_recorded_on_the_plan_and_the_request(self) -> None:
        view = self.failed()
        record = self.service._requests()._load(view["request_id"])
        self.assertIs(True, record["no_planner"])
        self.assertEqual("NO_PLANNER", self.service.work_plans.get(view["plan_id"])["cause"])
        self.assertIsNotNone(view["planner_fix"])

    def test_the_planner_fix_is_the_first_next_step_and_no_cloud_step_is_offered(self) -> None:
        view = self.failed()
        self.assertEqual(ADMIN_WORDS, view["next_steps"][0])
        self.assertEqual(ADMIN_WORDS, view["planner_fix"]["words"])
        self.assertEqual("/admin#card-models", view["planner_fix"]["admin_link"])
        self.assertNotIn("Allow cloud access", " ".join(view["next_steps"]))
        self.assertIsNone(view["cloud_fix"])

    def test_no_other_job_gets_a_doubled_period(self) -> None:
        from forgecommand.agent_routing import Trace
        for job in ("planner", "reviewer", "approval_recommender", "answerer"):
            self.assertNotIn("..", str(NoRoute(job, Trace([], [], []), entered_empty=True)))


class AskAgainTests(PlanAgainWorld):
    def test_plan_again_plans_the_same_request_once_a_planner_is_connected(self) -> None:
        view = self.failed()
        self.connect_planner()
        status, body = self.intent("request.plan_again", view["request_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        after = self.view(view["request_id"])
        self.assertEqual("PLAN_READY", after["state"], after)
        self.assertEqual(view["text"], after["text"])
        self.assertIsNone(after["planner_fix"])
        self.assertIn("REQUEST_PLANNED_AGAIN", [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events")])
        self.assertEqual([], self.audit_rows("REQUEST_CLOUD_ALLOWED"))

    def test_it_is_refused_when_the_request_did_not_fail_for_lack_of_a_planner(self) -> None:
        self.connect_planner()
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        ready = self.view(self.ask("Tidy the docs", risk="LOW", repository_id=REPOSITORY)["request_id"])
        self.assertEqual("PLAN_READY", ready["state"])
        status, body = self.intent("request.plan_again", ready["request_id"])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertIn("did not fail for lack of a planner", json.dumps(body))

    def test_it_is_refused_for_another_cause(self) -> None:
        self.set_connections("on")
        self.use_planner_list(cloud_only=True)      # a planner exists, but cloud access is not granted for this request
        view = self.person_named_project_request()      # (issue 203: a cloud fix is offered only for a project a person named)
        self.assertEqual("FAILED", view["state"])
        self.assertIsNone(view["planner_fix"])
        self.assertTrue(view["cloud_fix"])
        status, body = self.intent("request.plan_again", view["request_id"])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)

    def test_a_reader_without_the_edit_level_is_offered_nothing_and_refused(self) -> None:
        tokens = self.make_people()
        view = self.failed(tokens["alex-phone"])
        self.assertIsNotNone(view["planner_fix"])
        self.service.accounts.grant(REPOSITORY, "Sam", "read", actor="test")
        self.assertIsNone(self.view_as(view["request_id"], tokens["sam-phone"])["planner_fix"])
        status, _h, body = self.act("request.plan_again", view["request_id"], {}, tokens["sam-phone"])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)

    def test_an_old_click_is_stale_after_a_new_epoch(self) -> None:
        view = self.failed()
        flow = self.service._requests()
        before = flow.plan_again_facts(view["request_id"])
        self.connect_planner()
        status, body = self.intent("request.plan_again", view["request_id"])
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        after = flow.plan_again_facts(view["request_id"])
        self.assertEqual(before["epoch"] + 1, after["epoch"])
        self.assertNotEqual(before, after)
