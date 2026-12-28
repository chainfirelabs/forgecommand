"""Issue 224: answering a corrected plan's question with "other" and words makes a new corrected plan from those words.

* A corrected plan (made after a confirmed plan could not run) waits to be confirmed.  The person answers its question with their own words: the plan is replaced by a new one that was made with the
  words, and the decision is APPLIED only because that new plan exists.
* When the new plan cannot be made, the old plan keeps waiting, the decision stays open, and the answer says so.
* The first plan of a request and an ordinary direction behave as before.
"""
from __future__ import annotations

import json
import time
import unittest
from unittest import mock

from forgecommand.errors import ConductorError
from forgecommand.request_flow import PLAN_READY
from tests import fast_fixtures
from tests.test_decisions import DecisionWorld

WORDS = "Keep the change to one file"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CorrectedPlanWorld(DecisionWorld):
    """The decision world plus a confirmed request that was planned again (a corrected plan waits for confirmation)."""

    def flow(self):
        return self.service._requests()

    def wait_ready(self, request_id: str) -> dict:
        deadline = time.monotonic() + 10
        while True:
            record = self.flow()._load(request_id)      # (the stored state stays PLANNING; the plan's own status says when it is ready)
            status = self.plan(str(record["plan_id"]), self.people["alice-phone"])["status"]
            if status == "READY" or time.monotonic() > deadline:
                self.assertEqual("READY", status)
                self.assertEqual(PLAN_READY, self.flow()._view(record)["state"])
                return record
            time.sleep(0.05)

    def pending_for(self, plan_id: str) -> str:
        self.mirror()
        found = [item for item in self.decisions("PENDING") if item["source"] == "plan_confirmation" and item["source_ref"] == plan_id]
        self.assertEqual(1, len(found), self.decisions())
        return str(found[0]["decision_id"])

    def corrected_plan(self) -> tuple[str, str]:
        """Plan the confirmed request again; returns the corrected plan's id and its decision."""
        self.flow().replan(self.request_id, "alice-phone", False, self.task, ["The check failed; plan it again."], actor="test", automatic=False, human=True)
        record = self.wait_ready(self.request_id)
        self.assertIsInstance(record.get("previous"), dict)
        return str(record["plan_id"]), self.pending_for(str(record["plan_id"]))

    def plan_status(self, plan_id: str) -> str:
        return str(self.plan(plan_id, self.people["alice-phone"])["status"])


class CorrectedPlanAnswerTests(CorrectedPlanWorld):
    def test_other_words_make_a_new_corrected_plan_and_the_old_one_is_discarded(self) -> None:
        old_plan, decision = self.corrected_plan()
        plans = self.flow()._plans()
        with mock.patch.object(plans, "submit", wraps=plans.submit) as submit:
            status, body = self.intent("alice-phone", "decision.answer", decision, choice="other", text=WORDS)
        self.assertEqual(200, status, body)
        record = self.wait_ready(self.request_id)
        new_plan = str(record["plan_id"])
        self.assertNotEqual(old_plan, new_plan)
        self.assertIsInstance(record.get("previous"), dict)
        self.assertEqual("DISCARDED", self.plan_status(old_plan))
        self.assertEqual([("PENDING", None, None), ("ANSWERED", "other", WORDS), ("APPLIED", "other", WORDS)], self.events(decision))
        again = self.pending_for(new_plan)
        self.assertNotEqual(decision, again)
        self.assertEqual([("PENDING", None, None)], self.events(again))
        self.assertEqual(1, submit.call_count)
        self.assertIn(WORDS, " ".join(submit.call_args.kwargs["feedback"]))
        self.assertEqual(self.task, submit.call_args.kwargs["replaces"]["task_id"])

    def test_when_the_new_plan_cannot_be_made_the_old_plan_and_its_question_stay(self) -> None:
        old_plan, decision = self.corrected_plan()
        with mock.patch.object(self.flow()._plans(), "submit", side_effect=ConductorError("The planner is not available.")):
            status, body = self.intent("alice-phone", "decision.answer", decision, choice="other", text=WORDS)
        self.assertNotEqual(200, status, body)
        self.assertIn("plan again", json.dumps(body))
        self.assertEqual([("PENDING", None, None)], self.events(decision))
        self.assertEqual("READY", self.plan_status(old_plan))
        self.assertEqual(old_plan, self.flow()._load(self.request_id)["plan_id"])

    def test_confirm_still_works_after_the_new_plan_could_not_be_made(self) -> None:
        old_plan, decision = self.corrected_plan()
        with mock.patch.object(self.flow()._plans(), "submit", side_effect=ConductorError("The planner is not available.")):
            self.intent("alice-phone", "decision.answer", decision, choice="other", text=WORDS)
        digest = self.plan(old_plan, self.people["alice-phone"])["plan_digest"]
        status, _h, body = self.act("work.confirm", old_plan, {"plan_digest": digest}, self.people["alice-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)

    def test_discard_still_works_after_the_new_plan_could_not_be_made(self) -> None:
        old_plan, decision = self.corrected_plan()
        with mock.patch.object(self.flow()._plans(), "submit", side_effect=ConductorError("The planner is not available.")):
            self.intent("alice-phone", "decision.answer", decision, choice="other", text=WORDS)
        status, _h, body = self.act("work.discard", old_plan, {}, self.people["alice-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("DISCARDED", self.plan_status(old_plan))

    def test_an_ordinary_direction_on_a_corrected_plan_still_applies_at_the_next_step(self) -> None:
        old_plan, _decision = self.corrected_plan()
        status, body = self.intent("alice-phone", "request.direction", self.request_id, direction=WORDS)
        self.assertEqual(200, status, body)
        deadline = time.monotonic() + 10
        while True:
            rows = self.flow().directions.for_request(self.request_id)
            if rows[-1]["decision"] is not None or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertEqual("next_step", rows[-1]["decision"], rows[-1])
        self.assertEqual(old_plan, self.flow()._load(self.request_id)["plan_id"], "the corrected plan was not replaced")
        self.assertEqual("READY", self.plan_status(old_plan))


class FirstPlanAnswerTests(CorrectedPlanWorld):
    def test_other_words_on_a_first_plan_question_plan_again_as_before(self) -> None:
        request_id = self.waiting["request_id"]
        old_plan = self.waiting["plan"]["plan_id"]
        decision = self.pending_for(old_plan)
        status, body = self.intent("alice-phone", "decision.answer", decision, choice="other", text=WORDS)
        self.assertEqual(200, status, body)
        record = self.wait_ready(request_id)
        self.assertNotEqual(old_plan, record["plan_id"])
        self.assertIsNone(record.get("previous"))
        self.assertEqual([("PENDING", None, None), ("ANSWERED", "other", WORDS), ("APPLIED", "other", WORDS)], self.events(decision))
        self.assertEqual("DISCARDED", self.plan_status(old_plan))


if __name__ == "__main__":
    unittest.main()
