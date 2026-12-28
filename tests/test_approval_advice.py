"""Stage 17b.1 (D-027, D-038): the approval recommender asks when work reaches the person's decision, and has no authority.

* It asks once for each exact candidate, in the background, and the advice is a stored row and a labelled block on the card.
* It never changes task state, never approves, never blocks, delays or hides Approve and Reject; approving works the same with advice, with "no recommendation", and with nothing.
* High-risk work shows it labelled "High risk: a person must decide".
* A cloud entry gets redacted text and is asked only while the cloud decision for the project allows it; an entry whose model did the work itself is skipped.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import Mock

from forgecommand import attention, approval_advice as advice_module
from forgecommand.approval_advice import Advice
from forgecommand.approval_advice_service import ApprovalAdviceService, candidate_digest, redact_value
from forgecommand.states import TaskState
from forgecommand.structured_agents import StructuredAgentMalformed, StructuredAgentUnavailable
from tests import fast_fixtures
from tests.job_world import entry
from tests.review_world import ReviewWorld
from tests.test_cloud_enforcement import CloudStates

SECRET = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def advice(recommendation: str = "approve", reason: str = "It does what the step asks.") -> Advice:
    return Advice(recommendation, (reason,), ("the changed files",))


class AdviceWorld(ReviewWorld):
    def setUp(self) -> None:
        super().setUp()
        CloudStates.put(self.db, "granted")
        self.controller.review_router = None
        self.entries: list = []
        self.routes = self.controller.job_routes()
        self.routes.entries = lambda job, **kwargs: list(self.entries) if job == "approval_recommender" else []     # the recommender list, built by the test
        self.service = ApprovalAdviceService(lambda: self.controller, jobs=self.routes, start_thread=lambda work: work())

    def waiting(self, task_id: str = "advice-task", **kwargs) -> dict:
        """A verified candidate that nobody reviewed automatically: it waits for a person."""
        receipt = self.candidate_attempt(task_id, **kwargs)
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]), outcome)
        return receipt

    def rows(self, task_id: str) -> list:
        return self.db.query("SELECT * FROM approval_advice WHERE task_id=? ORDER BY advice_id", (task_id,))

    def adapter(self, *replies) -> Mock:
        mock = Mock()
        mock.advise.side_effect = list(replies)
        return mock

    def card(self, task_id: str) -> dict:
        with self.db.transaction(immediate=False) as connection:
            return attention.approval_summary(connection, self.controller.settings, task_id, registry=self.controller.registry, git=self.controller.git)


class RunsOnReachingApprovalTests(AdviceWorld):
    def test_work_waiting_for_a_person_gets_advice_once_for_the_exact_candidate(self) -> None:
        receipt = self.waiting()
        cloud = self.adapter(advice("approve"))
        self.entries = [entry(0, cloud, cloud=True, identity="advisor-model")]
        self.assertEqual([receipt["task_id"]], self.service.pending())
        self.assertEqual(1, self.service.advise_pending(background=False))
        (row,) = self.rows(receipt["task_id"])
        self.assertEqual(("ADVICE", "approve", "conn-0", 0, 1), (row["status"], row["recommendation"], row["connection_id"], row["list_position"], row["cloud_route"]))
        self.assertEqual([], self.service.pending())                        # one recommendation per candidate digest
        self.assertEqual(0, self.service.advise_pending(background=False))
        cloud.advise.assert_called_once()
        events = self.db.query("SELECT details_json FROM audit_events WHERE event_type='APPROVAL_ADVICE_RECORDED'")
        self.assertEqual(1, len(events))
        self.assertNotIn("reasons", json.loads(events[0]["details_json"]))   # the audit trail keeps a bounded summary, not the advice text
        self.assertIn("approve:", json.loads(events[0]["details_json"])["summary"])

    def test_the_controllers_maintenance_cycle_asks_for_it(self) -> None:
        from forgecommand.service import run_maintenance_cycle
        receipt = self.waiting()
        adapter = self.adapter(advice("approve"))
        self.entries = [entry(0, adapter)]
        self.controller._approval_advice = self.service            # (the cycle starts the work on a thread; the test runs it inline)
        run_maintenance_cycle(self.controller)
        self.assertEqual(1, len(self.rows(receipt["task_id"])))
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))

    def test_a_new_candidate_gets_new_advice(self) -> None:
        receipt = self.waiting()
        adapter = self.adapter(advice("approve"), advice("needs_changes", "The second candidate changed."))
        self.entries = [entry(0, adapter)]
        self.service.advise(receipt["task_id"])
        row = self.db.query("SELECT * FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (receipt["task_id"],))[0]
        again = candidate_digest(receipt["task_id"], row["attempt_id"], row["base_sha"], "f" * 40)
        self.assertNotEqual(self.rows(receipt["task_id"])[0]["candidate_digest"], again)

    def test_the_advice_is_on_the_card_with_its_label_route_and_text(self) -> None:
        receipt = self.waiting()
        self.entries = [entry(0, self.adapter(advice("reject", "It subtracts instead of adding.")))]
        self.service.advise(receipt["task_id"])
        shown = self.card(receipt["task_id"])["advice"]
        self.assertEqual(("ADVICE", "Advice: a person decides", "reject", "conn-0"), (shown["status"], shown["label"], shown["recommendation"], shown["route"]))
        self.assertEqual(["It subtracts instead of adding."], shown["reasons"])
        self.assertFalse(shown["high_risk"])

    def test_high_risk_work_shows_the_advice_with_the_high_risk_label(self) -> None:
        receipt = self.waiting("advice-high")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET risk_class='HIGH' WHERE task_id=?", (receipt["task_id"],))
        self.entries = [entry(0, self.adapter(advice("approve")))]
        self.service.advise(receipt["task_id"])
        shown = self.card(receipt["task_id"])["advice"]
        self.assertEqual("High risk: a person must decide", shown["label"])
        self.assertTrue(shown["high_risk"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))


class NoAuthorityTests(AdviceWorld):
    def test_advice_changes_no_state_and_a_person_can_still_approve(self) -> None:
        receipt = self.waiting()
        self.entries = [entry(0, self.adapter(advice("reject", "Do not approve this.")))]
        before = self.task_state(receipt["task_id"])
        self.service.advise(receipt["task_id"])
        self.assertEqual(before, self.task_state(receipt["task_id"]))
        card = self.card(receipt["task_id"])
        self.assertEqual("reject", card["advice"]["recommendation"])
        self.assertTrue(card["verified"])                                             # the facts a person decides on are the controller's own
        self.controller.review_task(receipt["task_id"], "approve", "I read the change myself", actor="Alex")
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_APPROVED' AND task_id=?", (receipt["task_id"],))))   # approving against the advice works

    def test_with_nobody_to_ask_the_card_says_so_and_approving_works(self) -> None:
        receipt = self.waiting()
        self.entries = []
        self.service.advise(receipt["task_id"])
        (row,) = self.rows(receipt["task_id"])
        self.assertEqual("NONE", row["status"])
        shown = self.card(receipt["task_id"])["advice"]
        self.assertTrue(shown["words"].startswith("No recommendation: "))
        self.assertIn("no approval recommender is assigned", shown["words"])
        self.controller.review_task(receipt["task_id"], "approve", "No advice was available", actor="Alex")
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_APPROVED' AND task_id=?", (receipt["task_id"],))))

    def test_an_entry_that_is_down_or_answers_badly_falls_through_and_then_ends_in_no_recommendation(self) -> None:
        receipt = self.waiting()
        down, bad, good = (self.adapter(StructuredAgentUnavailable("not running")), self.adapter(StructuredAgentMalformed("not advice")), self.adapter(advice("approve")))
        self.entries = [entry(0, down), entry(1, bad), entry(2, good)]
        self.service.advise(receipt["task_id"])
        self.assertEqual("conn-2", self.rows(receipt["task_id"])[0]["connection_id"])
        other = self.waiting("advice-second")
        self.entries = [entry(0, self.adapter(StructuredAgentUnavailable("not running")))]
        self.service.advise(other["task_id"])
        (row,) = self.rows(other["task_id"])
        self.assertEqual("NONE", row["status"])
        self.assertIn("not running", row["note"])

    def test_a_failure_while_asking_never_raises_into_the_controller_cycle(self) -> None:
        receipt = self.waiting()
        broken = Mock()
        broken.advise.side_effect = RuntimeError("unexpected")
        self.entries = [entry(0, broken)]
        self.assertEqual(1, self.service.advise_pending(background=False))     # (the worker thread swallows it; the card simply has no advice)
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))


class BoundaryTests(AdviceWorld):
    def test_a_cloud_entry_is_asked_only_while_the_cloud_decision_allows_it_and_gets_redacted_text(self) -> None:
        receipt = self.waiting("advice-cloud")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET objective=? WHERE task_id=?", (f"Fix the build. My token is {SECRET}", receipt["task_id"]))
        cloud, local = self.adapter(advice("approve")), self.adapter(advice("approve"))
        local.advise.side_effect = lambda request: advice("needs_changes")
        self.entries = [entry(0, cloud, cloud=True, identity="cloud-advisor"), entry(1, local, identity="local-advisor")]
        self.service.advise(receipt["task_id"])
        sent = json.dumps(cloud.advise.call_args.args[0])
        self.assertNotIn(SECRET, sent)
        self.assertEqual("conn-0", self.rows(receipt["task_id"])[0]["connection_id"])
        # cloud connections off: the cloud entry is never called and the next entry answers
        second = self.waiting("advice-cloud-off")
        CloudStates.put(self.db, "off")
        cloud.advise.reset_mock()
        self.service.advise(second["task_id"])
        cloud.advise.assert_not_called()
        self.assertEqual(("conn-1", 0), (self.rows(second["task_id"])[0]["connection_id"], self.rows(second["task_id"])[0]["cloud_route"]))

    def test_an_advisor_whose_model_did_the_work_itself_is_skipped(self) -> None:
        receipt = self.waiting("advice-self")
        executor = json.loads(self.db.query("SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["result_packet_json"])["model_identity"]
        same, other = self.adapter(advice("approve")), self.adapter(advice("approve"))
        self.entries = [entry(0, same, identity=executor), entry(1, other, identity="another-model")]
        self.service.advise(receipt["task_id"])
        same.advise.assert_not_called()
        self.assertEqual("conn-1", self.rows(receipt["task_id"])[0]["connection_id"])

    def test_redaction_removes_secrets_from_every_string_in_a_request(self) -> None:
        self.assertNotIn(SECRET, json.dumps(redact_value({"a": [f"x {SECRET}"], "b": {"c": SECRET}})))


class FindingsTests(AdviceWorld):
    """F-074 S2, S3 and S6."""

    def test_work_planned_for_local_models_only_is_advised_on_by_local_models_only(self) -> None:
        receipt = self.waiting("advice-local")
        with self.db.transaction() as connection:
            connection.execute("UPDATE structured_invocations SET mode='LOCAL_ONLY' WHERE resulting_plan_id IN (SELECT plan_id FROM plan_nodes WHERE task_id=?)", (receipt["task_id"],))
        cloud, local = self.adapter(advice("approve")), self.adapter(advice("needs_changes"))
        self.entries = [entry(0, cloud, cloud=True, identity="cloud-advisor"), entry(1, local, identity="local-advisor")]
        self.assertTrue(self.service._planned_local_only(receipt["task_id"]))
        self.service.advise(receipt["task_id"])
        cloud.advise.assert_not_called()                      # cloud is allowed now, but this work was planned local-only
        row = self.rows(receipt["task_id"])[0]
        self.assertEqual(("conn-1", 0), (row["connection_id"], row["cloud_route"]))

    def test_the_text_sent_to_a_cloud_route_is_redacted_before_it_is_cut(self) -> None:
        receipt = self.waiting("advice-straddle")
        filler = "x" * (2000 - 13) + " "
        with self.db.transaction() as connection:           # the secret starts 12 characters before the 2,000-character cut
            connection.execute("UPDATE tasks SET objective=? WHERE task_id=?", (filler + SECRET + " and more words", receipt["task_id"]))
        cloud = self.adapter(advice("approve"))
        self.entries = [entry(0, cloud, cloud=True, identity="cloud-advisor")]
        self.service.advise(receipt["task_id"])
        sent = json.dumps(cloud.advise.call_args.args[0])
        self.assertNotIn(SECRET[:20], sent)                  # not even the fragment that fits before the cut
        self.assertNotIn(SECRET[:12], sent)
        local = self.waiting("advice-straddle-local")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET objective=? WHERE task_id=?", (filler + SECRET, local["task_id"]))
        mine = self.adapter(advice("approve"))
        self.entries = [entry(0, mine, identity="local-advisor")]
        self.service.advise(local["task_id"])
        self.assertIn(SECRET[:12], json.dumps(mine.advise.call_args.args[0]))      # a local model gets the text as it is

    def test_the_card_label_never_understates_the_risk(self) -> None:
        receipt = self.waiting("advice-label")
        self.entries = [entry(0, self.adapter(advice("approve")))]
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET risk_class='HIGH' WHERE task_id=?", (receipt["task_id"],))
        self.service.advise(receipt["task_id"])
        stored = self.rows(receipt["task_id"])[0]["risk_class"]
        self.assertIn(stored, {"HIGH", "CRITICAL"})
        with self.db.transaction() as connection:             # the declared risk is later lowered; the derived (stored) risk still decides the label
            connection.execute("UPDATE tasks SET risk_class='LOW' WHERE task_id=?", (receipt["task_id"],))
        shown = self.card(receipt["task_id"])["advice"]
        self.assertEqual("High risk: a person must decide", shown["label"])
        self.assertTrue(shown["high_risk"])
        low = self.waiting("advice-label-low")
        self.entries = [entry(0, self.adapter(advice("approve")))]
        self.service.advise(low["task_id"])
        self.assertEqual("Advice: a person decides", self.card(low["task_id"])["advice"]["label"])


class ContractTests(unittest.TestCase):
    def test_the_response_contract_accepts_three_fields_only_and_bounds_them(self) -> None:
        good = {"recommendation": "approve", "reasons": ["Fine."], "risks_checked": []}
        self.assertEqual("approve", advice_module.validate_advice_response(good).recommendation)
        for bad in ({**good, "extra": 1}, {**good, "recommendation": "merge"}, {**good, "reasons": []}, {**good, "reasons": ["x" * 401]}, {**good, "reasons": ["bad \x00 text"]}, [], "approve"):
            with self.assertRaises(StructuredAgentMalformed):
                advice_module.validate_advice_response(bad)

    def test_the_labels(self) -> None:
        self.assertEqual("Advice: a person decides", advice_module.label_for("LOW"))
        self.assertEqual("High risk: a person must decide", advice_module.label_for("CRITICAL"))


if __name__ == "__main__":
    unittest.main()


class ShutdownTests(unittest.TestCase):
    def test_stop_waits_for_an_advice_thread_recorded_but_not_yet_started(self) -> None:
        """MAINT-THREADS-STOP: the advice thread is started under the lock that records it, so a stop() in between waits for the start and joins a started thread; nothing starts afterwards."""
        from unittest.mock import patch
        from tests.test_job_callbacks import stop_between_record_and_start
        service = ApprovalAdviceService(lambda: None)
        with patch.object(service, "pending", return_value=["task-1"]), patch.object(service, "advise", return_value=None):
            late = stop_between_record_and_start(self, lambda: self.assertEqual(1, service.advise_pending()), service.stop, service, "_lock", "approval-advice")
            self.assertEqual(0, service.advise_pending())
        self.assertEqual([], late)
