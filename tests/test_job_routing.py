"""Stage 17b.1 (D-027, D-038): walking a job's ordered list of connections.

Skip reasons (not qualified, stale identity, expired, cloud not allowed, local only, operating policy, self-review), fall-through only on unavailability (never because of what a valid
answer says), high- and critical-risk planning using only the first entry that is not skipped, the gate read again before each entry, the end of every list, and the route evidence.
"""
from __future__ import annotations

import unittest
from unittest.mock import Mock

from forgecommand import agent_routing as routing
from forgecommand.agent_routing import NoRoute, PlannerRouter, ReviewRouter
from forgecommand.structured_agents import (
    Clarification, PlannerRequest, ReviewRequest, StructuredAgentMalformed, StructuredAgentRateLimited, StructuredAgentTimedOut, StructuredAgentUnavailable, StructuredReview,
)
from tests.job_world import advice_router, entry, planner_router, review_router

REQUEST = PlannerRequest("example/repo", "a" * 40, "Improve tests", {}, "2026-09-23T00:00:00+00:00")


def reviewer(identity: str) -> Mock:
    adapter = Mock()
    adapter.review.return_value = StructuredReview("PASS", "ok", (), ())
    adapter.model_identity = identity
    return adapter


class ListWalkTests(unittest.TestCase):
    def test_the_first_usable_entry_answers_and_nothing_else_is_asked(self) -> None:
        first, second = Mock(), Mock()
        first.complete.return_value = Clarification(("Which file?",))
        outcome = planner_router(first, second).complete(REQUEST, risk_class="LOW")
        self.assertEqual(Clarification(("Which file?",)), outcome.value)
        self.assertEqual((0, "conn-0", True), (outcome.entry.position, outcome.entry.connection_id, outcome.entry.cloud))
        second.complete.assert_not_called()
        self.assertEqual([], outcome.trace.skipped + outcome.trace.unavailable)

    def test_an_entry_falls_through_only_when_it_is_unavailable(self) -> None:
        for failure in (StructuredAgentUnavailable("down"), StructuredAgentRateLimited("quota"), StructuredAgentTimedOut("slow"), StructuredAgentMalformed("not the schema")):
            with self.subTest(type(failure).__name__):
                first, second = Mock(), Mock()
                first.complete.side_effect = failure
                second.complete.return_value = Clarification(("Which file?",))
                outcome = planner_router(first, second).complete(REQUEST, risk_class="MEDIUM")
                self.assertEqual("conn-1", outcome.entry.connection_id)
                self.assertEqual([("conn-0", type(failure).__name__)], [(item.connection_id, item.code) for item in outcome.trace.unavailable])

    def test_a_valid_answer_is_never_second_guessed(self) -> None:
        for decision in ("REWORK", "ESCALATE"):
            with self.subTest(decision):
                first, second = reviewer("example/one"), reviewer("example/two")
                first.review.return_value = StructuredReview(decision, "no", ("a problem",), ("fix it",) if decision == "REWORK" else ())
                outcome = review_router(first, second, identities=["example/one", "example/two"]).review(
                    ReviewRequest("p", "t", "a", "a" * 40, "b" * 40, "example/executor", {}), risk_class="LOW")
                self.assertEqual(decision, outcome.value.decision)
                second.review.assert_not_called()

    def test_high_and_critical_planning_uses_only_the_first_usable_entry_and_never_falls_through(self) -> None:
        for risk in ("HIGH", "CRITICAL"):
            with self.subTest(risk):
                first, second = Mock(), Mock()
                first.complete.side_effect = StructuredAgentRateLimited("quota")
                with self.assertRaises(NoRoute) as raised:
                    planner_router(first, second).complete(REQUEST, risk_class=risk)
                self.assertIn("first usable planner only", str(raised.exception))
                second.complete.assert_not_called()

    def test_high_risk_planning_takes_the_first_entry_that_is_not_skipped(self) -> None:
        skipped, usable = Mock(), Mock()
        usable.complete.return_value = Clarification(("Which file?",))
        router = PlannerRouter([entry(0, skipped, cloud=True), entry(1, usable)])
        outcome = router.complete(REQUEST, risk_class="HIGH", gate=lambda item: ("CLOUD_NOT_ALLOWED", "cloud not used") if item.cloud else None)
        self.assertEqual("conn-1", outcome.entry.connection_id)
        skipped.complete.assert_not_called()

    def test_an_unknown_risk_class_is_refused_before_any_call(self) -> None:
        adapter = Mock()
        with self.assertRaises(StructuredAgentMalformed):
            planner_router(adapter).complete(REQUEST, risk_class="UNKNOWN")
        adapter.complete.assert_not_called()

    def test_automated_review_stays_low_and_medium(self) -> None:
        adapter = reviewer("example/one")
        for risk in ("HIGH", "CRITICAL"):
            with self.assertRaises(StructuredAgentUnavailable):
                review_router(adapter).review(ReviewRequest("p", "t", "a", "a" * 40, "b" * 40, "example/executor", {}), risk_class=risk)
        adapter.review.assert_not_called()


class SkipReasonTests(unittest.TestCase):
    def test_every_skip_is_recorded_with_its_reason_and_no_call_is_made(self) -> None:
        adapters = [Mock(), Mock(), Mock(), Mock()]
        last = adapters[3]
        last.complete.return_value = Clarification(("Which file?",))
        reasons = {0: (routing.NOT_QUALIFIED, "it has not been qualified"), 1: (routing.STALE_IDENTITY, "its model changed"), 2: (routing.EXPIRED, "its qualification expired")}
        entries = [entry(index, adapter, ready=(lambda item, index=index: reasons[index]) if index in reasons else None) for index, adapter in enumerate(adapters)]
        outcome = PlannerRouter(entries).complete(REQUEST, risk_class="LOW")
        self.assertEqual("conn-3", outcome.entry.connection_id)
        self.assertEqual([(0, routing.NOT_QUALIFIED), (1, routing.STALE_IDENTITY), (2, routing.EXPIRED)], [(item.position, item.code) for item in outcome.trace.skipped])
        for adapter in adapters[:3]:
            adapter.complete.assert_not_called()

    def test_the_gate_is_read_immediately_before_each_entry(self) -> None:
        """A cloud decision that changes between two cloud entries is honoured by the second."""
        first, second, local = Mock(), Mock(), Mock()
        first.complete.side_effect = StructuredAgentUnavailable("down")
        local.complete.return_value = Clarification(("Which file?",))
        decisions = iter([True, False])
        asked = []

        def gate(item):
            if not item.cloud:
                return None
            asked.append(item.connection_id)
            return None if next(decisions) else (routing.CLOUD_NOT_ALLOWED, "cloud connections were turned off")
        outcome = PlannerRouter([entry(0, first, cloud=True), entry(1, second, cloud=True), entry(2, local)]).complete(REQUEST, risk_class="LOW", gate=gate)
        self.assertEqual(["conn-0", "conn-1"], asked)             # read once for each cloud entry, not once for the list
        self.assertEqual("conn-2", outcome.entry.connection_id)
        second.complete.assert_not_called()
        self.assertEqual([("conn-1", routing.CLOUD_NOT_ALLOWED)], [(item.connection_id, item.code) for item in outcome.trace.skipped])

    def test_high_risk_planning_stops_when_an_entry_cannot_be_identified_or_is_unknown_but_not_for_a_policy_or_a_durable_verdict(self) -> None:
        """F-074 S1: an entry whose identity cannot be read (or that is not a connection any more) says nothing about whether it is the model that was qualified, so a high-risk
        request stops there; a skip that is a verdict of policy, boundary or durable qualification is a skip, and the next entry is the first usable one."""
        for code in (routing.IDENTITY_UNREADABLE, routing.UNKNOWN_CONNECTION):
            for risk in ("HIGH", "CRITICAL"):
                with self.subTest(code=code, risk=risk):
                    first, second = Mock(), Mock()
                    second.complete.return_value = Clarification(("Which file?",))
                    entries = [entry(0, first, ready=lambda item, code=code: (code, "the tool could not be identified")), entry(1, second)]
                    with self.assertRaises(NoRoute) as raised:
                        PlannerRouter(entries).complete(REQUEST, risk_class=risk)
                    self.assertIn("never falls through", str(raised.exception))
                    self.assertEqual([code], [item.code for item in raised.exception.trace.skipped])
                    first.complete.assert_not_called()
                    second.complete.assert_not_called()
            with self.subTest(code=code, risk="MEDIUM"):             # lower risk moves on, as for any skip
                second = Mock()
                second.complete.return_value = Clarification(("Which file?",))
                outcome = PlannerRouter([entry(0, Mock(), ready=lambda item, code=code: (code, "x")), entry(1, second)]).complete(REQUEST, risk_class="MEDIUM")
                self.assertEqual("conn-1", outcome.entry.connection_id)
        for code in (routing.NOT_QUALIFIED, routing.STALE_IDENTITY, routing.EXPIRED, routing.POLICY_ALLOWLIST, routing.CLOUD_NOT_ALLOWED, routing.LOCAL_ONLY):
            with self.subTest(code=code, risk="HIGH"):
                second = Mock()
                second.complete.return_value = Clarification(("Which file?",))
                outcome = PlannerRouter([entry(0, Mock(), ready=lambda item, code=code: (code, "a verdict")), entry(1, second)]).complete(REQUEST, risk_class="HIGH")
                self.assertEqual("conn-1", outcome.entry.connection_id)

    def test_a_reviewer_whose_model_did_the_work_is_skipped(self) -> None:
        same, other = reviewer("vendor/example-model"), reviewer("vendor/another-model")
        outcome = review_router(same, other, identities=["vendor/example-model", "vendor/another-model"]).review(
            ReviewRequest("p", "t", "a", "a" * 40, "b" * 40, "vendor/example-model", {}), risk_class="LOW")
        self.assertEqual("conn-1", outcome.entry.connection_id)
        self.assertEqual([(0, routing.SELF_REVIEW)], [(item.position, item.code) for item in outcome.trace.skipped])
        same.review.assert_not_called()

    def test_an_advisor_whose_model_did_the_work_is_skipped(self) -> None:
        same = Mock()
        with self.assertRaises(NoRoute) as raised:
            advice_router(same).advise({}, executor_identity="example/model-0")
        self.assertEqual(routing.SELF_REVIEW, raised.exception.trace.skipped[0].code)
        same.advise.assert_not_called()


class EndOfListTests(unittest.TestCase):
    def test_an_empty_list_ends_with_a_person_in_plain_words_for_every_job(self) -> None:
        expectations = {
            "planner": ("No planner could plan this", "no planner is assigned", "forgecommand jobs assign planner"),
            "reviewer": ("No reviewer could review this", "no reviewer is assigned", "A person must review the work"),
            "approval_recommender": ("No recommendation", "no approval recommender is assigned", "You decide without advice"),
            "answerer": ("No answerer could answer this", "no answerer is assigned", "choose whether it is a question or work"),
        }
        calls = {
            "planner": lambda: PlannerRouter([]).complete(REQUEST, risk_class="LOW"),
            "reviewer": lambda: ReviewRouter([]).review(ReviewRequest("p", "t", "a", "a" * 40, "b" * 40, "example/executor", {}), risk_class="LOW"),
            "approval_recommender": lambda: advice_router().advise({}, executor_identity="x"),
            "answerer": lambda: routing.AnswerRouter([]).ask(lambda item: item),
        }
        for job, words in expectations.items():
            with self.subTest(job), self.assertRaises(NoRoute) as raised:
                calls[job]()
            for fragment in words:
                self.assertIn(fragment, str(raised.exception))
            self.assertEqual(job, raised.exception.job)

    def test_a_used_up_list_names_every_entry_and_why(self) -> None:
        first, second = Mock(), Mock()
        second.complete.side_effect = StructuredAgentUnavailable("the model is not running")
        router = PlannerRouter([entry(0, first, ready=lambda item: (routing.NOT_QUALIFIED, "it has not been qualified")), entry(1, second)])
        with self.assertRaises(NoRoute) as raised:
            router.complete(REQUEST, risk_class="LOW")
        message = str(raised.exception)
        self.assertIn("Not asked: conn-0: it has not been qualified", message)
        self.assertIn("The planner conn-1 could not be used: the model is not running", message)
        self.assertEqual("UNAVAILABLE_RUNTIME", raised.exception.failure_class.value)
        self.assertEqual("NO_ROUTE", raised.exception.trace.evidence()["outcome"])

    def test_the_evidence_names_the_used_entry_its_position_and_whether_it_is_a_cloud_route(self) -> None:
        first, second = Mock(), Mock()
        first.complete.side_effect = StructuredAgentUnavailable("down")
        second.complete.return_value = Clarification(("Which file?",))
        evidence = planner_router(first, second).complete(REQUEST, risk_class="LOW").trace.evidence()
        self.assertEqual(("USED", "conn-1", 1, False), (evidence["outcome"], evidence["connection_id"], evidence["list_position"], evidence["cloud_route"]))
        self.assertEqual(64, len(evidence["list_digest"]))
        self.assertEqual(["conn-0"], [item["connection_id"] for item in evidence["unavailable"]])

    def test_the_list_digest_follows_the_list_that_was_used(self) -> None:
        a, b = planner_router(Mock(), Mock()), planner_router(Mock())
        self.assertNotEqual(routing.list_digest(a.entries()), routing.list_digest(b.entries()))
        self.assertEqual(routing.list_digest(a.entries()), routing.list_digest(planner_router(Mock(), Mock()).entries()))

    def test_steering_walks_the_planner_list_and_skips_a_planner_that_cannot_answer(self) -> None:
        silent, answers = Mock(spec=["complete"]), Mock()
        answers.steer.return_value = '{"apply": "next_step", "reason": "ok"}'
        outcome = planner_router(silent, answers).steer({"direction": "go"}, timeout_seconds=5)
        self.assertEqual("conn-1", outcome.entry.connection_id)
        self.assertEqual([("conn-0")], [item.connection_id for item in outcome.trace.unavailable])
        with self.assertRaises(NoRoute):
            planner_router(silent).steer({}, timeout_seconds=5)


if __name__ == "__main__":
    unittest.main()
