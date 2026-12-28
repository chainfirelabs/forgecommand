"""R22-ADMIN-TRUTH: what the Policies card, its sheets and the previews say about retry rules and high-risk review, pinned against the code that decides it."""
from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime
from unittest.mock import Mock

from forgecommand import policy_admin as pa, timeline
from forgecommand.failures import FailureClass
from forgecommand.policy_store import RETRY, PolicyStore
from forgecommand.review_policy import parse_policy
from forgecommand.review_rules import RISK_TOO_HIGH, ReviewInputs, review_decision
from forgecommand.structured_agents import StructuredReview
from tests import fast_fixtures
from tests.job_world import LegacyReviewRouter
from tests.review_world import ReviewWorld
from tests.test_effective_policy_controller import OperatingProfileHelpers


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SharedRetryRuleTests(OperatingProfileHelpers, ReviewWorld):
    def change(self, failure_class: str, **params) -> None:
        admin = pa.PolicyAdmin(self.db)
        params = {"based_on": PolicyStore(self.db).heads()[RETRY], **params}
        admin.apply("set_retry", failure_class, params, via=pa.VIA_WORKSTATION, actor="local:1000", reason="a test")

    def decide_failure(self, receipt: dict, failure_class: FailureClass) -> dict:
        return self.controller.record_failure(task_id=receipt["task_id"], attempt_id=receipt["attempt_id"], failure_class=failure_class, reason="test", now=datetime.now(UTC))

    def test_a_new_shared_retry_rule_decides_a_failure_of_work_that_already_started(self) -> None:
        receipt = self.candidate_attempt("started-before")
        recorded = self.db.query("SELECT effective_policy_digest FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0][0]
        self.change("TIMEOUT", action="FAIL")
        decision = self.decide_failure(receipt, FailureClass.TIMEOUT)
        self.assertEqual(("FAIL", recorded), (decision["action"], decision["effective_policy_digest"]), "the attempt keeps its recorded policy, the shared rule is today's")

    def test_the_retry_number_counts_every_automatic_retry_of_the_task_whatever_failed(self) -> None:
        self.change("TIMEOUT", action="RETRY", max_retries=5, delays=[1])
        self.change("NETWORK_UNAVAILABLE", action="RETRY", max_retries=1, delays=[1])
        receipt = self.candidate_attempt("counted")
        self.assertEqual("RETRY", self.decide_failure(receipt, FailureClass.TIMEOUT)["action"])
        decision = self.decide_failure(receipt, FailureClass.NETWORK_UNAVAILABLE)
        self.assertEqual("FAIL", decision["action"], "the one automatic retry was used by another kind of failure, so this kind gets none and the task fails")
        self.assertIn("retry budget exhausted", decision["reason"])

    def test_the_retry_number_is_not_used_by_fail_or_ask_a_person(self) -> None:
        for index, (action, expected) in enumerate((("FAIL", "FAIL"), ("APPROVAL_REQUIRED", "APPROVAL_REQUIRED"))):
            with self.subTest(action=action):
                self.change("TIMEOUT", action=action, max_retries=5)
                self.assertEqual(expected, self.decide_failure(self.candidate_attempt(f"unused-{index}"), FailureClass.TIMEOUT)["action"])

    def test_the_preview_of_a_shared_retry_change_says_it_reaches_started_work(self) -> None:
        admin = pa.PolicyAdmin(self.db)
        heads = PolicyStore(self.db).heads()
        shared = " ".join(admin.plan("set_retry", "TIMEOUT", {"based_on": heads[RETRY], "max_retries": 1}, via=pa.VIA_WORKSTATION).notes)
        self.assertIn("also applies to work that already started", shared)
        self.assertNotIn("new work only", shared)
        document = json.loads(json.dumps(PolicyStore(self.db).current(RETRY).document))
        document["rules"]["TIMEOUT"] = {"action": "FAIL", "max_retries": 0}
        imported = " ".join(admin.plan_import(document, via=pa.VIA_WORKSTATION).notes)
        self.assertIn("also applies to work that already started", imported)
        self.assertNotIn("new work only", imported)
        event = {"audit_id": 1, "event_type": "POLICY_VERSION_RECORDED", "repository_id": None, "task_id": None, "occurred_at": "t", "details_json": "{}"}
        self.assertNotIn("new work only", timeline.describe(event)["sentence"])


class HighRiskReviewTests(ReviewWorld):
    def test_a_rule_for_high_risk_never_reviews_it_automatically(self) -> None:
        rule = self.rule("high", "CROSS_MODEL", match={"risk": ["HIGH", "CRITICAL"]})
        policy = parse_policy({"schema_version": "1.0", "policy_id": "p", "version": "1", "rules": [rule]})
        for risk in ("HIGH", "CRITICAL"):
            decision = review_decision(ReviewInputs(
                trust_refusal=None, declared_risk=risk, derived_risk=risk, policy=policy, policy_error="", effective_trusted=True, effective_error="",
                review_policy_unchanged=True, minimum_review_mode=None, model_review_required=False, allow_no_model_review=False, profile_permits_no_model_review=False,
                task_kind="implementation", repository_id="example/forgecommand", file_count=1, byte_count=1, checks="passing"))
            self.assertEqual(RISK_TOO_HIGH, decision.reason_code, risk)

    def test_a_change_that_touches_a_high_risk_file_goes_to_a_person_under_a_rule_that_covers_it(self) -> None:
        self.set_policy([self.rule("all", "CROSS_MODEL", match={"risk": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]})])
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview("PASS", "bounded review", (), ()), "CODEX", "example-model")
        router.review = Mock(side_effect=AssertionError("no model may review a HIGH change"))
        self.controller.review_router = router
        receipt = self.candidate_attempt("touches-auth", path="auth_notes.txt")
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.assertEqual(0, router.legacy.call_count)


if __name__ == "__main__":
    unittest.main()
