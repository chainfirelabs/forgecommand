"""RC-RUNNER-EXIT: an agent that ended with no result is tried again, a bounded number of times, and then waits for a person."""
from __future__ import annotations

import unittest
from datetime import UTC, datetime

from forgecommand.failures import (
    MISSING_RESULT_AUTOMATIC_RETRIES, FailureClass, RetryAction, RetryPolicy, explicit_rules,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)
COMPACT = {"schema_version": "1.0", "version": "workstation-v1", "rules": {}}


class NoResultRetryTests(unittest.TestCase):
    def decide(self, failure_class: str, prior: int, *, risk: str = "LOW", policy: dict | None = None):
        return RetryPolicy(policy or COMPACT).decide(failure_class, prior_retry_count=prior, risk_class=risk, now=NOW)

    def test_a_missing_result_is_tried_again_while_the_count_allows(self) -> None:
        for prior in range(MISSING_RESULT_AUTOMATIC_RETRIES):
            with self.subTest(prior=prior):
                decision = self.decide("MISSING_RESULT", prior)
                self.assertEqual(decision.action, RetryAction.RETRY)
                self.assertEqual(decision.retry_count, prior + 1)
                self.assertEqual(decision.deferred_until, "2026-01-01T00:00:05+00:00")

    def test_a_missing_result_stops_for_a_person_at_the_limit(self) -> None:
        decision = self.decide("MISSING_RESULT", MISSING_RESULT_AUTOMATIC_RETRIES)
        self.assertEqual(decision.action, RetryAction.FAIL)
        self.assertIn("retry budget exhausted", decision.reason)

    def test_every_other_class_still_fails_without_a_retry(self) -> None:
        for item in FailureClass:
            if item is FailureClass.MISSING_RESULT:
                continue
            with self.subTest(failure_class=item.value):
                decision = self.decide(item.value, 0)
                self.assertEqual(decision.action, RetryAction.FAIL)
                self.assertEqual(decision.reason, "failure class is not automatically retryable")

    def test_a_critical_step_still_asks_a_person(self) -> None:
        self.assertEqual(self.decide("MISSING_RESULT", 0, risk="CRITICAL").action, RetryAction.APPROVAL_REQUIRED)

    def test_an_explicit_rule_of_the_operator_wins_over_the_compact_default(self) -> None:
        rules = explicit_rules(COMPACT)
        rules["MISSING_RESULT"] = {"action": "FAIL", "max_retries": 0}
        decision = self.decide("MISSING_RESULT", 0, policy={"schema_version": "1.0", "version": "operator-v1", "rules": rules})
        self.assertEqual(decision.action, RetryAction.FAIL)


if __name__ == "__main__":
    unittest.main()
