import json
import unittest
from datetime import UTC, datetime
from pathlib import Path

from forgecommand.failures import FailureClass, RetryAction, RetryPolicy


class RetryPolicyTests(unittest.TestCase):
    def setUp(self):
        body = json.loads(
            (Path(__file__).resolve().parents[1] / "config" / "retry-policy.json").read_text()
        )
        self.policy = RetryPolicy(body)
        self.now = datetime(2026, 9, 19, 12, tzinfo=UTC)

    def test_deferral_is_deterministic_and_budgeted(self):
        first = self.policy.decide(
            FailureClass.CAPACITY_EXHAUSTION,
            prior_retry_count=0, risk_class="LOW", now=self.now,
        )
        same = self.policy.decide(
            FailureClass.CAPACITY_EXHAUSTION,
            prior_retry_count=0, risk_class="LOW", now=self.now,
        )
        exhausted = self.policy.decide(
            FailureClass.CAPACITY_EXHAUSTION,
            prior_retry_count=5, risk_class="LOW", now=self.now,
        )

        self.assertEqual(first, same)
        self.assertEqual(first.action, RetryAction.DEFER)
        self.assertEqual(first.deferred_until, "2026-09-19T12:00:10+00:00")
        self.assertEqual(exhausted.action, RetryAction.FAIL)
        self.assertIsNone(exhausted.deferred_until)

    def test_critical_and_unknown_fail_closed(self):
        critical = self.policy.decide(
            FailureClass.TIMEOUT, prior_retry_count=0,
            risk_class="CRITICAL", now=self.now,
        )
        unknown = self.policy.decide(
            FailureClass.UNKNOWN_FAILURE, prior_retry_count=0,
            risk_class="LOW", now=self.now,
        )

        self.assertTrue(critical.approval_required)
        self.assertEqual(unknown.action, RetryAction.APPROVAL_REQUIRED)


if __name__ == "__main__":
    unittest.main()
