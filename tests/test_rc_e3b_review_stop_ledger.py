"""RC-E3b: a part stopped for a person at review time, with no passed review, stays readable.

The saga must not write a verified-changed event for such a part.  The ledger
needs one passed review before it accepts that event, so writing it anyway
made the execution status unreadable.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import Mock

from forgecommand.errors import ConfigurationError
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SLOW_END_TO_END = True


class ReviewStopLedgerTests(EnvironmentAdvanceFixture):
    def _changed_candidate(self, **fleet_kwargs: object) -> str:
        execution_id, packet, result_path = self._bound_result_attempt(**fleet_kwargs)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        return execution_id

    def _types(self) -> list[str]:
        return [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")]

    def _assert_stopped_without_verified(self, execution_id: str) -> None:
        for _ in range(2):
            result = self.controller.environment_advance(execution_id)
            status = self.controller.environment_execution_status(execution_id)
            self.assertIsNotNone(status)
            self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.controller.db.query("SELECT state FROM tasks")[0]["state"])
            types = self._types()
            self.assertNotIn("NODE_VERIFIED_CHANGED", types)
            self.assertNotIn("REVIEW_PASSED", types)
            self.assertEqual(1, types.count("HUMAN_APPROVAL_REQUIRED"))
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", result[0].get("pending_gate"))
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_review_invocations WHERE decision='PASSED'"))

    def test_reviewer_endpoint_down_stops_for_a_person_and_stays_readable(self) -> None:
        execution_id = self._changed_candidate(reviewer=True)
        self.controller.environment_review_runner = Mock(side_effect=ConfigurationError("reviewer endpoint is down"))
        first = self.controller.environment_advance(execution_id)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", first[0]["review"]["outcome"])
        self._assert_stopped_without_verified(execution_id)

    def test_no_independent_reviewer_stops_for_a_person_and_stays_readable(self) -> None:
        execution_id = self._changed_candidate()
        first = self.controller.environment_advance(execution_id)
        self.assertEqual("NO_INDEPENDENT_QUALIFIED_REVIEWER", first[0]["review"]["reason"])
        self._assert_stopped_without_verified(execution_id)

    def test_unqualified_reviewer_stops_for_a_person_and_stays_readable(self) -> None:
        execution_id = self._changed_candidate(reviewer=True, qualified_reviewer=False)
        first = self.controller.environment_advance(execution_id)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", first[0]["review"]["outcome"])
        self._assert_stopped_without_verified(execution_id)

    def test_passed_review_still_writes_verified_changed_exactly_once(self) -> None:
        execution_id = self._changed_candidate(reviewer=True)
        self.controller.environment_review_runner = Mock(return_value={"decision": "PASS", "summary": "approved", "findings": [], "rework_instructions": []})
        self.controller.environment_advance(execution_id)
        self.controller.environment_advance(execution_id)
        self.controller.environment_execution_status(execution_id)
        types = self._types()
        self.assertEqual(1, types.count("REVIEW_PASSED"))
        self.assertEqual(1, types.count("NODE_VERIFIED_CHANGED"))
        self.assertEqual(1, types.count("HUMAN_APPROVAL_REQUIRED"))

    def test_the_tick_sweep_leaves_a_stopped_part_readable(self) -> None:
        execution_id = self._changed_candidate()
        self.controller.environment_advance(execution_id)
        self.controller.advance_environment_checks()
        self.controller.environment_execution_status(execution_id)
        self.assertNotIn("NODE_VERIFIED_CHANGED", self._types())


if __name__ == "__main__":
    unittest.main()
