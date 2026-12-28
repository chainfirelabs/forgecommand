"""ECO-D-239: ``environment advance`` launches nothing unless the environment is STARTED, and skips parts that are not queued.

Before this rule a canceled part was still handed to root preparation.  When the canceled part sorted first the
writer refused it and the whole call raised, so no other part started; when it sorted later the other queued parts
started even though the environment as a whole was canceled.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import Mock, patch

from tests import fast_fixtures
from tests.environment_advance_fixture import EnvironmentAdvanceFixture


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _node(node_id: str) -> dict:
    return {"node_id": node_id, "payload_json": json.dumps({"node": {"depends_on": []}})}


class EnvironmentAdvanceStartedGateTests(EnvironmentAdvanceFixture):
    def _advance_with(self, execution_state: str, node_states: dict[str, str]) -> list[dict]:
        """Advance a stand-in execution whose ledger status is ``execution_state`` with these part states."""
        nodes = [_node(node_id) for node_id in sorted(node_states)]
        original_query = self.controller.db.query

        def query(sql, params=()):
            if "FROM environment_execution_nodes WHERE execution_id=? AND node_kind='repository'" in sql:
                return nodes
            if "FROM environment_attempt_bindings b JOIN attempts" in sql:
                return []
            return original_query(sql, params)
        available = {"availability": "AVAILABLE", "reason_codes": [], "task_packet_context": {"dependency_evidence": []}}
        self.controller.environment_execution_status = Mock(return_value={
            "state": execution_state,
            "nodes": [{"node_id": node_id, "state": state} for node_id, state in node_states.items()],
        })
        self.controller.environment_eligibility = Mock(return_value=available)
        self.controller._environment_dependency_evidence = Mock(return_value=([], []))  # noqa: SLF001 - stand-in nodes are not stored rows
        self.controller._environment_checkout_moved = Mock(return_value=None)  # noqa: SLF001 - stand-in nodes are not stored rows
        self.controller._prepare_environment_root = Mock(  # noqa: SLF001 - records which parts the call tried to start
            side_effect=lambda _execution_id, node, *_args, **_kwargs: {"node_id": node["node_id"], "attempt_id": "attempt-" + node["node_id"]},
        )
        with patch.object(self.controller.db, "query", side_effect=query):
            return self.controller.environment_advance("execution-fixture")

    def _prepared_parts(self) -> list[str]:
        return [call.args[1]["node_id"] for call in self.controller._prepare_environment_root.call_args_list]  # noqa: SLF001 - the stand-in set above

    def test_canceled_environment_with_the_canceled_part_sorting_first_starts_nothing(self) -> None:
        result = self._advance_with("CANCELED", {"a-canceled": "CANCELED", "b-queued": "QUEUED"})
        self.assertEqual([], result)
        self.assertEqual([], self._prepared_parts())

    def test_canceled_environment_with_the_canceled_part_sorting_last_starts_nothing(self) -> None:
        result = self._advance_with("CANCELED", {"a-queued": "QUEUED", "z-canceled": "CANCELED"})
        self.assertEqual([], result)
        self.assertEqual([], self._prepared_parts())

    def test_completed_environment_starts_nothing(self) -> None:
        self.assertEqual([], self._advance_with("COMPLETED_NO_CHANGE", {"a-queued": "QUEUED"}))
        self.assertEqual([], self._prepared_parts())

    def test_started_environment_skips_parts_that_are_not_queued(self) -> None:
        result = self._advance_with("STARTED", {
            "a-canceled": "CANCELED", "b-queued": "QUEUED", "c-blocked": "UNSATISFIED_PRECONDITION",
            "d-exhausted": "REPAIR_EXHAUSTED", "e-queued": "QUEUED",
        })
        self.assertEqual(["b-queued", "e-queued"], self._prepared_parts())
        self.assertEqual(["attempt-b-queued", "attempt-e-queued"], [entry["attempt_id"] for entry in result])

    def test_real_canceled_part_is_not_prepared_and_the_call_does_not_raise(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        task_id = self.controller.db.query(
            "SELECT task_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,),
        )[0]["task_id"]
        self.controller.cancel_task(task_id)
        self.controller._start_acp_runtime = Mock(side_effect=AssertionError("a canceled environment must not launch"))  # noqa: SLF001 - launch seam

        result = self.controller.environment_advance(execution_id)

        self.assertEqual([], result)
        self.controller._start_acp_runtime.assert_not_called()  # noqa: SLF001 - launch seam
        for table in ("attempts", "capability_claims", "worktrees", "runtime_runs", "environment_attempt_bindings"):
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)
        self.assertEqual("CANCELED", self.controller.environment_execution_status(execution_id)["state"])


if __name__ == "__main__":
    unittest.main()
