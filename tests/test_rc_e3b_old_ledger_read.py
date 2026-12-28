"""RC-E3b: an environment stopped before review by an older build stays readable.

The older build wrote NODE_VERIFIED_CHANGED for a part with no passed review. These tests
build that ledger by hand and check that reading it works, shows review_missing, and that
publication still refuses it. Any other broken ledger must still fail to read.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from forgecommand.errors import ConductorError, ConfigurationError
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OldLedgerReadTests(EnvironmentAdvanceFixture):
    def _stopped_part(self) -> tuple[str, dict]:
        execution_id, packet, result_path = self._bound_result_attempt()
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        self.controller.environment_advance(execution_id)
        node = self.controller.db.query("SELECT * FROM environment_execution_nodes WHERE node_kind='repository'")[0]
        return execution_id, node

    def _append_old_changed_event(self, execution_id: str, node) -> None:
        attempt_id = self.controller.db.query("SELECT attempt_id FROM attempts")[0]["attempt_id"]
        with self.controller.db.transaction() as connection:
            self.controller._append_environment_event(  # noqa: SLF001
                connection, execution_id=execution_id, event_type="NODE_VERIFIED_CHANGED", node_id=node["node_id"],
                task_id=node["task_id"], attempt_id=attempt_id, actor="tester", reason="old build")

    def test_old_stopped_part_reads_and_says_review_missing(self) -> None:
        execution_id, node = self._stopped_part()
        self._append_old_changed_event(execution_id, node)
        status = self.controller.environment_execution_status(execution_id)
        part = [item for item in status["nodes"] if item["node_id"] == node["node_id"]][0]
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", part["state"])
        self.assertTrue(part["review_missing"])
        self.assertEqual("No review ran for this part, so check the change yourself before you approve it.", part["review_note"])      # RC-E3c: the command line status says so
        before = self.controller.db.query("SELECT COUNT(*) AS n FROM environment_execution_events")[0]["n"]
        self.controller.environment_advance(execution_id)
        after = self.controller.db.query("SELECT COUNT(*) AS n FROM environment_execution_events")[0]["n"]
        self.assertEqual(before, after)

    def test_publication_still_refuses_the_old_stopped_part(self) -> None:
        execution_id, node = self._stopped_part()
        self._append_old_changed_event(execution_id, node)
        with self.assertRaisesRegex(ConductorError, "one passed independent review"):
            self.controller._publication_facts(execution_id, node["node_id"])  # noqa: SLF001

    def test_forged_ledgers_still_fail_to_read(self) -> None:
        execution_id, node = self._stopped_part()
        self._append_old_changed_event(execution_id, node)
        self._append_old_changed_event(execution_id, node)
        with self.assertRaises(ConfigurationError):
            self.controller.environment_execution_status(execution_id)

    def test_changed_event_with_task_in_another_state_still_fails_to_read(self) -> None:
        execution_id, node = self._stopped_part()
        self._append_old_changed_event(execution_id, node)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK' WHERE task_id=?", (node["task_id"],))
        with self.assertRaises(ConfigurationError):
            self.controller.environment_execution_status(execution_id)


if __name__ == "__main__":
    unittest.main()
