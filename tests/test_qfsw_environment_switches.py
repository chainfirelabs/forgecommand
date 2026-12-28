"""QF-SW: the environment execution path obeys the persistent controller switches, as dispatch does.

With ``paused``, ``workers_drain`` or ``emergency_stop`` on, ``environment_advance`` starts no new node: it reports CONTROLLER_SWITCH (not a failure; the task stays queued), writes no attempt,
claim, worker, worktree, lease, runtime or environment event row and creates no worktree directory, and the next pass after the switch is off starts the node.  The check is made again on the writer
snapshot.  Only new ownership is blocked: the result of an attempt that is already running is still recorded while a switch is on.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand import environment_saga
from tests import fast_fixtures
from tests.environment_advance_fixture import EnvironmentAdvanceFixture

OWNED = ("attempts", "capability_claims", "workers", "worktrees", "branches", "leases", "runtime_runs", "environment_attempt_bindings", "environment_execution_events")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class EnvironmentSwitches(EnvironmentAdvanceFixture):
    def counts(self) -> dict[str, int]:
        return {table: len(self.controller.db.query(f"SELECT 1 FROM {table}")) for table in OWNED}

    def worktree_dirs(self) -> list[str]:
        root = Path(self.controller.settings.worktrees_dir)
        return sorted(str(p) for p in root.rglob("attempt-*")) if root.exists() else []      # (the per-attempt directory; an empty parent directory may remain, as for any refused start)

    def start_mock(self) -> Mock:
        def fake_start(**kwargs):
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING' WHERE runner_id=?", (kwargs["runner_id"],))
            return "fake-session", None
        self.controller._start_acp_runtime = Mock(side_effect=fake_start)
        return self.controller._start_acp_runtime

    def assert_switch_report(self, result: list, key: str, execution_id: str) -> None:
        self.assertEqual(1, len(result))
        self.assertEqual(["CONTROLLER_SWITCH"], result[0]["blocked"])
        self.assertEqual(key, result[0]["switch"])
        self.assertEqual(execution_id, result[0]["execution_id"])
        self.assertEqual(environment_saga.CONTROLLER_SWITCH_WORDS[key], result[0]["words"])

    def test_each_switch_blocks_new_environment_work_and_clearing_it_starts_the_node(self) -> None:
        for key in ("paused", "workers_drain", "emergency_stop"):
            with self.subTest(switch=key):
                self.tearDown()
                self.setUp()
                execution_id = self._queued_execution()
                self._activate_eligible_fleet()
                task_id = str(self.controller.db.query("SELECT task_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]["task_id"])
                start = self.start_mock()
                before, dirs = self.counts(), self.worktree_dirs()
                self.controller.set_switch(key, True, actor="administrator", reason="test")
                result = self.controller.environment_advance(execution_id)
                self.assert_switch_report(result, key, execution_id)
                self.assertEqual(before, self.counts())
                self.assertEqual(dirs, self.worktree_dirs())
                start.assert_not_called()
                self.assertEqual("QUEUED", self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
                self.assertNotEqual("FAILED", self.controller.environment_execution_status(execution_id)["state"])
                self.controller.set_switch(key, False, actor="administrator", reason="test")
                resumed = self.controller.environment_advance(execution_id)
                self.assertEqual("fake-session", resumed[0]["session_id"])
                start.assert_called_once()
                self.assertEqual(1, self.counts()["attempts"])
                self.assertEqual("STARTED", self.controller.environment_execution_status(execution_id)["state"])

    def test_a_switch_turned_on_between_the_early_check_and_the_writer_transaction_creates_nothing(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        start = self.start_mock()
        before, dirs = self.counts(), self.worktree_dirs()
        real, calls = environment_saga.controller_switch_on, []

        def early_check_sees_no_switch(connection):      # (the first look, the saga's early check, finds nothing; the writer transaction looks for itself)
            calls.append(1)
            if len(calls) == 1:
                self.controller.set_switch("emergency_stop", True, actor="administrator", reason="turned on in between")
                return None
            return real(connection)
        with patch.object(environment_saga, "controller_switch_on", side_effect=early_check_sees_no_switch):
            result = self.controller.environment_advance(execution_id)
        self.assertGreaterEqual(len(calls), 2)
        self.assert_switch_report(result, "emergency_stop", execution_id)
        start.assert_not_called()
        self.assertEqual(before, self.counts())
        self.assertEqual(dirs, self.worktree_dirs())
        self.controller.set_switch("emergency_stop", False, actor="administrator", reason="off")
        self.assertEqual("fake-session", self.controller.environment_advance(execution_id)[0]["session_id"])

    def test_the_result_of_an_attempt_that_is_already_running_is_still_recorded_while_a_switch_is_on(self) -> None:
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (attempt["attempt_id"],))[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=attempt["base_sha"], changed_files=["src/fixture.py"])))
        self.controller.environment_review_runner = Mock(return_value={"decision": "PASS", "summary": "approved", "findings": [], "rework_instructions": []})
        self.controller.set_switch("workers_drain", True, actor="administrator", reason="test")      # (paused and emergency_stop also stop integration, which is its own existing rule)
        result = self.controller.environment_advance(execution_id)
        self.assertTrue(result[0].get("result_reconciled"), result)
        self.assertNotIn("CONTROLLER_SWITCH", [word for item in result for word in item.get("blocked", [])])
        self.assertEqual(1, self.counts()["attempts"])      # (no second attempt was created)

    def test_recovery_reconciliation_cannot_reach_new_ownership(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        self.start_mock()
        before = self.counts()
        self.assertEqual([], self.controller.environment_advance(execution_id, _allow_launch=False))      # (recovery's call returns before any root is prepared, with or without a switch)
        self.controller.set_switch("emergency_stop", True, actor="administrator", reason="test")
        self.assertEqual([], self.controller.environment_advance(execution_id, _allow_launch=False))
        self.assertEqual(before, self.counts())


if __name__ == "__main__":
    unittest.main()
