"""FC-22.3 (D-064): the environment execution saga honours a person's hold.

A held environment-node task starts nothing: the saga reports the node as held (a plain "blocked" reason, not a failure that ends the saga), writes no attempt, claim, worker, worktree, lease or
runtime row, and the next ``environment_advance`` after the release starts it.  The check is made before any preparation work, and again in the writer transaction that creates the attempt.
"""
from __future__ import annotations

import unittest
from unittest.mock import Mock, patch

from forgecommand import task_holds
from tests import fast_fixtures
from tests.environment_advance_fixture import EnvironmentAdvanceFixture

OWNED = ("attempts", "capability_claims", "workers", "worktrees", "branches", "leases", "runtime_runs", "environment_attempt_bindings")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class HeldEnvironmentNode(EnvironmentAdvanceFixture):
    def hold(self, task_id: str) -> None:
        task_holds.hold(self.controller, task_id, reason="wait for the design", actor="person")

    def release(self, task_id: str) -> None:
        task_holds.release(self.controller, task_id, actor="person")

    def task_of(self, execution_id: str) -> str:
        return str(self.controller.db.query("SELECT task_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]["task_id"])

    def start_mock(self) -> Mock:
        def fake_start(**kwargs):
            runtime = self.controller.db.query("SELECT * FROM runtime_runs")[0]
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING' WHERE runner_id=?", (runtime["runner_id"],))
            return "fake-session", None
        self.controller._start_acp_runtime = Mock(side_effect=fake_start)
        return self.controller._start_acp_runtime

    def assert_nothing_owned(self) -> None:
        for table in OWNED:
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)

    def test_a_held_node_is_reported_as_held_starts_nothing_and_starts_after_the_release(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        task_id = self.task_of(execution_id)
        start = self.start_mock()
        self.hold(task_id)
        result = self.controller.environment_advance(execution_id)
        self.assertEqual(["HELD_BY_PERSON"], result[0]["blocked"])
        self.assertEqual(task_holds.HELD_WORDS, result[0]["words"])
        start.assert_not_called()
        self.assert_nothing_owned()
        self.assertEqual("QUEUED", self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])
        self.assertNotEqual("FAILED", self.controller.environment_execution_status(execution_id)["state"])      # (the saga did not end)
        self.assertEqual(result, self.controller.environment_advance(execution_id))      # (and asking again changes nothing)
        self.release(task_id)
        resumed = self.controller.environment_advance(execution_id)
        self.assertEqual("fake-session", resumed[0]["session_id"])
        start.assert_called_once()
        self.assertEqual("STARTED", self.controller.environment_execution_status(execution_id)["state"])

    def test_a_hold_that_arrives_between_the_early_check_and_the_writer_transaction_creates_nothing(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        task_id = self.task_of(execution_id)
        start = self.start_mock()
        self.hold(task_id)
        real, calls = task_holds.is_held, []

        def early_check_sees_no_hold(connection, task):      # (the first look, the saga's early check, finds no hold; the writer transaction looks for itself)
            calls.append(task)
            return False if len(calls) == 1 else real(connection, task)
        with patch.object(task_holds, "is_held", side_effect=early_check_sees_no_hold):
            result = self.controller.environment_advance(execution_id)
        self.assertEqual(["HELD_BY_PERSON"], result[0]["blocked"])
        self.assertGreaterEqual(len(calls), 2)
        start.assert_not_called()
        self.assert_nothing_owned()
        self.assertEqual([], self.controller.db.query("SELECT * FROM environment_execution_events WHERE event_type IN ('NODE_RELEASED','ATTEMPT_BOUND')"))
        self.release(task_id)
        self.assertEqual("fake-session", self.controller.environment_advance(execution_id)[0]["session_id"])


if __name__ == "__main__":
    unittest.main()
