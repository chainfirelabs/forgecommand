"""A controller-side fault while a worker's result is taken in is not the worker's rejected result.

Before: ``reconcile_runtime`` and ``recover`` caught every exception from ``ingest_result``/``verify_attempt`` and called ``_reject_result_artifact``, so a busy
database (``sqlite3.OperationalError: database is locked``) moved a good result to REWORK/RESULT_REJECTED and spent the attempt as a failed check.  Now only the
result's own fault (``PacketValidationError`` or another ``ConductorError``) rejects it; any other error is recorded as one CONTROLLER_PHASE_FAULT and the result is
left for the next tick.  Fakes only: no model, no network.
"""
from __future__ import annotations

import sqlite3
import subprocess
import unittest
from unittest.mock import patch

from forgecommand.errors import PacketValidationError
from forgecommand.packets import atomic_write_json
from tests import fast_fixtures
from tests.test_controller import ControllerTests

_OWN = ("test_a_busy_database_during_ingest_leaves_the_result_for_the_next_tick",
        "test_a_check_timeout_during_recovery_ingest_leaves_the_result",
        "test_a_bad_packet_is_still_rejected")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def load_tests(loader, _tests, _pattern):      # only this module's tests, not the inherited ControllerTests suite
    return unittest.TestSuite(ControllerFaultIsNotRejection(name) for name in _OWN)


class ControllerFaultIsNotRejection(ControllerTests):
    def published(self):
        receipt = self.dispatch_run_owned()
        path, packet, _worktree, _sha = self.commit_candidate(receipt)
        atomic_write_json(path, packet)      # the worker published a valid SUCCESS result with a real commit
        return receipt

    def states(self, receipt):
        c = self.controller
        task = c.db.query("SELECT state FROM tasks WHERE task_id=?", (receipt["task_id"],))[0][0]
        attempt = c.db.query("SELECT status FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0][0]
        return task, attempt

    def count(self, event_type, receipt=None):
        sql, args = "SELECT COUNT(*) FROM audit_events WHERE event_type=?", [event_type]
        if receipt is not None:
            sql, args = sql + " AND task_id=?", [event_type, receipt["task_id"]]
        return self.controller.db.query(sql, tuple(args))[0][0]

    def retry_decisions(self, receipt):
        return self.controller.db.query("SELECT COUNT(*) FROM retry_decisions WHERE task_id=?", (receipt["task_id"],))[0][0]

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_busy_database_during_ingest_leaves_the_result_for_the_next_tick(self, _healthy) -> None:
        receipt = self.published()
        before = self.states(receipt)
        with patch.object(self.controller, "ingest_result", side_effect=sqlite3.OperationalError("database is locked")):
            out = self.controller.reconcile_runtime()
        self.assertEqual([], out["rejected_results"])
        self.assertEqual(before, self.states(receipt), "a controller-side fault must not move the task or the attempt")
        self.assertEqual(0, self.count("RESULT_REJECTED", receipt))
        self.assertEqual(0, self.retry_decisions(receipt), "no attempt is spent on a controller-side fault")
        self.assertEqual(1, self.count("CONTROLLER_PHASE_FAULT"))
        out = self.controller.reconcile_runtime()      # the next tick takes the same result in
        self.assertIn(receipt["attempt_id"], out["ingested_results"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_check_timeout_during_recovery_ingest_leaves_the_result(self, _healthy) -> None:
        receipt = self.published()
        before = self.states(receipt)
        with patch.object(self.controller, "ingest_result", side_effect=subprocess.TimeoutExpired(["git"], 5)):
            recovery = self.controller.recover()
        self.assertEqual([], recovery["rejected_results"])
        self.assertEqual(before, self.states(receipt))
        self.assertEqual(0, self.count("RESULT_REJECTED", receipt))
        self.assertGreaterEqual(self.count("CONTROLLER_PHASE_FAULT"), 1)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_a_bad_packet_is_still_rejected(self, _healthy) -> None:
        receipt = self.published()
        with patch.object(self.controller, "ingest_result", side_effect=PacketValidationError("result packet is malformed")):
            out = self.controller.reconcile_runtime()
        self.assertEqual([receipt["attempt_id"]], out["rejected_results"])
        self.assertEqual(("REWORK", "RESULT_REJECTED"), self.states(receipt))
        self.assertEqual(1, self.count("RESULT_REJECTED", receipt))


if __name__ == "__main__":
    unittest.main()
