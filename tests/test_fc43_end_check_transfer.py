"""FC-43b1: the remote-transfer arrival settles the end check in the same way as ``ingest_result`` (see ``tests/test_fc43_end_check.py`` for the reading itself).

A separate module because the transfer fixture needs the module-level database set-up of ``tests/test_result_transfer.py``.  No live root, port 8765, 8766 or 8000.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from forgecommand import end_check
from forgecommand.states import TaskState
from tests.test_result_transfer import TransferFixture, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)


class RemoteTransferTests(TransferFixture):
    """The remote-transfer arrival settles in the same way.  That fixture's dispatch is not qualified, so its PENDING row is observed with a canned reading; the reading itself is the subject of
    the tests above, the transaction around it is the subject here."""

    def check(self) -> end_check.EndCheck:
        return end_check.EndCheck(self.attempt_id, "endpoint-remote", "fleet-remote", "CHANGED", differing=("config_digest",), observed=(("config_digest", "a" * 64),))

    def count(self, sql: str, *args: object) -> int:
        return int(self.one(sql, args)[0])

    def test_the_transfer_arrival_settles_holds_records_and_sends_the_task_back_in_its_transaction(self) -> None:
        self.exit_with(self.build())
        self.assertEqual("PENDING", self.one("SELECT outcome FROM attempt_end_checks WHERE attempt_id=?", (self.attempt_id,))["outcome"])
        with patch.object(type(self.controller), "_observe_end_check", return_value=self.check()) as observed:
            summary = self.transfer()
        observed.assert_called_once_with(self.attempt_id)
        self.assertEqual("VERIFIED", summary["outcome"])
        self.assertEqual("CHANGED", self.one("SELECT outcome FROM attempt_end_checks WHERE attempt_id=?", (self.attempt_id,))["outcome"])
        self.assertEqual(TaskState.REWORK, self.one("SELECT state FROM tasks")["state"])
        self.assertIsNotNone(self.one("SELECT result_packet_json FROM attempts WHERE attempt_id=?", (self.attempt_id,))["result_packet_json"])      # the evidence stays
        self.assertIsNone(self.transfer_row()["local_candidate_sha"])      # but no controller candidate is minted from it
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM audit_events WHERE event_type=?", end_check.CHANGED_EVENT))
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM retry_decisions WHERE attempt_id=? AND failure_class='UNAVAILABLE_INFERENCE_ENDPOINT'", self.attempt_id))
        held = self.one("SELECT source,reason_code FROM endpoint_holds WHERE endpoint_id='endpoint-remote'")
        self.assertEqual(("end_check", "MODEL_CHANGED_DURING_ATTEMPT"), (held["source"], held["reason_code"]))
        again = self.transfer()      # a repeated transfer finds the settled row and does nothing more
        self.assertEqual("VERIFIED", again["outcome"])
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM audit_events WHERE event_type=?", end_check.CHANGED_EVENT))
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM retry_decisions WHERE attempt_id=?", self.attempt_id))

    def test_a_crash_after_the_task_was_sent_back_is_finished_on_restart_without_a_candidate(self) -> None:
        self.exit_with(self.build())
        with patch.object(type(self.controller), "_observe_end_check", return_value=self.check()):
            real = type(self.controller)._transfer_event

            def crash_when_verified(connection, transfer_id, event_type, state, detail, actor):
                if event_type == "VERIFIED":      # (only the last step of the transfer crashes: the arrival itself has already been committed)
                    raise RuntimeError("controller crashed")
                return real(connection, transfer_id, event_type, state, detail, actor)
            with patch.object(type(self.controller), "_transfer_event", staticmethod(crash_when_verified)):
                with self.assertRaises(RuntimeError):
                    self.transfer()
        self.assertEqual(TaskState.REWORK, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("CHANGED", self.one("SELECT outcome FROM attempt_end_checks WHERE attempt_id=?", (self.attempt_id,))["outcome"])
        del self.controller      # a controller restart over the same database
        self.controller = self._open()
        self.controller.machine_adapter = self.adapter
        self.assertEqual([f"{self.attempt_id}:VERIFIED"], self.controller.reconcile_result_transfers())
        self.assertIsNone(self.transfer_row()["local_candidate_sha"])
        self.assertEqual(TaskState.REWORK, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM retry_decisions WHERE attempt_id=?", self.attempt_id))

    def test_a_matching_reading_leaves_the_task_at_result_pending_and_mints_the_candidate(self) -> None:
        self.exit_with(self.build())
        match = end_check.EndCheck(self.attempt_id, "endpoint-remote", "fleet-remote", "MATCH", observed=(("config_digest", "a" * 64),))
        with patch.object(type(self.controller), "_observe_end_check", return_value=match):
            self.assertEqual("VERIFIED", self.transfer()["outcome"])
        self.assertEqual("MATCH", self.one("SELECT outcome FROM attempt_end_checks WHERE attempt_id=?", (self.attempt_id,))["outcome"])
        self.assertEqual(TaskState.RESULT_PENDING, self.one("SELECT state FROM tasks")["state"])
        self.assertIsNotNone(self.transfer_row()["local_candidate_sha"])
        self.assertEqual(0, self.count("SELECT COUNT(*) FROM endpoint_holds"))


if __name__ == "__main__":
    unittest.main()
