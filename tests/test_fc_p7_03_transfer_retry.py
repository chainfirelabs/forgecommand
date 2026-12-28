"""FC-P7-03: a remote result transfer that failed for the controller's own reason is retried a bounded number of times, a permanent rejection reaches rework on every path,
and a transfer that cannot finish on its own raises one visible alert naming the exact command."""
from __future__ import annotations

import json
import subprocess
from unittest.mock import patch

from forgecommand.operator_state import NEEDS_OPERATOR_ACTION, operator_view
from forgecommand.result_transfer import QuarantineImporter, TransferRejected
from forgecommand.result_transfer_controller import TRANSFER_ALERT_EVENT
from forgecommand.states import TaskState
from tests import fast_fixtures
from tests.test_result_transfer import TransferFixture


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class TransferRetryTests(TransferFixture):
    def setUp(self) -> None:
        super().setUp()
        with self.controller.db.transaction() as connection:      # the machine is a trusted one, so the controller fetches its result by itself
            connection.execute("DELETE FROM machine_identities WHERE machine_id='remote-one'")
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json) "
                               "VALUES('remote-one','SSH','APPROVED','PASSED','2026-10-01T00:00:00+00:00','2026-10-01T00:00:00+00:00','{}')")

    def _pass(self) -> dict:
        self.controller._auto_transfer_after = {}      # the pause between automatic tries has elapsed
        return self.controller.reconcile_runtime()["machine_reconciliation"]

    def _rejections(self) -> int:
        return len([name for name in self.events() if name == "REJECTED"])

    def _alerts(self) -> list:
        return self.controller.db.query("SELECT details_json,reason FROM audit_events WHERE event_type=?", (TRANSFER_ALERT_EVENT,))

    def _command(self) -> str:
        return f"forgecommand result transfer --attempt-id {self.attempt_id} --actor YOU --reason retry"

    def _task_state(self) -> str:
        return self.one("SELECT state FROM tasks")["state"]

    def _interrupt(self, result) -> None:
        result.fault = "drop"
        self.exit_with(result)
        self.assertEqual("INTERRUPTED", self.transfer()["outcome"])
        result.fault = None

    def test_a_transient_rejection_is_retried_after_the_pause_and_verifies_later(self) -> None:
        self.exit_with(self.build())
        with patch.object(QuarantineImporter, "verify_bundle", side_effect=OSError("disk unavailable")):
            self._pass()
            self.assertEqual(("REJECTED", "LOCAL_IO"), (self.transfer_row()["state"], self.transfer_row()["rejection_code"]))
            self.assertEqual(TaskState.RESULT_PENDING, self._task_state())
            self._pass()
            self.assertEqual(2, self._rejections())
        outcome = self._pass()
        self.assertEqual(1, len(outcome["transferred"]))
        self.assertEqual("VERIFIED", self.transfer_row()["state"])
        self.assertEqual([], self._alerts())

    def test_the_pause_still_holds_a_retry_back(self) -> None:
        self.exit_with(self.build())
        with patch.object(QuarantineImporter, "verify_bundle", side_effect=subprocess.TimeoutExpired(["git"], 300)):
            self._pass()
            self.controller.reconcile_runtime()
        self.assertEqual(1, self._rejections())

    def test_retries_stop_at_the_bound_with_one_alert_naming_the_command(self) -> None:
        self.exit_with(self.build())
        bound = self.controller.MAX_TRANSIENT_TRANSFER_REJECTIONS
        with patch.object(QuarantineImporter, "verify_bundle", side_effect=OSError("disk unavailable")):
            for _ in range(bound + 4):
                self._pass()
        self.assertEqual(bound, self._rejections())
        self.assertEqual(TaskState.RESULT_PENDING, self._task_state())
        alerts = self._alerts()
        self.assertEqual(1, len(alerts))
        self.assertIn(self._command(), alerts[0]["reason"])
        # RC-E3c: the sentence has plain words and no rejection code; the code stays in the details.
        self.assertIn("It tried 5 times and each try failed because of a problem on the controller.", alerts[0]["reason"])
        self.assertNotIn("LOCAL_IO", alerts[0]["reason"])
        self.assertEqual("LOCAL_IO", json.loads(alerts[0]["details_json"])["rejection_code"])
        # A restart does not reset the count (it is read from the durable events).
        del self.controller
        self.controller = self._open()
        self.controller.machine_adapter = self.adapter
        with patch.object(QuarantineImporter, "verify_bundle", side_effect=OSError("disk unavailable")):
            self._pass()
        self.assertEqual(bound, self._rejections())
        self.assertEqual(1, len(self._alerts()))
        # The alert reaches the person through the same attention classification `status` uses.
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = operator_view(connection)
        item = next(item for item in items if item["subject"] == f"task:{self.task_id}")
        self.assertEqual(NEEDS_OPERATOR_ACTION, item["state"])
        self.assertEqual(self._command(), item["next_action"])
        self.assertIn(self._command(), item["reason"])

    def test_a_leftover_branch_raises_one_alert_and_the_message_names_the_command(self) -> None:
        self.exit_with(self.build())
        branch = self.one("SELECT branch_name FROM worktrees")["branch_name"]
        subprocess.run(["git", "-C", str(self.repo), "branch", branch, self.remote.base], check=True, capture_output=True)
        for _ in range(3):
            self._pass()
        alerts = self._alerts()
        self.assertEqual(1, len(alerts))
        self.assertIn(self._command(), alerts[0]["reason"])
        self.assertIn("already exists without its worktree. Inspect it in the repository and delete it if it holds nothing you need.", alerts[0]["reason"])
        self.assertEqual(TaskState.RESULT_PENDING, self._task_state())

    def _assert_whole_sentences(self, message: str) -> None:
        """RC-E3c-REPAIR: the stored alert starts with a capital, names the transfer command once and ends every sentence with a full stop."""
        self.assertTrue(message[:1].isupper(), message)
        self.assertEqual(1, message.count(self._command()), message)
        self.assertEqual(1, message.count("run `"), message)
        self.assertNotIn(";", message)
        self.assertTrue(message.endswith("."), message)
        for sentence in message.split(". "):
            self.assertTrue(sentence[:1].isupper(), sentence)
        self.assertNotIn(".,", message)

    def test_the_retry_limit_alert_is_whole_sentences_with_the_command_once(self) -> None:
        self.exit_with(self.build())
        with patch.object(QuarantineImporter, "verify_bundle", side_effect=OSError("disk unavailable")):
            for _ in range(self.controller.MAX_TRANSIENT_TRANSFER_REJECTIONS + 2):
                self._pass()
        self._assert_whole_sentences(self._alerts()[0]["reason"])

    def test_the_auto_transfer_blocked_alert_is_whole_sentences_with_the_command_once(self) -> None:
        self.exit_with(self.build())
        branch = self.one("SELECT branch_name FROM worktrees")["branch_name"]
        subprocess.run(["git", "-C", str(self.repo), "branch", branch, self.remote.base], check=True, capture_output=True)
        self._pass()
        self._assert_whole_sentences(self._alerts()[0]["reason"])

    def test_the_restart_reconciliation_blocked_alert_is_whole_sentences_with_the_command_once(self) -> None:
        self._interrupt(self.build())
        branch = self.one("SELECT branch_name FROM worktrees")["branch_name"]
        subprocess.run(["git", "-C", str(self.repo), "branch", branch, self.remote.base], check=True, capture_output=True)
        self.controller.reconcile_result_transfers()
        self._assert_whole_sentences(self._alerts()[0]["reason"])

    def _assert_in_rework(self) -> None:
        self.assertEqual(TaskState.REWORK, self._task_state())
        self.assertEqual("RESULT_REJECTED", self.one("SELECT status FROM attempts")["status"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM leases")["state"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM capability_claims")["state"])

    def test_a_permanent_rejection_on_the_auto_path_goes_to_rework_and_is_not_retried(self) -> None:
        self.exit_with(self.build())
        with patch.object(type(self.controller), "_write_quarantined_tree", side_effect=TransferRejected("LOCAL_TREE_MISMATCH", "differs")):
            self._pass()
            self._assert_in_rework()
            self._pass()
        self.assertEqual(1, self._rejections())
        self.assertEqual([], self._alerts())

    def test_a_permanent_rejection_on_the_resume_path_goes_to_rework(self) -> None:
        self._interrupt(self.build())
        with patch.object(type(self.controller), "_write_quarantined_tree", side_effect=TransferRejected("LOCAL_TREE_MISMATCH", "differs")):
            self.assertEqual(["%s:REJECTED" % self.attempt_id], self.controller.reconcile_result_transfers())
        self._assert_in_rework()
        self.assertEqual("LOCAL_TREE_MISMATCH", self.transfer_row()["rejection_code"])

    def test_a_transient_rejection_on_the_resume_path_stays_pending_and_the_auto_path_retries_it(self) -> None:
        self._interrupt(self.build())
        with patch.object(QuarantineImporter, "verify_bundle", side_effect=OSError("disk unavailable")):
            self.assertEqual(["%s:REJECTED" % self.attempt_id], self.controller.reconcile_result_transfers())
        self.assertEqual(TaskState.RESULT_PENDING, self._task_state())
        self.assertEqual("ACTIVE", self.one("SELECT state FROM leases")["state"])
        outcome = self._pass()
        self.assertEqual(1, len(outcome["transferred"]))
        self.assertEqual("VERIFIED", self.transfer_row()["state"])

    def test_a_leftover_branch_on_the_resume_path_raises_the_alert_once(self) -> None:
        self._interrupt(self.build())
        branch = self.one("SELECT branch_name FROM worktrees")["branch_name"]
        subprocess.run(["git", "-C", str(self.repo), "branch", branch, self.remote.base], check=True, capture_output=True)
        self.controller.reconcile_result_transfers()
        self.controller.reconcile_result_transfers()
        self.assertEqual(1, len(self._alerts()))

    def test_an_earlier_attempts_alert_does_not_reach_the_current_attempt(self) -> None:
        self.exit_with(self.build())
        with self.controller.db.transaction() as connection:      # an earlier attempt of the same task (number 0) holds an alert from its own transfer
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                "SELECT 'older-attempt',task_id,0,'older-dispatch',base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,'FAILED' "
                "FROM attempts WHERE attempt_id=?", (self.attempt_id,))
            self.controller.db.audit(
                connection, actor="controller", event_type=TRANSFER_ALERT_EVENT, reason="earlier attempt", controller_version="test", policy_version="test",
                task_id=self.task_id, attempt_id="older-attempt",
                details={"command": "forgecommand result transfer --attempt-id older-attempt --actor YOU --reason retry", "message": "earlier attempt"})
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = operator_view(connection)
        item = next(item for item in items if item["subject"] == f"task:{self.task_id}")
        self.assertNotEqual(NEEDS_OPERATOR_ACTION, item["state"])
        self.assertNotIn("older-attempt", item["next_action"])
