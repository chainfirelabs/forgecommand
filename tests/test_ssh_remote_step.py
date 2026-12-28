"""Stage 18c: a step run end to end over an SSH session - the controller's real sessions, a real OpenSSH server the test starts (forced command, restrict, from=), the real worker code behind the
forced command, a stand-in agent and model endpoint - and a dropped session."""
from __future__ import annotations

import json
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import __version__
from tests.ssh_e2e import MACHINE, SshWorld, setUpModule  # noqa: F401


class SshStepTests(SshWorld):
    def test_an_ssh_machine_is_added_checked_approved_passes_its_test_job_and_runs_a_step_end_to_end(self) -> None:
        self.make_ready_ssh_machine()
        identity = self.machine_row()
        self.assertEqual(("SSH", "APPROVED", "PASSED", None), (identity["kind"], identity["state"], identity["qualification"], identity["token_id"]))
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM machine_certificates WHERE machine_id=?", (MACHINE,))[0][0], "an SSH machine has no certificate")
        standing = self.controller.ssh_machines.standing(MACHINE)
        self.assertTrue(standing["ready"], standing)
        self.assertEqual(["CHECK", "TEST"], [item["kind"] for item in self.controller.db.query("SELECT kind FROM ssh_checks WHERE machine_id=? ORDER BY check_id", (MACHINE,))])

        task_id = self.plan_step("ssh-step")
        self.assertTrue(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0].endswith(f"@{MACHINE}"))
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the result to come home verified over SSH")
        job = self.job(task_id)
        self.assertEqual(("STEP", MACHINE, "FINISHED"), (job["kind"], job["machine_id"], job["state"]))
        self.assertEqual({"packet", "bundle"}, {item["name"] for item in self.controller.db.query("SELECT name FROM worker_job_inputs WHERE job_id=?", (job["job_id"],))}, "the inputs came over the session")
        self.assertEqual({"packet", "bundle"}, {item["name"] for item in self.controller.db.query("SELECT name FROM worker_job_artifacts WHERE job_id=?", (job["job_id"],))}, "the result bundle came back over it")
        transfer = dict(self.controller.db.query("SELECT * FROM result_transfers")[0])
        self.assertTrue(transfer["quarantine_ref"].startswith("refs/forgecommand/quarantine/"))
        self.assertEqual(transfer["remote_tree_sha"], self.controller.git._git(Path(self.repo), "rev-parse", f"{transfer['local_candidate_sha']}^{{tree}}"))
        attempt_id = self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))[0][0]
        self.pump(lambda: len(self.controller.db.query("SELECT 1 FROM activity_events WHERE attempt_id=?", (attempt_id,))) >= 3, seconds=40, message="the activity to arrive over the session")
        events = self.controller.db.query("SELECT seq,event_type FROM activity_events WHERE attempt_id=? ORDER BY seq", (attempt_id,))
        self.assertEqual(list(range(1, len(events) + 1)), [item["seq"] for item in events], "no gaps")
        self.assertTrue({"message", "file_changed", "command_started", "check_result"} <= {item["event_type"] for item in events})
        self.pump(lambda: self.task_state(task_id) not in ("RESULT_PENDING", "RUNNING", "LEASED"), message="verification and review to begin")
        self.assertNotIn(self.task_state(task_id), ("REWORK", "STALLED", "FAILED"))
        verification = json.loads(self.controller.db.query("SELECT verification_json FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.assertEqual("VERIFIED", verification["status"], "verification ran on the controller's own re-created copy")
        self.assertEqual("remote", self.controller.db.query("SELECT source FROM activity_streams WHERE attempt_id=?", (attempt_id,))[0][0])

    def test_documents_go_only_to_a_machine_marked_managed_and_an_ssh_machine_is_no_exception(self) -> None:
        self.make_ready_ssh_machine(trust_zone="restricted")
        self.assertFalse(self.adapter.receives_documents(MACHINE))
        task_id = self.plan_step("ssh-no-documents")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the result to come home")
        self.assertEqual({"packet", "bundle"}, {item["name"] for item in self.controller.db.query("SELECT name FROM worker_job_inputs WHERE job_id=?", (self.job(task_id)["job_id"],))})

    def test_the_session_is_recorded_and_the_machine_is_marked_in_contact(self) -> None:
        self.make_ready_ssh_machine()
        row = self.session_row()
        self.assertEqual("CONNECTED", row["state"])
        self.assertEqual(__version__, row["worker_version"])      # (the real worker reports the product version)
        self.assertIsNotNone(self.machine_row()["last_contact_at"])
        self.assertTrue(self.adapter.session_open(MACHINE))


class DroppedSessionTests(SshWorld):
    lease_seconds = 6

    def setUp(self) -> None:
        super().setUp()
        patcher = patch("forgecommand.remote_dispatch.SILENT_MACHINE_SECONDS", 1)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch("forgecommand.ssh_sessions.MIN_BACKOFF_SECONDS", 1.0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def running_partial_step(self, name: str = "ssh-drop") -> tuple[str, str]:
        self.make_ready_ssh_machine()
        task_id = self.plan_step(name, "PARTIAL change then wait")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=? AND state='ACCEPTED'", (task_id,)) != [], message="the step to be accepted")
        job_id = self.job(task_id)["job_id"]
        return task_id, job_id

    def test_a_dropped_session_stops_the_agent_at_once_and_keeps_the_work_the_step_is_retried_elsewhere(self) -> None:
        task_id, job_id = self.running_partial_step()
        time.sleep(3)           # the agent has changed a file
        self.cut_session()
        self.pump(lambda: self.session_row()["state"] == "ENDED", seconds=30, message="the session to be recorded as ended")
        # the controller knows at once: the lease of what the machine was running ends now
        lease = self.controller.db.query("SELECT lease_expires_at FROM worker_jobs WHERE job_id=?", (job_id,))[0][0]
        self.assertLessEqual(lease, self.session_row()["ended_at"])
        self.pump(lambda: self.task_state(task_id) == "STALLED", seconds=90, message="the controller to declare the machine silent and stall the step")
        job = self.job(task_id)
        self.assertIn(job["state"], ("SILENT", "STOPPED"), "the controller moved on from the machine")
        ledger = self.worker_ledger_state(job_id)
        self.assertIn(ledger, ("FENCED", "STOPPED_UNDELIVERED", "RECOVERABLE", "STOPPED", "RELEASED"), "the worker stopped the agent itself when the stream ended")
        self.assertTrue(any((self.worker_root / "jobs" / job_id / "work").glob("feature.py")) or ledger == "RELEASED", "the working copy was kept")
        decision = dict(self.controller.db.query("SELECT * FROM retry_decisions WHERE task_id=?", (task_id,))[0])
        self.assertEqual("RETRY", decision["action"])
        self.assertEqual(0, len(self.controller.db.query("SELECT 1 FROM capability_claims WHERE state='ACTIVE'")), "the claim was released")
        self.pump(lambda: self.task_state(task_id) in ("QUEUED", "READY", "LEASED", "RUNNING"), message="the retry to start")
        self.pump(lambda: self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0] is not None, message="a capability")
        self.assertFalse(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0].endswith(f"@{MACHINE}"), "retried on another machine")
        # the session comes back by itself, hands over the partial work as recovered evidence, never as a result
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM recovered_work WHERE state='IMPORTED'") != [], seconds=90, message="the partial work to come back as recovered evidence")
        recovered = dict(self.controller.db.query("SELECT * FROM recovered_work")[0])
        self.assertEqual(["feature.py"], json.loads(recovered["changed_files_json"]))
        self.assertIsNone(self.controller.db.query("SELECT result_packet_json FROM attempts WHERE task_id=?", (task_id,))[0][0], "partial work is evidence, never a result")

    def test_a_dropped_session_comes_back_by_itself_with_a_new_record(self) -> None:
        self.make_ready_ssh_machine()
        first = self.session_row()["session_id"]
        self.cut_session()
        self.pump(lambda: self.session_row()["session_id"] != first and self.session_row()["state"] == "CONNECTED", seconds=60, message="a new session")
        rows = self.controller.db.query("SELECT state FROM ssh_sessions WHERE session_id=?", (first,))
        self.assertEqual("ENDED", rows[0]["state"])

    def worker_ledger_state(self, job_id: str) -> str | None:
        import sqlite3
        with sqlite3.connect(self.worker_root / "ledger.sqlite3") as connection:
            row = connection.execute("SELECT state FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        return None if row is None else row[0]


if __name__ == "__main__":
    unittest.main()
