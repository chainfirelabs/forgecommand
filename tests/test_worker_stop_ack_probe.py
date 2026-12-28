"""FC-32.2a tester probe: gaps in the stop-notice acknowledgement tests (interrupt, refused notice, SILENT, scope of the stop ack, heartbeat states, a residual race)."""
from __future__ import annotations

import os
import shutil
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.remote_dispatch import InterruptPending
from forgecommand.worker.client import ControllerClient
from forgecommand.worker.executor import JobExecution
from tests.worker_e2e import E2EWorld, setUpModule  # noqa: F401

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class StopAckProbeTests(E2EWorld):
    lease_seconds = 30

    def running_step(self, name: str, goal: str) -> str:
        self.make_ready_machine()
        task_id = self.plan_step(name, goal)
        self.pump(lambda: self.job_state(task_id) == "ACCEPTED" and self.run_state(task_id) == "RUNNING", message="the agent to be running on the machine")
        return task_id

    def job_state(self, task_id: str) -> str | None:
        rows = self.controller.db.query("SELECT state FROM worker_jobs WHERE task_id=?", (task_id,))
        return None if not rows else str(rows[0]["state"])

    def worker_clock(self):
        """The test decides when the worker heartbeats (its own timer does nothing from here on)."""
        assert self.runner is not None
        tick = self.runner.heartbeat_once
        self.runner.heartbeat_once = lambda: None
        return tick

    def commands(self, job_id: str) -> list[str]:
        return [str(row["command"]) for row in self.controller.db.query("SELECT command FROM worker_job_commands WHERE job_id=? ORDER BY command_id", (job_id,))]

    def command_rows(self, job_id: str, command: str):
        return self.controller.db.query("SELECT command,delivered_at,acknowledged_at FROM worker_job_commands WHERE job_id=? AND command=?", (job_id, command))

    def stop_by(self, task_id: str, tick, *, how: str) -> str:
        job_id = self.job(task_id)["job_id"]
        if how == "cancel":
            self.controller.cancel_task(task_id)
        else:
            try:
                with patch.object(type(self.controller), "INTERRUPT_WAIT_SECONDS", 0.6):      # (the worker's clock is the test's: the controller must not wait out the lease for a heartbeat that only the test sends)
                    self.controller.interrupt_task(task_id)
            except InterruptPending:      # (the machine confirms the interrupt later; the stop is what is waited for)
                pass
        tick()
        self.pump(lambda: self.ledger_state(job_id) == "STOPPED" and self.job(task_id)["state"] == "STOPPED", message="the worker to report the agent stopped")
        return job_id

    # ---- 1. a clean interrupt (not cancel) gets no recover
    def test_a_clean_interrupt_gets_no_recover(self) -> None:
        task_id = self.running_step("probe-interrupt", "HANG until told to stop")
        tick = self.worker_clock()
        job_id = self.stop_by(task_id, tick, how="interrupt")
        job = self.worker_job(job_id)
        tick()
        self.assertEqual(("STOPPED", "interrupt"), (self.job(task_id)["state"], self.job(task_id)["stop_kind"]))
        self.assertEqual(["interrupt"], self.commands(job_id), "a clean interrupt is not answered with recover")
        self.assertFalse(job.needs_heartbeat())

    # ---- 2. a refused stop notice (non-200) keeps the acknowledgement and keeps heartbeating
    def test_a_refused_stop_notice_keeps_the_acknowledgement_and_the_heartbeat(self) -> None:
        task_id = self.running_step("probe-refused", "HANG until told to stop")
        tick = self.worker_clock()
        job_id = self.job(task_id)["job_id"]
        real_post = ControllerClient.post_json

        def refuse_the_stop_notice(client, path, body, *args, **kwargs):
            if path.endswith("/stopped"):
                return SimpleNamespace(status=409, json=lambda: {}, error=lambda: ("not_stoppable", "refused"))
            return real_post(client, path, body, *args, **kwargs)

        with patch.object(ControllerClient, "post_json", refuse_the_stop_notice):
            self.controller.cancel_task(task_id)
            tick()
            self.pump(lambda: self.ledger_state(job_id) == "STOPPED", message="the worker to finish its stop locally")
            job = self.worker_job(job_id)
            self.assertIn("cancel", job.pending_acks, "the controller did not take the stop notice, so the acknowledgement is kept")
            self.assertTrue(job.needs_heartbeat(), "the job keeps heartbeating until the command is acknowledged")
            tick()
        self.assertEqual(set(), job.pending_acks, "the acknowledgement was delivered on the heartbeat")
        self.assertIsNotNone(self.command_rows(job_id, "cancel")[0]["acknowledged_at"])

    # ---- 3. SILENT job unchanged: still gets recover on a holding heartbeat, and on a stopping heartbeat
    def silent_step(self, name: str) -> str:
        task_id = self.running_step(name, "HANG until told to stop")
        self.worker_clock()
        job_id = self.job(task_id)["job_id"]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='SILENT' WHERE job_id=?", (job_id,))
        return job_id

    def test_a_silent_step_is_still_asked_for_its_partial_work_on_a_holding_heartbeat(self) -> None:
        job_id = self.silent_step("probe-silent-holding")
        answer = self.service_heartbeat(self.machine_row(), job_id, "holding")
        self.assertEqual(["recover"], [item["command"] for item in answer["commands"]], "a silent step is asked for its partial work")

    def test_a_silent_step_is_still_asked_for_its_partial_work_on_a_stopping_heartbeat(self) -> None:
        job_id = self.silent_step("probe-silent-stopping")
        answer = self.service_heartbeat(self.machine_row(), job_id, "stopping")
        self.assertEqual(["recover"], [item["command"] for item in answer["commands"]], "a silent step still gets recover on a stopping heartbeat")

    def service_heartbeat(self, machine, job_id: str, state: str) -> dict:
        return self.service.heartbeat(machine, job_id, {"state": state})

    # ---- 4. part 4: holding and fenced heartbeats on a STOPPED job with nothing to hand over still get recover (one clean stop each)
    def stopped_job(self, name: str) -> str:
        task_id = self.running_step(name, "HANG until told to stop")
        tick = self.worker_clock()
        return self.stop_by(task_id, tick, how="cancel")

    def test_a_holding_heartbeat_on_a_stopped_job_with_nothing_to_hand_over_still_gets_recover(self) -> None:
        job_id = self.stopped_job("probe-holding")
        self.assertEqual([], [row for row in self.commands(job_id) if row == "recover"])
        answer = self.service_heartbeat(self.machine_row(), job_id, "holding")
        self.assertIn("recover", [item["command"] for item in answer["commands"]])

    def test_a_fenced_heartbeat_on_a_stopped_job_with_nothing_to_hand_over_still_gets_recover(self) -> None:
        job_id = self.stopped_job("probe-fenced")
        answer = self.service_heartbeat(self.machine_row(), job_id, "fenced")
        self.assertIn("recover", [item["command"] for item in answer["commands"]])

    # ---- 5. the stop notice acknowledges only this job's cancel/interrupt rows
    def test_a_stop_notice_acknowledges_only_its_own_jobs_stop_commands(self) -> None:
        task_id = self.running_step("probe-scope", "HANG until told to stop")
        self.worker_clock()
        job_id = self.job(task_id)["job_id"]
        with self.controller.db.transaction() as connection:
            for command in ("cancel", "recover", "release"):
                connection.execute("INSERT INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) VALUES(?,?,?,?,?)",
                                   (job_id, command, "2026-10-29T00:00:00Z", "probe", "probe"))
        self.service.stopped(self.machine_row(), job_id, {"proof": "probe stop notice", "kind": "cancel"})
        self.assertIsNotNone(self.command_rows(job_id, "cancel")[0]["acknowledged_at"], "this job's cancel is acknowledged by its stop notice")
        self.assertIsNotNone(self.command_rows(job_id, "cancel")[0]["delivered_at"])
        self.assertIsNone(self.command_rows(job_id, "recover")[0]["acknowledged_at"], "recover is not a stop command")
        self.assertIsNone(self.command_rows(job_id, "release")[0]["acknowledged_at"], "release is not a stop command")

    # ---- 6. residual race: a cancel applied by the heartbeat thread while the stop notice is being recorded
    def test_a_stale_cancel_applied_while_the_stop_is_being_recorded_is_not_asked_for_again(self) -> None:
        """Reproduces the window between the accepted notice (pending_acks drops cancel) and note("STOPPED"): a heartbeat answer that was computed before the notice
        is applied there and re-adds cancel, so the job keeps heartbeating and the next heartbeat (holding) is answered with recover."""
        task_id = self.running_step("probe-race", "HANG until told to stop")
        tick = self.worker_clock()
        job_id = self.job(task_id)["job_id"]
        self.controller.cancel_task(task_id)
        tick()
        real_note = JobExecution.note
        injected: list[bool] = []

        def note_after_a_stale_answer(job, state, text=""):
            if state == "STOPPED" and not injected:
                injected.append(True)
                job.apply_commands([{"command": "cancel", "reason": "stale answer"}])
            return real_note(job, state, text)

        with patch.object(JobExecution, "note", note_after_a_stale_answer):
            self.pump(lambda: self.ledger_state(job_id) == "STOPPED" and self.job(task_id)["state"] == "STOPPED", message="the worker to report the agent stopped")
        self.assertEqual([True], injected)
        job = self.worker_job(job_id)
        self.assertFalse(job.needs_heartbeat(), "a stop that was acknowledged leaves nothing to heartbeat for")


if __name__ == "__main__":
    unittest.main()
