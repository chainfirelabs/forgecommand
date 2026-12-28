"""Stage 18a: cancel, interrupt, a machine that goes silent, the worker fencing itself, and partial work that comes back late - through the real worker on the controller's machine."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.controller import Controller
from forgecommand.errors import ConductorError
from forgecommand.worker.executor import JobExecution
from tests.worker_e2e import MACHINE, E2EWorld, setUpModule  # noqa: F401

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")


def agent_stopped(world: E2EWorld, task_id: str) -> bool:
    return world.run_state(task_id) in ("EXITED", "FAILED", "LOST")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class CancelAndInterruptTests(E2EWorld):
    lease_seconds = 30

    def running_step(self, name: str, goal: str) -> str:
        self.make_ready_machine()
        task_id = self.plan_step(name, goal)
        self.pump(lambda: self.job_state(task_id) == "ACCEPTED" and self.agent_running(task_id), message="the agent to be running on the machine")
        return task_id

    def job_state(self, task_id: str) -> str | None:
        rows = self.controller.db.query("SELECT state FROM worker_jobs WHERE task_id=?", (task_id,))
        return None if not rows else str(rows[0]["state"])

    def agent_running(self, task_id: str) -> bool:
        return self.run_state(task_id) == "RUNNING"

    def test_cancel_reaches_the_remote_agent_through_the_heartbeat_and_finishes_on_the_stop_proof(self) -> None:
        task_id = self.running_step("remote-cancel", "HANG until told to stop")
        canceled = self.controller.cancel_task(task_id)
        self.assertEqual("CANCEL_REQUESTED", canceled["state"], "the claim is held until the machine proves the agent stopped")
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM capability_claims WHERE state='ACTIVE'")))
        self.pump(lambda: self.task_state(task_id) == "CANCELED", message="the stop proof")
        job = self.job(task_id)
        self.assertEqual(("STOPPED", "cancel"), (job["state"], job["stop_kind"]))
        self.assertEqual(0, len(self.controller.db.query("SELECT 1 FROM capability_claims WHERE state='ACTIVE'")), "capacity is released only after the proof")
        self.assertTrue(agent_stopped(self, task_id))
        self.assertEqual(["cancel"], [item["command"] for item in self.controller.db.query("SELECT command FROM worker_job_commands")])

    # ---- FC-32.2a: the stop notice is the answer to a stop command (no needless "recover" after a clean stop)
    def worker_clock(self):
        """Take the heartbeat clock from the worker: its own timer does nothing from here on, and the test decides when a heartbeat is sent (so the order is never left to timing)."""
        assert self.runner is not None
        tick = self.runner.heartbeat_once
        self.runner.heartbeat_once = lambda: None
        return tick

    def commands(self, job_id: str) -> list[str]:
        return [str(row["command"]) for row in self.controller.db.query("SELECT command FROM worker_job_commands WHERE job_id=? ORDER BY command_id", (job_id,))]

    def cancel_and_wait_for_the_stop(self, task_id: str, tick, *, state: str) -> str:
        """Cancel, deliver the cancel with exactly one heartbeat (its acknowledgement waits for the next one), and wait, without any heartbeat, until the worker has told the controller
        the agent is stopped."""
        job_id = self.job(task_id)["job_id"]
        self.controller.cancel_task(task_id)
        tick()
        self.pump(lambda: self.ledger_state(job_id) == state and self.job(task_id)["state"] == "STOPPED", message=f"the worker to be {state}")
        return job_id

    def test_a_heartbeat_after_a_clean_stop_notice_does_not_ask_for_the_partial_work(self) -> None:
        task_id = self.running_step("remote-clean-stop", "HANG until told to stop")
        tick = self.worker_clock()
        job_id = self.cancel_and_wait_for_the_stop(task_id, tick, state="STOPPED")
        job = self.worker_job(job_id)
        tick()          # the heartbeat that, before FC-32.2a, acknowledged the cancel for a job with nothing left to hand over
        self.assertEqual(["cancel"], self.commands(job_id), "nothing is left to hand over, so nothing is asked for")
        self.assertFalse(job.needs_heartbeat(), "a clean stop leaves nothing for the worker to acknowledge")
        self.assertEqual("STOPPED", self.ledger_state(job_id))
        self.assertEqual(("STOPPED", "cancel"), (self.job(task_id)["state"], self.job(task_id)["stop_kind"]))

    def test_the_stop_notice_acknowledges_the_stop_command(self) -> None:
        task_id = self.running_step("remote-notice-acknowledges", "HANG until told to stop")
        tick = self.worker_clock()
        job_id = self.cancel_and_wait_for_the_stop(task_id, tick, state="STOPPED")          # (no second heartbeat has been sent)
        row = self.controller.db.query("SELECT delivered_at,acknowledged_at FROM worker_job_commands WHERE job_id=? AND command='cancel'", (job_id,))[0]
        self.assertIsNotNone(row["acknowledged_at"], "the stop notice answers the stop command")
        self.assertIsNotNone(row["delivered_at"])

    def test_a_stopping_heartbeat_that_lands_after_the_stop_notice_does_not_ask_for_the_partial_work(self) -> None:
        task_id = self.running_step("remote-stopping-late", "HANG until told to stop")
        tick = self.worker_clock()
        job_id = self.cancel_and_wait_for_the_stop(task_id, tick, state="STOPPED")
        late = self.runner.client().post_json(f"/worker/v1/jobs/{job_id}/heartbeat", {"state": "stopping"})      # (sent while the worker was still STOPPING, handled after the notice)
        self.assertEqual(200, late.status)
        self.assertEqual([], late.json()["commands"])
        self.assertEqual(["cancel"], self.commands(job_id))

    def test_a_stop_with_partial_work_not_yet_delivered_still_heartbeats_and_receives_recover(self) -> None:
        task_id = self.running_step("remote-undelivered", "PARTIAL change then wait")
        tick = self.worker_clock()
        refused = SimpleNamespace(status=409)
        real_upload = JobExecution._upload

        def upload(job, name, source, digest):
            return refused if name == "partial" else real_upload(job, name, source, digest)
        with patch.object(JobExecution, "_upload", upload):
            job_id = self.cancel_and_wait_for_the_stop(task_id, tick, state="STOPPED_UNDELIVERED")
        job = self.worker_job(job_id)
        self.assertTrue(job.needs_heartbeat(), "partial work that is still only on this machine keeps the job heartbeating")
        tick()
        self.assertEqual(["cancel", "recover"], self.commands(job_id), "the controller still asks for the partial work")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM worker_job_artifacts WHERE job_id=? AND name='partial'", (job_id,)), "nothing was handed over")

    def test_a_cancel_delivered_again_after_the_job_is_stopped_changes_nothing(self) -> None:
        task_id = self.running_step("remote-redelivered", "HANG until told to stop")
        tick = self.worker_clock()
        job_id = self.cancel_and_wait_for_the_stop(task_id, tick, state="STOPPED")
        job = self.worker_job(job_id)
        self.assertEqual("STOPPED", job.state)
        with patch.object(JobExecution, "stop_agent") as stop_agent:
            job.apply_commands([{"command": "cancel", "reason": "again"}, {"command": "interrupt", "reason": "again"}])
        stop_agent.assert_not_called()
        self.assertEqual(set(), job.pending_acks)
        self.assertFalse(job.needs_heartbeat(), "a stop that was already carried out does not start heartbeats again")
        self.assertEqual("cancel", job.stop_kind, "the stop that happened is not rewritten")
        self.assertEqual("STOPPED", job.state)
        tick()
        self.assertEqual(["cancel"], self.commands(job_id))

    def test_interrupt_unlocked_for_remote_steps_ends_the_step_stalled_with_its_partial_work_kept(self) -> None:
        task_id = self.running_step("remote-interrupt", "PARTIAL change then wait")
        outcome = self.controller.interrupt_task(task_id)
        self.assertEqual("STALLED", outcome["state"])
        self.assertEqual("STALLED", self.task_state(task_id))
        attempt = dict(self.controller.db.query("SELECT * FROM attempts WHERE task_id=?", (task_id,))[0])
        self.assertEqual("INTERRUPTED", attempt["status"])
        self.assertEqual(0, len(self.controller.db.query("SELECT 1 FROM capability_claims WHERE state='ACTIVE'")))
        self.assertEqual(("STOPPED", "interrupt"), (self.job(task_id)["state"], self.job(task_id)["stop_kind"]))
        # the partial work arrives as quarantined evidence, never applied
        self.pump(lambda: self.controller.db.query("SELECT state FROM recovered_work")[0]["state"] == "IMPORTED" if self.controller.db.query("SELECT 1 FROM recovered_work") else False,
                  message="the partial work to be imported")
        recovered = dict(self.controller.db.query("SELECT * FROM recovered_work")[0])
        self.assertEqual(["feature.py"], json.loads(recovered["changed_files_json"]))
        self.assertTrue(recovered["quarantine_ref"].startswith("refs/forgecommand/quarantine/"))
        self.assertIsNone(self.controller.db.query("SELECT result_packet_json FROM attempts WHERE task_id=?", (task_id,))[0][0], "partial work is not a result")
        self.assertEqual("STALLED", self.task_state(task_id))
        ref = self.controller.git._git(Path(self.repo), "rev-parse", "--verify", recovered["quarantine_ref"])
        self.assertEqual(recovered["candidate_sha"], ref)
        main = self.controller.git._git(Path(self.repo), "rev-parse", "--verify", "main")
        self.assertNotEqual(main, ref, "nothing was applied to the repository's branch")
        # the stopped-work page says the handed-over work exists, and that it is evidence only
        from forgecommand import stopped_work
        with self.controller.db.transaction(immediate=False) as connection:
            shown = stopped_work.describe(connection, task_id)
        self.assertIn("kept as evidence only, never applied: from example-machine (imported for inspection)", shown["details"]["partial_work"])

    def test_the_machine_lets_go_of_its_copy_only_after_the_controller_confirms_the_import(self) -> None:
        task_id = self.running_step("remote-release", "PARTIAL change then wait")
        job_id = self.job(task_id)["job_id"]
        copy = self.worker_root / "jobs" / job_id
        self.controller.cancel_task(task_id)
        self.pump(lambda: self.task_state(task_id) == "CANCELED", message="the stop proof")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM recovered_work WHERE state='IMPORTED'") != [], message="the import")
        release = self.controller.db.query("SELECT issued_at FROM worker_job_commands WHERE command='release'")
        imported = self.controller.db.query("SELECT decided_at FROM recovered_work")[0][0]
        self.assertEqual(1, len(release), "release is sent once the import is confirmed")
        self.assertGreaterEqual(release[0][0], imported)
        self.pump(lambda: not copy.exists(), seconds=30, message="the worker to release its copy")
        self.assertEqual("RELEASED", self.ledger_state(job_id))
        self.pump(lambda: self.controller.db.query("SELECT released_at FROM worker_jobs WHERE job_id=?", (job_id,))[0][0] is not None, seconds=30, message="the release to be acknowledged")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class SilentMachineTests(E2EWorld):
    lease_seconds = 6

    def setUp(self) -> None:
        super().setUp()
        patcher = patch("forgecommand.remote_dispatch.SILENT_MACHINE_SECONDS", 1)
        patcher.start()
        self.addCleanup(patcher.stop)

    def start_partial_step(self, name: str = "remote-silent") -> tuple[str, str]:
        self.make_ready_machine()
        task_id = self.plan_step(name, "PARTIAL change then wait")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=? AND state='ACCEPTED'", (task_id,)) != [], message="the step to be accepted")
        job_id = self.job(task_id)["job_id"]
        self.pump(lambda: self.runner.ledger.query("SELECT 1 FROM activity_events WHERE event_type='file_changed'") != [], message="the agent to have changed a file")
        return task_id, job_id

    def lose_contact_until_the_machine_is_declared_silent(self, task_id: str, job_id: str) -> None:
        self.blackout(True)
        self.pump(lambda: self.ledger_state(job_id) == "FENCED", seconds=60, message="the worker to fence itself")
        # the controller's own lease on the step runs out as well
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE leases SET lease_expires='2000-01-01T00:00:00+00:00'")
        self.pump(lambda: self.task_state(task_id) == "STALLED", seconds=60, message="the controller to declare the machine silent")

    def test_a_worker_that_cannot_heartbeat_fences_itself_and_the_controller_retries_elsewhere(self) -> None:
        task_id, job_id = self.start_partial_step()
        started = time.monotonic()
        self.lose_contact_until_the_machine_is_declared_silent(task_id, job_id)
        self.assertTrue(agent_stopped(self, task_id), "the agent was stopped by the worker itself; the working copy was kept")
        self.assertTrue((self.worker_root / "jobs" / job_id / "work" / "feature.py").exists(), "the working copy is kept")
        stalled = dict(self.controller.db.query("SELECT * FROM attempts WHERE task_id=?", (task_id,))[0])
        self.assertEqual("STALLED", stalled["status"])
        self.assertEqual(0, len(self.controller.db.query("SELECT 1 FROM capability_claims WHERE state='ACTIVE'")))
        decision = dict(self.controller.db.query("SELECT * FROM retry_decisions WHERE task_id=?", (task_id,))[0])
        self.assertEqual(("RETRY", "PENDING", 0), (decision["action"], decision["status"], decision["approval_required"]))
        self.assertIn("went silent", decision["reason"])
        self.assertEqual("SILENT", self.job(task_id)["state"])
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='MACHINE_SILENT'"))
        # the step is tried again, and not on the machine that stopped answering
        self.pump(lambda: self.task_state(task_id) in ("QUEUED", "READY", "LEASED", "RUNNING"), message="the retry to start")
        self.pump(lambda: self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0] is not None, message="a capability")
        self.assertFalse(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0].endswith(f"@{MACHINE}"),
                         "the machine that went silent is not given the retry")
        self.assertLess(time.monotonic() - started, 120)

    def test_late_partial_work_is_imported_as_evidence_and_released_only_after_the_import(self) -> None:
        task_id, job_id = self.start_partial_step("remote-late")
        self.lose_contact_until_the_machine_is_declared_silent(task_id, job_id)
        self.assertEqual([], self.controller.db.query("SELECT * FROM recovered_work"))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM worker_job_commands WHERE command='release'"))
        self.blackout(False)                     # the machine comes back and reports again
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM recovered_work WHERE state='IMPORTED'") != [], seconds=60, message="the late partial work to be imported")
        recovered = dict(self.controller.db.query("SELECT * FROM recovered_work")[0])
        self.assertEqual(["feature.py"], json.loads(recovered["changed_files_json"]))
        commands = {item["command"]: item["issued_at"] for item in self.controller.db.query("SELECT command,issued_at FROM worker_job_commands")}
        self.assertIn("recover", commands)
        self.assertIn("release", commands)
        self.assertGreaterEqual(commands["release"], recovered["decided_at"])
        self.assertIsNone(self.controller.db.query("SELECT result_packet_json FROM attempts WHERE task_id=?", (task_id,))[0][0], "late work is evidence and never a result")
        self.assertNotIn(self.task_state(task_id), ("ACCEPTED", "RESULT_PENDING", "HUMAN_APPROVAL_REQUIRED"))
        self.pump(lambda: not (self.worker_root / "jobs" / job_id).exists(), seconds=40, message="the machine to release its copy")
        self.assertEqual("STOPPED", self.job(task_id)["state"])

    def test_by_policy_the_retry_is_offered_to_a_person_instead(self) -> None:
        from forgecommand.settings_store import REMOTE_SILENT, SettingsStore
        store = SettingsStore(self.controller.db)
        store.change({REMOTE_SILENT: "offer"}, based_on=store.current().version, actor="admin", reason="offer the retry", may_remove_lock=False)
        task_id, job_id = self.start_partial_step("remote-offer")
        self.lose_contact_until_the_machine_is_declared_silent(task_id, job_id)
        decision = dict(self.controller.db.query("SELECT * FROM retry_decisions WHERE task_id=?", (task_id,))[0])
        self.assertEqual(("APPROVAL_REQUIRED", "WAITING_APPROVAL", 1), (decision["action"], decision["status"], decision["approval_required"]))
        self.assertEqual("STALLED", self.task_state(task_id), "nothing is retried by itself")

    # ---- FC-LEASE-FLAKE: which of the worker's contacts first meets the controller's "moved on" decides the path the work takes back, so the test decides it (never timing)
    def gate_heartbeats(self):
        """Every heartbeat from here on passes a gate; ``stop()`` waits for one in flight and then lets none through, and ``tick()`` sends exactly one."""
        import threading
        assert self.runner is not None
        original, gate, open_ = self.runner.heartbeat_once, threading.Lock(), [True]

        def gated() -> None:
            with gate:
                if open_[0]:
                    original()

        def stop() -> None:
            with gate:
                open_[0] = False
            self.runner.fence_if_due = lambda: None      # (no contact is the test's choice here, not a lost controller: the worker must not fence)
        self.runner.heartbeat_once = gated
        return stop, original

    def accepted_step_whose_delivery_waits(self, name: str):
        """A step the machine accepted, with its result held back on the machine until ``deliver`` is set."""
        import threading
        deliver = threading.Event()
        original = JobExecution.note

        def held(execution, state: str, text: str = "") -> None:
            if state == "DELIVERING":        # (the public note that opens delivery: the result is held back before it is recorded or sent)
                deliver.wait(120)
            original(execution, state, text)
        self.make_ready_machine()                # (the machine's own test job is delivered as usual)
        patcher = patch.object(JobExecution, "note", held)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(deliver.set)
        stop, tick = self.gate_heartbeats()
        task_id = self.plan_step(name)
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=? AND state='ACCEPTED'", (task_id,)) != [], message="the step to be accepted")
        return task_id, self.job(task_id)["job_id"], deliver, stop, tick

    def controller_moves_on(self, job_id: str) -> None:
        with self.controller.db.transaction() as connection:
            moved = connection.execute("UPDATE worker_jobs SET state='SILENT',silent_at='2026-10-13T00:00:00+00:00' WHERE job_id=? AND state='ACCEPTED'", (job_id,)).rowcount
        self.assertEqual(1, moved, "the controller gives up on the machine while the step is still the machine's")

    def assert_recovered_evidence_not_a_result(self, task_id: str, job_id: str, proof: str) -> None:
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM recovered_work WHERE state='IMPORTED'") != [], seconds=60, message="the work to be imported as recovered evidence")
        recovered = dict(self.controller.db.query("SELECT * FROM recovered_work")[0])
        self.assertEqual(["feature.py"], json.loads(recovered["changed_files_json"]))
        self.assertEqual([], self.controller.db.query("SELECT * FROM result_transfers"), "a result delivered late is never transferred as the step's result")
        self.assertIsNone(self.controller.db.query("SELECT result_packet_json FROM attempts WHERE task_id=?", (task_id,))[0][0], "late work is evidence and never a result")
        self.assertNotIn(self.task_state(task_id), ("ACCEPTED", "RESULT_PENDING", "HUMAN_APPROVAL_REQUIRED"))
        job = self.job(task_id)
        self.assertEqual("STOPPED", job["state"])
        self.assertIn(proof, job["stop_proof"], "the work came back by the path this test chose")
        release = self.controller.db.query("SELECT issued_at FROM worker_job_commands WHERE job_id=? AND command='release'", (job_id,))
        self.assertTrue(release and release[0][0] >= recovered["decided_at"], "the machine may let its copy go only after the import")

    def test_a_result_delivered_after_the_controller_moved_on_is_recovered_evidence_not_a_result(self) -> None:
        task_id, job_id, deliver, stop, _tick = self.accepted_step_whose_delivery_waits("remote-too-late")
        stop()                                   # no heartbeat reaches the controller between its decision and the result
        self.controller_moves_on(job_id)
        deliver.set()                            # the result arrives after the controller moved on: its upload is refused, and the machine hands the work over instead
        self.assert_recovered_evidence_not_a_result(task_id, job_id, "the controller no longer holds this step")

    def test_a_machine_asked_for_the_work_before_it_delivers_hands_it_over_as_recovered_evidence(self) -> None:
        task_id, job_id, deliver, stop, tick = self.accepted_step_whose_delivery_waits("remote-asked")
        stop()
        self.controller_moves_on(job_id)
        tick()                                   # one heartbeat meets the decision: the controller asks for the work
        self.assertEqual(["recover"], [row["command"] for row in self.controller.db.query("SELECT command FROM worker_job_commands WHERE job_id=?", (job_id,))], "a recover request")
        deliver.set()
        self.assert_recovered_evidence_not_a_result(task_id, job_id, "the controller asked for the work as recovered evidence")

if __name__ == "__main__":
    unittest.main()
