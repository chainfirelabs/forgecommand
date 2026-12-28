"""ECO-D-121(a), the controller half: a worker that refuses a granted or accepted step for want of disk space (stoppedRequest kind failed, cause insufficient_space) is not charged.

The controller writes its own marker into the stop record (``SPACE_PREFIX``); the scheduler releases such a step uncharged at most ``UNCHARGED_LIMIT`` times (the limit the prerequisite release
uses, one shared count per step).  From the next refusal on, the stop is charged like any other failure, so attempt_limit ends the retries: the step is never re-offered endlessly.
"""
from __future__ import annotations

import json
import sqlite3
import unittest

from forgecommand.project_cache import SPACE_PREFIX, UNCHARGED_ATTEMPT_STATUS, UNCHARGED_LIMIT, UNCHARGED_PREFIX
from forgecommand.worker_protocol import ProtocolError, validate
from tests import test_machine_dispatch
from tests.test_machine_dispatch import MachineFixture, setUpModule  # noqa: F401  (the module-level scratch-database setup)
from tests.test_project_cache_controller import CacheWorld
from tests import test_px11_controller_seams as seams      # (a module import: its test classes are not collected here a second time)


class SpaceRefusalStopTests(CacheWorld):
    def granted(self, commit: int = 0) -> str:
        self.report(self.tls, self.inventory([]))
        job_id = self.stage(self.commits[commit])
        self.service.offer(self.tls, {"free_slots": 1})
        self.assertEqual("GRANTED", self.row(job_id)["state"])
        return job_id

    def row(self, job_id: str):
        return self.db.query("SELECT state,stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (job_id,))[0]

    def test_the_schema_takes_the_new_cause_additively(self) -> None:
        for cause in ("prerequisite", "insufficient_space"):
            validate("stoppedRequest", {"proof": "x", "kind": "failed", "cause": cause})
        validate("stoppedRequest", {"proof": "x", "kind": "failed"})
        with self.assertRaises(ProtocolError):
            validate("stoppedRequest", {"proof": "x", "kind": "failed", "cause": "disk_full"})

    def test_a_refused_grant_is_marked_by_the_controller(self) -> None:
        job_id = self.granted()
        self.service.stopped(self.tls, job_id, {"proof": "needs 4 GiB, 1 GiB free", "kind": "failed", "cause": "insufficient_space"})
        row = self.row(job_id)
        self.assertEqual(("STOPPED", "failed"), (row["state"], row["stop_kind"]))
        self.assertTrue(row["stop_proof"].startswith(SPACE_PREFIX), row["stop_proof"])
        self.assertIn("needs 4 GiB, 1 GiB free", row["stop_proof"])

    def test_an_accepted_job_and_an_ssh_session_are_marked_too(self) -> None:
        job_id = self.granted()
        self.service.accept(self.tls, job_id, {"inputs_verified": True})
        self.service.stopped(self.ssh, job_id, {"proof": "the disk filled", "kind": "failed", "cause": "insufficient_space"})
        self.assertTrue(self.row(job_id)["stop_proof"].startswith(SPACE_PREFIX), "space is not a cache matter: any session may send it")

    def test_no_marker_without_the_cause_or_on_another_kind_and_prerequisite_is_unchanged(self) -> None:
        job_id = self.granted(0)
        self.service.stopped(self.tls, job_id, {"proof": "the agent crashed", "kind": "failed"})
        self.assertFalse(self.row(job_id)["stop_proof"].startswith(SPACE_PREFIX), "an ordinary failure is charged as before")
        second = self.granted(1)
        self.service.stopped(self.tls, second, {"proof": "cancelled", "kind": "cancel", "cause": "insufficient_space"})
        self.assertFalse(self.row(second)["stop_proof"].startswith(SPACE_PREFIX), "only kind failed carries the cause")
        third = self.granted(2)
        self.service.stopped(self.tls, third, {"proof": "refused before accept", "kind": "failed", "cause": "prerequisite"})
        proof = self.row(third)["stop_proof"]
        self.assertFalse(proof.startswith(UNCHARGED_PREFIX) or proof.startswith(SPACE_PREFIX), "a prerequisite cause before accept keeps its rule")


    def test_a_guard_stopped_accepted_job_holding_is_asked_to_recover_with_no_stuck_lease(self) -> None:
        """P2 (ECO-D-133): after the worker's runtime guard stops an accepted step it heartbeats `holding`; the controller's lease on the job is gone and it asks for the partial work (`recover`)."""
        job_id = self.granted()
        self.service.accept(self.tls, job_id, {"inputs_verified": True})
        self.service.stopped(self.tls, job_id, {"proof": "space guard: stopped while running; free 1 GiB below the floor; partial work is kept on this machine", "kind": "failed", "cause": "insufficient_space"})
        answer = self.service.heartbeat(self.tls, job_id, {"state": "holding"})
        self.assertEqual("gone", answer["lease"])
        self.assertIn("recover", [item["command"] for item in answer["commands"]])
        self.assertIsNotNone(self.db.query("SELECT accepted_at FROM worker_jobs WHERE job_id=?", (job_id,))[0]["accepted_at"], "the controller's own record says it was accepted")


class SpaceRefusalSchedulerTests(MachineFixture):
    suspended = test_machine_dispatch.RemoteLifecycleTests.suspended
    job_row = seams.UnchargedReleaseTests.job_row
    absent = seams.UnchargedReleaseTests.absent

    def released(self) -> int:
        return int(self.one("SELECT COUNT(*) c FROM attempts WHERE status=?", (UNCHARGED_ATTEMPT_STATUS,))["c"])

    def test_the_first_refusal_leaves_the_attempts_unchanged(self) -> None:
        task_id = self.absent()
        self.job_row("STOPPED", "failed", SPACE_PREFIX + "needs 4 GiB, 1 GiB free")
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["stalled"]))
        self.assertEqual(UNCHARGED_ATTEMPT_STATUS, self.one("SELECT status FROM attempts")["status"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual(("RETRY", 0), tuple(self.one("SELECT action,retry_count FROM retry_decisions")))
        self.assertEqual(0, seams.attempts_spent(self, task_id))

    def test_repeated_refusals_hit_the_guard_and_stop_being_re_offered(self) -> None:
        task_id = self.absent()
        cycles = 0
        while True:
            self.job_row("STOPPED", "failed", SPACE_PREFIX + f"refusal {cycles + 1}")
            self.controller.reconcile_runtime()
            cycles += 1
            self.assertLessEqual(cycles, UNCHARGED_LIMIT + 10, "the refusals must end")
            if not self.controller.apply_due_retries():
                break
            self.controller.refresh_ready()
            if self.controller.db.query("SELECT 1 FROM tasks WHERE task_id=? AND state='READY'", (task_id,)) == []:
                break
            self.controller.dispatch_task(task_id)
            runner = self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"]
            self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        self.assertEqual(UNCHARGED_LIMIT, self.released(), "exactly the guard's limit is released uncharged")
        self.assertGreaterEqual(seams.attempts_spent(self, task_id), 1, "the refusals past the limit are charged")
        self.assertGreater(cycles, UNCHARGED_LIMIT)
        self.assertEqual("STALLED", self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"], "the charged refusal leaves the step stalled, not queued")
        self.assertEqual([], self.controller.apply_due_retries(), "no further retry is due: the step is not re-offered")

    def test_the_charged_fourth_refusal_still_names_disk_space(self) -> None:
        """B2 (ECO-D-130): past the guard's limit the attempt is charged, and what the person is shown (the audit event's reason and the retry decision) says disk space, not 'runner absent'."""
        self.absent()
        for cycle in range(UNCHARGED_LIMIT + 1):
            self.job_row("STOPPED", "failed", SPACE_PREFIX + f"refusal {cycle + 1}")
            self.controller.reconcile_runtime()
            if cycle < UNCHARGED_LIMIT:
                self.controller.apply_due_retries()
                self.controller.refresh_ready()
                task = self.one("SELECT task_id FROM tasks")["task_id"]
                self.controller.dispatch_task(task)
                runner = self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"]
                self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        text = " ".join(str(value) for row in self.controller.db.query("SELECT * FROM audit_events ORDER BY audit_id DESC LIMIT 6") for value in tuple(row))
        self.assertIn("insufficient disk space", text)
        self.assertNotIn("proved the runner absent without a ResultPacket", " ".join(str(v) for r in self.controller.db.query("SELECT * FROM audit_events ORDER BY audit_id DESC LIMIT 1") for v in tuple(r)))

    def _charge_the_fourth_refusal(self) -> str:
        self.absent()
        task = ""
        for cycle in range(UNCHARGED_LIMIT + 1):
            self.job_row("STOPPED", "failed", SPACE_PREFIX + f"refusal {cycle + 1}")
            self.controller.reconcile_runtime()
            if cycle < UNCHARGED_LIMIT:
                self.controller.apply_due_retries()
                self.controller.refresh_ready()
                task = self.one("SELECT task_id FROM tasks")["task_id"]
                self.controller.dispatch_task(task)
                runner = self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"]
                self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        return self.one("SELECT task_id FROM tasks")["task_id"]

    def test_the_stopped_step_view_the_person_reads_names_disk_space(self) -> None:
        """PX-R3 S8: the shared stopped-work summary (what the CLI attention/task view and the signed-in web page both render) says insufficient disk space for the charged fourth refusal."""
        from forgecommand import attention, stopped_work
        task = self._charge_the_fourth_refusal()
        self.assertEqual("STALLED", self.one("SELECT state FROM tasks WHERE task_id=?", (task,))["state"])
        with self.controller.db.transaction(immediate=False) as connection:
            summary = stopped_work.describe(connection, task)
        self.assertIsNotNone(summary)
        facts = " ".join(f"{label} {value}" for label, value in attention.stopped_facts(summary))
        self.assertIn("insufficient disk space", facts, "the headline facts (CLI and web), not only the collapsed details, say disk space")
        self.assertNotIn("without leaving a result", facts)

    def test_the_stopped_step_view_picks_the_latest_note_when_decisions_share_a_second(self) -> None:
        """PX-R3 S8 (nondeterminism): decisions made within one second tie on created_at, and decision_id is random, so the 'latest' note was a coin toss; the insertion order (rowid) now breaks the tie."""
        from forgecommand import attention, stopped_work
        task = self._charge_the_fourth_refusal()
        raw = sqlite3.connect(self.controller.db.path)
        try:
            ids = [row[0] for row in raw.execute("SELECT decision_id FROM retry_decisions WHERE task_id=? ORDER BY rowid", (task,))]
            self.assertGreater(len(ids), 1)
            raw.execute("UPDATE retry_decisions SET created_at='2026-01-01T00:00:00+00:00' WHERE task_id=?", (task,))
            for position, decision_id in enumerate(ids):      # the newest decision gets the SMALLEST id, the oldest the largest: the old order picked the oldest
                raw.execute("UPDATE retry_decisions SET decision_id=? WHERE decision_id=?", (f"retry-{len(ids) - position:04d}", decision_id))
            raw.commit()
        finally:
            raw.close()
        with self.controller.db.transaction(immediate=False) as connection:
            summary = stopped_work.describe(connection, task)
        facts = " ".join(f"{label} {value}" for label, value in attention.stopped_facts(summary))
        self.assertIn("insufficient disk space", facts)
        self.assertNotIn("without leaving a result", facts)

    def running_row(self, proof: str) -> None:
        """A stop record for a job the controller recorded as ACCEPTED (the worker's runtime guard stopped it while it ran)."""
        self.job_row("STOPPED", "failed", proof)
        raw = sqlite3.connect(self.controller.db.path)
        try:
            raw.execute("UPDATE worker_jobs SET accepted_at='2026-01-01T00:00:00+00:00' WHERE job_id=(SELECT dispatch_id FROM attempts ORDER BY rowid DESC LIMIT 1)")
            raw.commit()
        finally:
            raw.close()

    def reasons(self) -> str:
        return " ".join(str(value) for row in self.controller.db.query("SELECT * FROM audit_events ORDER BY audit_id DESC LIMIT 8") for value in tuple(row))

    def test_the_guard_stop_of_an_accepted_job_says_it_was_running_and_is_not_charged(self) -> None:
        task_id = self.absent()
        self.running_row(SPACE_PREFIX + "space guard: stopped while running; free 1 GiB below the floor; partial work is kept on this machine")
        self.controller.reconcile_runtime()
        self.assertEqual(UNCHARGED_ATTEMPT_STATUS, self.one("SELECT status FROM attempts")["status"])
        self.assertEqual(0, seams.attempts_spent(self, task_id))
        text = self.reasons()
        self.assertIn("the step was running", text)
        self.assertIn("ran low on disk space", text)
        self.assertIn("partial work is kept on that machine", text)
        self.assertIn("nothing was charged", text)
        self.assertNotIn("never ran", text)

    def test_the_refusal_before_the_working_copy_keeps_its_never_ran_text(self) -> None:
        self.absent()
        self.job_row("STOPPED", "failed", SPACE_PREFIX + "needs 4 GiB, 1 GiB free")
        self.controller.reconcile_runtime()
        text = self.reasons()
        self.assertIn("refused the step for want of disk space before it made the working copy, so the step never ran", text)
        self.assertNotIn("the step was running", text)

    def test_guard_stops_count_toward_the_three_uncharged_releases_and_the_fourth_is_charged(self) -> None:
        self.absent()
        task = ""
        for cycle in range(UNCHARGED_LIMIT + 1):
            self.running_row(SPACE_PREFIX + f"space guard: stopped while running; stop {cycle + 1}")
            self.controller.reconcile_runtime()
            if cycle < UNCHARGED_LIMIT:
                self.assertEqual(cycle + 1, self.released())
                self.controller.apply_due_retries()
                self.controller.refresh_ready()
                task = self.one("SELECT task_id FROM tasks")["task_id"]
                self.controller.dispatch_task(task)
                runner = self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"]
                self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        self.assertEqual(UNCHARGED_LIMIT, self.released())
        self.assertGreaterEqual(seams.attempts_spent(self, self.one("SELECT task_id FROM tasks")["task_id"]), 1, "the fourth guard stop is charged")
        text = self.reasons()
        self.assertIn("the step was running", text)
        self.assertIn("this attempt is charged", text)
        self.assertIn("insufficient disk space", text)
        self.assertNotIn("never ran", " ".join(str(v) for v in tuple(self.controller.db.query("SELECT * FROM audit_events ORDER BY audit_id DESC LIMIT 1")[0])))

    def test_the_stopped_step_view_for_a_charged_guard_stop_says_it_was_running(self) -> None:
        """The shared stopped-work summary (CLI attention/task view and the signed-in web page both render it) says the step was running, disk space, and that nothing 'never ran'."""
        from forgecommand import attention, stopped_work
        self.absent()
        for cycle in range(UNCHARGED_LIMIT + 1):
            self.running_row(SPACE_PREFIX + f"space guard: stopped while running; stop {cycle + 1}")
            self.controller.reconcile_runtime()
            if cycle < UNCHARGED_LIMIT:
                self.controller.apply_due_retries()
                self.controller.refresh_ready()
                self.controller.dispatch_task(self.one("SELECT task_id FROM tasks")["task_id"])
                runner = self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"]
                self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        task = self.one("SELECT task_id FROM tasks")["task_id"]
        with self.controller.db.transaction(immediate=False) as connection:
            summary = stopped_work.describe(connection, task)
        self.assertIsNotNone(summary)
        facts = " ".join(f"{label} {value}" for label, value in attention.stopped_facts(summary))
        self.assertIn("was running", facts)
        self.assertIn("insufficient disk space", facts)
        self.assertIn("partial work is kept on that machine", facts)
        self.assertNotIn("never ran", facts)
        self.assertNotIn("without leaving a result", facts)

    def test_a_charged_stop_with_the_text_of_the_marker_stays_charged(self) -> None:
        task_id = self.absent()
        self.job_row("STOPPED", "cancel", SPACE_PREFIX + "forged by a cancel")
        self.controller.reconcile_runtime()
        self.assertEqual("MISSING_RESULT", self.one("SELECT status FROM attempts")["status"])
        self.assertEqual(1, seams.attempts_spent(self, task_id))


    # ---- B2 (ECO-D-130/133): the person-facing disk-space reason is truthful and visible -----------------------------------------------------------------------------------------------
    def _stalled_after(self, running: bool) -> tuple[str, dict]:
        from forgecommand import stopped_work
        self.absent()
        (self.running_row if running else (lambda proof: self.job_row("STOPPED", "failed", proof)))(
            SPACE_PREFIX + ("space guard: stopped while running; partial work is kept on this machine" if running else "needs 4 GiB, 1 GiB free"))
        self.controller.reconcile_runtime()
        task = self.one("SELECT task_id FROM tasks")["task_id"]
        with self.controller.db.transaction(immediate=False) as connection:
            return task, stopped_work.describe(connection, task)

    def test_the_uncharged_stalled_card_leads_with_disk_space_not_a_missing_result(self) -> None:
        from forgecommand import attention
        for running, lead in ((False, "refused the step for want of disk space before it ran"), (True, "was running and the machine stopped it")):
            with self.subTest(running=running):
                _task, summary = self._stalled_after(running)
                self.assertIsNotNone(summary)
                what = " ".join(str(summary["what"]).split())
                self.assertIn("disk space", what)
                self.assertTrue(lead.split()[0] and (lead in what or lead.replace("was running and the machine stopped it", "stopped the step while it was running") in what), what)
                self.assertNotIn("without leaving a result", what)
                self.assertIn("not charged", what)
                helps = " ".join(summary["help"])
                self.assertIn("tried again automatically", helps)
                self.assertIn("Free disk space on the machine, or choose another machine", helps)
                self.assertIn("disk space", " ".join(text for _label, text in attention.stopped_facts(summary)))
            self.setUp()      # (a fresh scratch world for the second state)

    def test_the_guard_stop_note_does_not_say_the_project_copy_could_not_be_prepared(self) -> None:
        task, summary = self._stalled_after(True)
        note = str(summary["details"]["note"])
        self.assertNotIn("could not prepare the project copy", note)
        self.assertIn("ran low on disk space", note)
        self.assertIn("not charged", note)

    def test_the_before_the_copy_refusal_note_does_not_blame_the_project_copy(self) -> None:
        _task, summary = self._stalled_after(False)
        note = str(summary["details"]["note"])
        self.assertNotIn("could not prepare the project copy", note)
        self.assertIn("disk space", note)

    def test_after_the_retry_is_applied_the_task_view_says_why_in_plain_words(self) -> None:
        """No stalled card exists once the step is READY again, so the task view (the API read and `task show`) carries a plain space reason built from the cause and the counts."""
        from forgecommand.queries import QueryService
        for running in (False, True):
            with self.subTest(running=running):
                task, _summary = self._stalled_after(running)
                self.controller.apply_due_retries()
                self.controller.refresh_ready()
                self.assertEqual("READY", self.one("SELECT state FROM tasks WHERE task_id=?", (task,))["state"])
                api = QueryService(self.controller.db.path, safe_settings={}).project("task", identifier=task)
                cli = self.controller.task_detail(task)
                for view in (api["data"] if "data" in api else api, cli):
                    space = view["space_reason"]
                    self.assertFalse(space["charged"])
                    self.assertEqual(1, space["refusal"])
                    self.assertEqual(3, space["refusal_limit"])
                    words = space["words"]
                    for expected in ("disk space", "on the machine that took the step", "tried again", "refusal 1 of 3", "not charged", "Free disk space on the machine, or choose another machine"):
                        self.assertIn(expected, words)
                    self.assertNotIn("[operator text omitted]", words)
                    self.assertNotIn("remote-one", json.dumps(space))      # the worker's machine id stays out of the task view
            self.setUp()

    def test_no_space_reason_on_a_task_that_never_hit_disk_space(self) -> None:
        from forgecommand.queries import QueryService
        task_id = self.absent()
        self.assertNotIn("space_reason", self.controller.task_detail(task_id))
        self.assertNotIn("space_reason", QueryService(self.controller.db.path, safe_settings={}).project("task", identifier=task_id).get("data", {}))

    def test_the_charged_headlines_say_this_attempt_was_charged(self) -> None:
        from forgecommand import stopped_work
        for running in (False, True):
            with self.subTest(running=running):
                self.absent()
                for cycle in range(UNCHARGED_LIMIT + 1):
                    proof = SPACE_PREFIX + f"stop {cycle + 1}"
                    (self.running_row if running else (lambda p: self.job_row("STOPPED", "failed", p)))(proof)
                    self.controller.reconcile_runtime()
                    if cycle < UNCHARGED_LIMIT:
                        self.controller.apply_due_retries()
                        self.controller.refresh_ready()
                        self.controller.dispatch_task(self.one("SELECT task_id FROM tasks")["task_id"])
                        runner = self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"]
                        self.adapter.runners[("remote-one", runner)].state = "ABSENT"
                with self.controller.db.transaction(immediate=False) as connection:
                    summary = stopped_work.describe(connection, self.one("SELECT task_id FROM tasks")["task_id"])
                self.assertIn("this attempt was charged", summary["what"])
                self.assertIn("insufficient disk space", summary["what"])
            self.setUp()

    def test_the_attention_note_drops_the_failure_class_prefix_but_the_stored_decision_keeps_it(self) -> None:
        from forgecommand import attention
        task = self._charge_the_fourth_refusal()
        with self.controller.db.transaction(immediate=False) as connection:
            items = [item for item in attention.collect(connection, self.controller.settings) if item.subject == task]
        self.assertEqual(1, len(items))
        shown = " ".join(value for item in items for _label, value in item.evidence)
        self.assertIn("disk space", shown)
        self.assertNotIn("MISSING_RESULT:", shown)
        self.assertEqual("MISSING_RESULT", self.one("SELECT failure_class FROM retry_decisions WHERE task_id=? ORDER BY rowid DESC", (task,))["failure_class"])


if __name__ == "__main__":
    unittest.main()
