"""RC-S3b item 1: two skills mismatches in a row on one machine keep skill steps off it.

A worker that cannot place the skills it was sent (a digest or listing mismatch) stops the step with cause ``skills_mismatch``.  The controller counts these per machine, sets a stored flag at
the second one in a row, resets the count when a step that was sent skills finishes, deletes the staged job folder so the next dispatch stages afresh, and while the flag is set
``receives_skills`` answers False, so steering and the pre-claim check keep skill steps off the machine.
"""
from __future__ import annotations

import inspect
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import skills_flag, worker_service
from forgecommand.pull_adapter import PullAdapter, job_directory
from forgecommand.worker_protocol import ProtocolError, validate
from forgecommand.dispatch import SKILL_NEEDS_THIS_MACHINE
from tests.test_p12_01b_prefer_local import PreferLocalWorld
from tests.test_project_cache_controller import CacheWorld, MACHINE
from tests.test_machine_dispatch import setUpModule  # noqa: F401  (the module-level scratch-database setup)

CAUSE = "skills_mismatch"
WORDS = "The skills sent with the job do not match the step's listing, so the job was not run."


class SkillsFlagTests(CacheWorld):
    def granted(self, commit: int = 0) -> str:
        self.report(self.tls, self.inventory([]))
        job_id = self.stage(self.commits[commit])
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,?)", (job_id, "skills", "ab" * 32, 10, "[]"))
        self.service.offer(self.tls, {"free_slots": 1})
        self.service.accept(self.tls, job_id, {"inputs_verified": True})
        return job_id

    def mismatch(self, commit: int = 0) -> str:
        job_id = self.granted(commit)
        self.service.stopped(self.tls, job_id, {"proof": WORDS, "kind": "failed", "cause": CAUSE})
        return job_id

    def row(self):
        rows = self.db.query("SELECT * FROM machine_skills_flags WHERE machine_id=?", (MACHINE,))
        return rows[0] if rows else None

    def test_the_schema_takes_the_cause(self) -> None:
        validate("stoppedRequest", {"proof": "x", "kind": "failed", "cause": CAUSE})
        with self.assertRaises(ProtocolError):
            validate("stoppedRequest", {"proof": "x", "kind": "failed", "cause": "skills_broken"})

    def test_one_mismatch_keeps_the_machine(self) -> None:
        self.mismatch(0)
        row = self.row()
        self.assertEqual((1, 0), (row["consecutive_failures"], row["flagged"]))
        self.assertFalse(skills_flag.is_flagged(self.db, MACHINE))

    def test_a_job_released_after_a_cut_transfer_is_granted_again_and_nothing_is_counted(self) -> None:
        """P1-10: the worker drops a job whose input download was cut or failed its sha256 check before it accepted the job, and tells the controller nothing.  The next look for
        work from that machine (it holds nothing) is granted the same job again.  The job row is unchanged and no skills mismatch is counted, because the machine never placed a skill."""
        self.report(self.tls, self.inventory([]))
        job_id = self.stage(self.commits[0])
        first = self.service.offer(self.tls, {"free_slots": 1})["job"]
        self.assertEqual(job_id, first["job_id"])
        before = dict(self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (job_id,))[0])
        again = self.service.offer(self.tls, {"free_slots": 1, "holding": []})["job"]
        self.assertEqual(job_id, again["job_id"], "the next look for work is handed the same job again")
        after = dict(self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (job_id,))[0])
        self.assertEqual("GRANTED", after["state"])
        for key in ("state", "attempt_id", "accepted_at", "stopped_at", "stop_kind", "stop_proof"):
            self.assertEqual(before[key], after[key], key)
        self.assertIsNone(self.row(), "a cut transfer is not a skills mismatch: nothing is counted")

    def test_two_in_a_row_set_the_flag_with_when_and_why(self) -> None:
        self.mismatch(0)
        self.mismatch(1)
        row = self.row()
        self.assertEqual((2, 1), (row["consecutive_failures"], row["flagged"]))
        self.assertTrue(row["flagged_at"])
        self.assertIn("skills", row["flag_reason"])
        self.assertIsNone(row["cleared_by"])
        self.assertTrue(skills_flag.is_flagged(self.db, MACHINE))

    def test_a_success_between_resets_the_count(self) -> None:
        self.mismatch(0)
        with self.db.transaction() as connection:
            skills_flag.record_success(connection, MACHINE)
        self.assertEqual(0, self.row()["consecutive_failures"])
        self.mismatch(1)
        self.assertEqual((1, 0), (self.row()["consecutive_failures"], self.row()["flagged"]))

    def test_finishing_a_step_that_was_sent_skills_resets_the_count(self) -> None:
        source = inspect.getsource(worker_service.WorkerService.finish)
        self.assertIn("skills_flag.record_success", source)

    def test_another_cause_or_kind_is_not_counted(self) -> None:
        job_id = self.granted(0)
        self.service.stopped(self.tls, job_id, {"proof": "the agent crashed", "kind": "failed"})
        second = self.granted(1)
        self.service.stopped(self.tls, second, {"proof": "cancelled", "kind": "cancel", "cause": CAUSE})
        self.assertIsNone(self.row())

    def test_a_flagged_machine_does_not_receive_skills_and_a_clear_row_does(self) -> None:
        adapter = PullAdapter(self.db, self.runtime, skills=lambda: object(), features=lambda machine, job: frozenset({"skills"}), clock=lambda: self.now)
        with patch.object(adapter, "receives_documents", return_value=True):
            self.assertTrue(adapter.receives_skills(MACHINE))
            self.mismatch(0)
            self.assertTrue(adapter.receives_skills(MACHINE), "one mismatch keeps the machine")
            self.mismatch(1)
            self.assertFalse(adapter.receives_skills(MACHINE))
            self.assertFalse(adapter.receives_skills(MACHINE, "job-9"))
            self.assertTrue(adapter.receives_skills("another-machine"), "the flag is per machine")

    def test_the_staged_folder_of_the_job_is_gone_after_a_mismatch_and_only_that_one(self) -> None:
        self.report(self.tls, self.inventory([]))
        first = self.stage(self.commits[0])
        second = self.stage(self.commits[1])
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,?)", (first, "skills", "ab" * 32, 10, "[]"))
        self.service.offer(self.tls, {"free_slots": 2})
        self.service.accept(self.tls, first, {"inputs_verified": True})
        self.assertTrue((job_directory(self.runtime, first) / "inputs.json").is_file())
        self.service.stopped(self.tls, first, {"proof": WORDS, "kind": "failed", "cause": CAUSE})
        self.assertFalse((job_directory(self.runtime, first) / "inputs").exists())
        self.assertFalse((job_directory(self.runtime, first) / "inputs.json").exists())
        self.assertTrue(Path(job_directory(self.runtime, second) / "inputs.json").is_file())


class FlaggedSteeringTests(PreferLocalWorld):
    """The fixture of the steering tests, with the real adapter answering from the stored flag."""

    def adapter(self) -> PullAdapter:
        adapter = PullAdapter(self.controller.db, "unused", skills=lambda: object(), features=lambda machine, job: frozenset({"skills"}))
        patcher = patch.object(adapter, "receives_documents", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        return adapter

    def test_a_skill_step_is_offered_the_machine_until_it_is_flagged(self) -> None:
        self.controller.machine_adapter = self.adapter()
        self.offer(self.local, self.remote)
        self.assertEqual("remote-cap", self.select().capability_id)
        with self.controller.db.transaction() as connection:
            skills_flag.record_mismatch(connection, "machine-two", "2026-01-01T00:00:00Z", "test")
            skills_flag.record_mismatch(connection, "machine-two", "2026-01-01T00:00:01Z", "test")
        self.assertEqual(self.local.capability_id, self.select().capability_id)
        self.assertEqual([SKILL_NEEDS_THIS_MACHINE], self.events("DISPATCH_CAPABILITY_EXCLUDED")[-1]["excluded"]["remote-cap"])


if __name__ == "__main__":
    unittest.main()
