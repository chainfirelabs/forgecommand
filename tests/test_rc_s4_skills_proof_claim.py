"""RC-S4: two proofs of the skills path that the earlier slices left open.

Item 0: a stop notice with cause ``skills_mismatch`` removes only the staged ``inputs`` of the job.  A partial the worker already delivered stays on disk with its recovered-work row.
Item 1: the claim reads the machine's approval from the machine row itself.  A machine whose approval was revoked after selection is sent no skill step, even when the feature report
still lists skills.
"""
from __future__ import annotations

import hashlib
import sqlite3
import unittest

from forgecommand import dispatch
from forgecommand.pull_adapter import job_directory
from forgecommand.skill_loading import CapabilityUnavailable
from tests.test_machine_dispatch import setUpModule  # noqa: F401  (the module-level scratch-database setup)
from tests import test_rc_fb_fallback as fallback
from tests.test_project_cache_controller import CacheWorld

CAUSE = "skills_mismatch"
WORDS = "The skills sent with the job do not match the step's listing, so the job was not run."
PARTIAL = b"half of the work, delivered before the stop\n"


class MismatchKeepsPartialTests(CacheWorld):
    def deliver_partial(self, job_id: str) -> str:
        directory, _ = self.service.artifact_slot(self.tls, job_id, "partial")
        temporary = directory / "upload.tmp"
        temporary.write_bytes(PARTIAL)
        digest = hashlib.sha256(PARTIAL).hexdigest()
        self.service.store_artifact(self.tls, job_id, "partial", temporary, digest, len(PARTIAL))
        return digest

    def granted(self) -> str:
        self.report(self.tls, self.inventory([]))
        job_id = self.stage(self.commits[0])
        with self.db.transaction() as connection:      # (RC-F3e: a skills_mismatch counts only for a job that was sent a skills input)
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,?)", (job_id, "skills", "ab" * 32, 10, "[]"))
        self.service.offer(self.tls, {"free_slots": 1})
        self.service.accept(self.tls, job_id, {"inputs_verified": True})
        return job_id

    def test_a_mismatch_with_a_delivered_partial_keeps_the_partial_and_its_row(self) -> None:
        job_id = self.granted()
        digest = self.deliver_partial(job_id)
        raw = sqlite3.connect(self.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")      # (the scheduler's attempt row, which a recovered_work row names, is tested elsewhere: written bare, as the fixture writes the job)
        try:
            raw.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                        "VALUES(?,?,1,?,?,'/x','{}','v','p','1','RUNNING')", (f"attempt-{job_id}", f"task-{job_id}", job_id, "a" * 40))
            raw.commit()
        finally:
            raw.close()
        folder = job_directory(self.runtime, job_id)
        self.service.stopped(self.tls, job_id, {"proof": WORDS, "kind": "failed", "cause": CAUSE, "partial_sha256": digest})
        self.assertEqual(PARTIAL, (folder / "artifacts" / "partial").read_bytes())
        row = self.db.query("SELECT artifact_sha256 FROM recovered_work WHERE job_id=?", (job_id,))
        self.assertEqual([digest], [item["artifact_sha256"] for item in row])
        self.assertFalse((folder / "inputs").exists())
        self.assertFalse((folder / "inputs.json").exists())

    def test_the_next_dispatch_stages_afresh(self) -> None:
        job_id = self.granted()
        self.service.stopped(self.tls, job_id, {"proof": WORDS, "kind": "failed", "cause": CAUSE})
        self.assertFalse((job_directory(self.runtime, job_id) / "inputs.json").exists())
        later = self.stage(self.commits[1])
        folder = job_directory(self.runtime, later)
        self.assertTrue((folder / "inputs.json").is_file())
        self.assertTrue((folder / "inputs" / "packet").is_file())


class ApprovalRevokedAfterSelectionTests(fallback.FallbackWorld):
    """The adapter still lists the skills feature, but the machine row no longer shows an approval that receives documents."""

    def setUp(self) -> None:
        super().setUp()
        self.adapter.receives_documents = lambda machine_id: False       # noqa: ARG005 - the row now shows no managed approval

    def test_a_revoked_approval_waits_for_a_busy_local_capability(self) -> None:
        attempt = self.prepared_remote()
        self.assertTrue(self.packet_of(attempt)["capabilities"]["skills"])
        self.offer(self.busy_local(), self.remote)
        self.assert_waits(attempt, dispatch.SKILL_NEEDS_THIS_MACHINE)

    def test_a_revoked_approval_stops_without_a_local_capability(self) -> None:
        attempt = self.prepared_remote()
        self.assert_stops(attempt, CapabilityUnavailable)


if __name__ == "__main__":
    unittest.main()
