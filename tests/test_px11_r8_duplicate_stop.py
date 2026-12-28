"""ECO-D-146 S8 (PX-R8), the controller half: an IDENTICAL repeated stop notice is answered 200 with ``duplicate: true``; any other notice for a job whose stop the controller already holds is
refused 409 ``conflicting_stop`` and changes nothing.  The worker (Lane B) marks a notice reported only on the first answer or the duplicate answer, never on a bare 409."""
from __future__ import annotations

import sqlite3
import unittest

from forgecommand.project_cache import SPACE_PREFIX
from forgecommand.worker_service import WorkerRefusal
from tests.test_machine_dispatch import setUpModule  # noqa: F401  (the module-level scratch-database setup)
from tests.test_px11_space_refusal import SpaceRefusalStopTests as _World


class DuplicateStopTests(_World):
    # (the fixture world only: its own tests are not collected twice, they are removed below)
    def stopped_once(self, body: dict, commit: int = 0) -> str:
        job_id = self.granted(commit)
        self.assertEqual({"schema_version": "1.0", "stopped": True}, self.service.stopped(self.tls, job_id, body))
        return job_id

    def snapshot(self, job_id: str):
        return tuple(self.db.query("SELECT state,stop_kind,stop_proof,stopped_at FROM worker_jobs WHERE job_id=?", (job_id,))[0])

    def test_the_identical_notice_again_is_a_duplicate_and_changes_nothing(self) -> None:
        body = {"proof": "the agent was cancelled", "kind": "cancel"}
        job_id = self.stopped_once(body)
        before = self.snapshot(job_id)
        self.assertEqual({"schema_version": "1.0", "stopped": True, "duplicate": True}, self.service.stopped(self.tls, job_id, dict(body)))
        self.assertEqual(before, self.snapshot(job_id))

    def test_the_duplicate_answer_also_holds_for_a_marked_stop_and_another_session(self) -> None:
        body = {"proof": "needs 4 GiB, 1 GiB free", "kind": "failed", "cause": "insufficient_space"}
        job_id = self.stopped_once(body)
        self.assertTrue(self.row(job_id)["stop_proof"].startswith(SPACE_PREFIX))
        self.assertTrue(self.service.stopped(self.ssh, job_id, dict(body))["duplicate"])

    def test_a_different_proof_kind_or_cause_is_refused_409_with_a_reason_and_changes_nothing(self) -> None:
        job_id = self.stopped_once({"proof": "the agent crashed", "kind": "failed"})
        before = self.snapshot(job_id)
        for other in ({"proof": "a different proof", "kind": "failed"},
                      {"proof": "the agent crashed", "kind": "cancel"},
                      {"proof": "the agent crashed", "kind": "failed", "cause": "insufficient_space"},
                      {"proof": "the agent crashed", "kind": "failed", "partial_sha256": "a" * 64}):
            with self.subTest(other=other), self.assertRaises(WorkerRefusal) as caught:
                self.service.stopped(self.tls, job_id, other)
            self.assertEqual((409, "conflicting_stop"), (caught.exception.status, caught.exception.code))
            self.assertTrue(str(caught.exception), "the refusal carries a reason")
        self.assertEqual(before, self.snapshot(job_id))

    def test_the_same_words_for_a_different_job_are_a_first_accept_not_a_duplicate(self) -> None:
        body = {"proof": "the agent was cancelled", "kind": "cancel"}
        first = self.stopped_once(body, 0)
        second = self.granted(1)
        self.assertEqual({"schema_version": "1.0", "stopped": True}, self.service.stopped(self.tls, second, dict(body)))
        self.assertEqual("STOPPED", self.row(first)["state"])

    def test_a_job_of_another_credential_scope_is_still_refused(self) -> None:
        job_id = self.stopped_once({"proof": "the agent was cancelled", "kind": "cancel"})
        with self.assertRaises(WorkerRefusal) as caught:
            self.service.stopped({**self.tls, "job_id": "some-other-job"}, job_id, {"proof": "the agent was cancelled", "kind": "cancel"})
        self.assertEqual(403, caught.exception.status)

    def deliver_partial(self, job_id: str, sha: str = "b" * 64) -> str:
        raw = sqlite3.connect(self.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")      # (the scheduler's attempt row, which a recovered_work row names, is tested elsewhere: written bare, as the fixture writes the job)
        try:
            raw.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                        "VALUES(?,?,1,?,?,'/x','{}','v','p','1','RUNNING')", (f"attempt-{job_id}", f"task-{job_id}", job_id, "a" * 40))
            raw.commit()
        finally:
            raw.close()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO worker_job_artifacts(job_id,name,sha256,bytes,received_at) VALUES(?,?,?,?,?)", (job_id, "partial", sha, 10, "2026-01-01T00:00:00Z"))
        return sha

    def test_ruling_d1_a_recovered_hand_over_of_delivered_partial_work_after_a_guard_stop_is_taken(self) -> None:
        job_id = self.stopped_once({"proof": "space guard: stopped while running", "kind": "failed", "cause": "insufficient_space"})
        sha = self.deliver_partial(job_id)
        before = self.snapshot(job_id)
        self.assertEqual({"schema_version": "1.0", "stopped": True}, self.service.stopped(self.tls, job_id, {"proof": "pressure cleared", "kind": "recovered", "partial_sha256": sha}))
        self.assertEqual(before, self.snapshot(job_id), "the stop record itself is unchanged")
        self.assertEqual([sha], [r["artifact_sha256"] for r in self.db.query("SELECT artifact_sha256 FROM recovered_work WHERE job_id=?", (job_id,))])
        # (sent again, the same hand-over is idempotent: still one evidence row)
        self.service.stopped(self.tls, job_id, {"proof": "pressure cleared", "kind": "recovered", "partial_sha256": sha})
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM recovered_work WHERE job_id=?", (job_id,))))

    def test_ruling_d1_a_recovered_notice_with_a_wrong_or_missing_digest_is_still_409(self) -> None:
        job_id = self.stopped_once({"proof": "the agent crashed", "kind": "failed"})
        self.deliver_partial(job_id)
        before = self.snapshot(job_id)
        for other in ({"proof": "x", "kind": "recovered", "partial_sha256": "c" * 64}, {"proof": "x", "kind": "recovered"}):
            with self.subTest(other=other), self.assertRaises(WorkerRefusal) as caught:
                self.service.stopped(self.tls, job_id, other)
            self.assertEqual((409, "conflicting_stop"), (caught.exception.status, caught.exception.code))
        self.assertEqual(before, self.snapshot(job_id))
        self.assertEqual([], self.db.query("SELECT 1 FROM recovered_work WHERE job_id=?", (job_id,)))

    def test_ruling_d1_a_resent_recovered_stop_is_still_a_duplicate(self) -> None:
        body = {"proof": "handed over", "kind": "recovered"}
        job_id = self.stopped_once(body)
        self.assertTrue(self.service.stopped(self.tls, job_id, dict(body))["duplicate"])

    def test_a_stop_the_controller_wrote_itself_keeps_its_old_answer(self) -> None:
        job_id = self.granted()
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at='2026-01-01T00:00:00Z',stop_proof='withdrawn by the controller',stop_kind='never-accepted' WHERE job_id=?", (job_id,))
        self.assertEqual({"schema_version": "1.0", "stopped": True}, self.service.stopped(self.tls, job_id, {"proof": "late notice", "kind": "cancel"}))


    # ---- PX-R9 S8: the accepted notice is stored with its cause, and a resend is compared with it
    def test_s8_first_without_a_cause_then_with_one_is_a_conflict_in_both_orders(self) -> None:
        for cause in ("prerequisite", "insufficient_space"):
            with self.subTest(cause=cause, order="without-then-with"):
                job_id = self.stopped_once({"proof": "the step stopped", "kind": "failed"}, 0 if cause == "prerequisite" else 1)
                before = self.snapshot(job_id)
                with self.assertRaises(WorkerRefusal) as caught:
                    self.service.stopped(self.tls, job_id, {"proof": "the step stopped", "kind": "failed", "cause": cause})
                self.assertEqual((409, "conflicting_stop"), (caught.exception.status, caught.exception.code))
                self.assertEqual(before, self.snapshot(job_id))
        # (a cause given while the job was only granted gets no marker in the stop record: the stored notice still knows it was sent, so leaving it out is a different notice)
        job_id = self.stopped_once({"proof": "the step stopped", "kind": "failed", "cause": "prerequisite"}, 2)
        self.assertFalse(self.row(job_id)["stop_proof"].startswith("prerequisite failed"), "no marker was written for a granted job")
        with self.assertRaises(WorkerRefusal) as caught:
            self.service.stopped(self.tls, job_id, {"proof": "the step stopped", "kind": "failed"})
        self.assertEqual((409, "conflicting_stop"), (caught.exception.status, caught.exception.code))
        self.assertTrue(self.service.stopped(self.tls, job_id, {"proof": "the step stopped", "kind": "failed", "cause": "prerequisite"})["duplicate"])

    def test_s8_the_accepted_notice_is_one_audit_row_that_a_resend_does_not_add_to(self) -> None:
        body = {"proof": "the agent was cancelled", "kind": "cancel"}
        job_id = self.stopped_once(body)
        self.service.stopped(self.tls, job_id, dict(body))
        rows = self.db.query("SELECT details_json FROM audit_events WHERE event_type='WORKER_STOP_NOTICE_ACCEPTED'")
        self.assertEqual(1, len(rows))
        self.assertIn(job_id, rows[0]["details_json"])

    def test_s8_a_stop_accepted_before_notices_were_stored_is_judged_the_old_way(self) -> None:
        job_id = self.granted()
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at='2026-01-01T00:00:00Z',stop_proof='the agent crashed',stop_kind='failed' WHERE job_id=?", (job_id,))
        self.assertTrue(self.service.stopped(self.tls, job_id, {"proof": "the agent crashed", "kind": "failed"})["duplicate"])
        with self.assertRaises(WorkerRefusal):
            self.service.stopped(self.tls, job_id, {"proof": "another", "kind": "failed"})


for _name in [n for n in dir(_World) if n.startswith("test_")]:
    setattr(DuplicateStopTests, _name, None)      # (the borrowed fixture's own tests are not run here)
del _World

if __name__ == "__main__":
    unittest.main()
