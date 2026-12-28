"""PX11-R3 S5 (evidence, no product change): stale recovery after the replacement attempt has completed.

The exact sequence: attempt A is guard-stopped by the worker (space guard, partial work kept) -> the step is re-offered -> attempt B completes and its result is accepted -> the pressure
clears -> A's partial work is handed over as ``recovered``.  A cannot change the task's state, the completed attempt, the current result or its digest.  What A's late hand-over gets:

* a result (``finish``) and a result bundle upload are refused (``lease_gone``): A's work can never be taken as the step's result;
* the ``partial`` upload and the ``recovered`` stop notice are recorded, as evidence only: one ``recovered_work`` row owned by A's job and attempt, imported into a quarantine ref and never
  applied, after which the machine is told to ``release`` its copy;
* nothing is retained without an owner: the staged partial file is A's job's and its import decision is recorded (retention may then remove it), the quarantine ref is named by the
  ``recovered_work`` row, and once the machine acknowledges ``release`` no further upload for A is taken.

The scheduler half (A's guard stop released uncharged, the retry dispatched) runs through the real controller and the stand-in machine adapter; A's worker calls run through the real
``WorkerService``.  B's acceptance is written as the result pipeline leaves it (task ACCEPTED, the attempt's result packet and commit, its job FINISHED with a manifest digest): that pipeline
is tested elsewhere, and this test is about what A's late hand-over can do to it.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
from pathlib import Path

from forgecommand.project_cache import SPACE_PREFIX, UNCHARGED_ATTEMPT_STATUS
from forgecommand.pull_adapter import job_directory
from forgecommand.worker_service import WorkerRefusal, WorkerService
from tests import test_machine_dispatch      # (a module import: its test classes are not collected here a second time)
from tests.test_machine_dispatch import MachineFixture, setUpModule  # noqa: F401  (the module-level scratch-database setup)

MACHINE_ID = "remote-one"


def git(directory: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(directory), *args], check=True, capture_output=True, text=True).stdout.strip()


class StaleRecoveryAfterTheRetryCompletedTests(MachineFixture):
    suspended = test_machine_dispatch.RemoteLifecycleTests.suspended

    def setUp(self) -> None:
        super().setUp()
        self.service = WorkerService(self.controller.db, self.controller.enrollment, self.controller.settings.runtime_dir)
        self.machine = {"machine_id": MACHINE_ID}
        # (the worker-side identity the job rows name; QUARANTINED, so the maintenance pass leaves the stand-in machine's routing alone)
        self.raw("INSERT INTO machine_identities(machine_id,state,token_id,enrolled_at,state_changed_at) VALUES(?,?,?,?,?)",
                 (MACHINE_ID, "QUARANTINED", "token-" + MACHINE_ID, "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"))

    def raw(self, sql: str, params: tuple = ()) -> None:
        connection = sqlite3.connect(self.controller.db.path)
        connection.execute("PRAGMA foreign_keys=OFF")
        try:
            connection.execute(sql, params)
            connection.commit()
        finally:
            connection.close()

    def job_row(self, attempt, state: str, base_sha: str) -> str:
        """The worker job of one attempt, as the pull adapter records it (written directly: this fixture's machine adapter is the stand-in, which keeps no job rows)."""
        job_id = attempt["dispatch_id"]
        self.raw("INSERT INTO worker_jobs(job_id,kind,machine_id,task_id,attempt_id,dispatch_id,runner_id,lease_id,state,endpoint_name,base_sha,packet_sha256,offered_at,accepted_at) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (job_id, "STEP", MACHINE_ID, attempt["task_id"], attempt["attempt_id"], job_id, "runner-" + attempt["attempt_id"], "lease-" + attempt["attempt_id"], state, "local-model",
                  base_sha, "b" * 64, "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:01+00:00"))
        return job_id

    def partial_bundle(self, base_sha: str) -> Path:
        """A's partial work: one commit on the step's base that changes the file in its write scope, as a Git bundle."""
        clone = Path(self.temp.name) / "a-work"
        subprocess.run(["git", "clone", "-q", str(self.repo), str(clone)], check=True)
        git(clone, "checkout", "-q", "-b", "partial", base_sha)
        (clone / "feature.txt").write_text("half done\n")
        git(clone, "add", "feature.txt")
        git(clone, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "partial")
        bundle = Path(self.temp.name) / "partial.bundle"
        git(clone, "bundle", "create", str(bundle), f"{base_sha}..partial")
        return bundle

    def upload(self, job_id: str, name: str, source: Path) -> dict:
        directory, _cap = self.service.artifact_slot(self.machine, job_id, name)
        temporary = directory / f".{name}.part"
        data = source.read_bytes()
        temporary.write_bytes(data)
        return self.service.store_artifact(self.machine, job_id, name, temporary, hashlib.sha256(data).hexdigest(), len(data))

    def snapshot(self, task_id: str) -> dict:
        db = self.controller.db
        return {"task": dict(db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]),
                "attempts": [dict(row) for row in db.query("SELECT * FROM attempts WHERE task_id=? ORDER BY attempt_number", (task_id,))],
                "transfers": [dict(row) for row in db.query("SELECT * FROM result_transfers")],
                "jobs": {row["job_id"]: (row["state"], row["manifest_digest"], row["manifest_json"]) for row in db.query("SELECT * FROM worker_jobs")}}

    def test_s5_a_guard_stopped_attempt_handed_over_after_the_retry_was_accepted_is_evidence_only(self) -> None:
        # ---- attempt A runs on the machine and the worker's space guard stops it, keeping the partial work
        task_id, _receipt = self.suspended()
        self.adapter.reconnect(MACHINE_ID)
        attempt_a = self.one("SELECT * FROM attempts ORDER BY rowid DESC LIMIT 1")
        base_sha = git(self.repo, "rev-parse", "HEAD")
        job_a = self.job_row(attempt_a, "ACCEPTED", base_sha)
        self.adapter.runners[(MACHINE_ID, self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"])].state = "ABSENT"
        self.service.stopped(self.machine, job_a, {"proof": "space guard: stopped while running; free 1 GiB below the floor; partial work is kept on this machine", "kind": "failed",
                                                   "cause": "insufficient_space"})
        self.assertTrue(self.one("SELECT stop_proof FROM worker_jobs WHERE job_id=?", (job_a,))["stop_proof"].startswith(SPACE_PREFIX))
        holding = self.service.heartbeat(self.machine, job_a, {"state": "holding"})      # (pressure persists: the worker holds the work and does not hand it over yet)
        self.assertEqual("gone", holding["lease"])
        self.assertIn("recover", [item["command"] for item in holding["commands"]])

        # ---- the step is re-offered (uncharged) and attempt B runs
        self.controller.reconcile_runtime()
        self.assertEqual(UNCHARGED_ATTEMPT_STATUS, self.one("SELECT status FROM attempts WHERE attempt_id=?", (attempt_a["attempt_id"],))["status"])
        self.assertTrue(self.controller.apply_due_retries(), "the guard stop is retried")
        self.controller.refresh_ready()
        self.controller.dispatch_task(task_id)
        attempt_b = self.one("SELECT * FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (task_id,))
        self.assertNotEqual(attempt_a["attempt_id"], attempt_b["attempt_id"])

        # ---- B completes and its result is accepted (written as the result pipeline leaves it)
        job_b = self.job_row(attempt_b, "ACCEPTED", base_sha)
        manifest = {"dispatch_id": job_b, "candidate_sha": "c" * 40}
        digest_b = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
        self.raw("UPDATE worker_jobs SET state='FINISHED',finished_at='2026-01-01T00:10:00+00:00',manifest_json=?,manifest_digest=? WHERE job_id=?", (json.dumps(manifest), digest_b, job_b))
        packet_b = json.dumps({"status": "SUCCEEDED", "dispatch_id": job_b, "completed_at": "2026-01-01T00:10:00+00:00"}, sort_keys=True)
        self.raw("UPDATE attempts SET status='SUCCEEDED',result_packet_json=?,result_commit_sha=?,completed_at='2026-01-01T00:10:00+00:00' WHERE attempt_id=?",
                 (packet_b, "c" * 40, attempt_b["attempt_id"]))
        self.raw("UPDATE tasks SET state='ACCEPTED' WHERE task_id=?", (task_id,))
        before = self.snapshot(task_id)

        # ---- the pressure clears and A's worker hands its work over: a result is refused, the partial work is taken as evidence only
        with self.assertRaises(WorkerRefusal) as refused:
            self.upload(job_a, "bundle", self.partial_bundle(base_sha))
        self.assertEqual((409, "lease_gone"), (refused.exception.status, refused.exception.code), "A cannot deliver a result bundle")
        with self.assertRaises(WorkerRefusal) as refused:
            self.service.finish(self.machine, job_a, {"dispatch_id": job_a, "source_runner_id": "runner-" + attempt_a["attempt_id"], "source_worktree_id": "w", "packet_sha256": "b" * 64,
                                                      "packet_bytes": 1, "base_sha": base_sha, "object_format": "sha1", "bundle_sha256": None, "bundle_bytes": None,
                                                      "candidate_sha": None, "tree_sha": None})      # (a well-formed description: the refusal is the job's state, not the body)
        self.assertEqual((409, "lease_gone"), (refused.exception.status, refused.exception.code), "A cannot finish: its job is no longer the step's")
        bundle = Path(self.temp.name) / "partial.bundle"
        self.assertFalse(self.upload(job_a, "partial", bundle)["idempotent"])
        partial_sha = hashlib.sha256(bundle.read_bytes()).hexdigest()
        self.service.stopped(self.machine, job_a, {"proof": "pressure cleared; the controller asked for the work as recovered evidence", "kind": "recovered", "partial_sha256": partial_sha})
        self.assertEqual(before, self.snapshot(task_id), "the hand-over itself changes no task, attempt, result, transfer or job state")

        # ---- the controller imports it as quarantined evidence
        outcome = self.controller.reconcile_worker_machines()
        self.assertEqual([f"recovered-{job_a}"], outcome["recovered"])
        recovered = [dict(row) for row in self.controller.db.query("SELECT * FROM recovered_work")]
        self.assertEqual(1, len(recovered), "one evidence row, for A only")
        self.assertEqual((job_a, attempt_a["attempt_id"], "IMPORTED", partial_sha), (recovered[0]["job_id"], recovered[0]["attempt_id"], recovered[0]["state"], recovered[0]["artifact_sha256"]))
        self.assertEqual(["feature.txt"], json.loads(recovered[0]["changed_files_json"]))
        self.assertTrue(recovered[0]["quarantine_ref"].startswith("refs/forgecommand/quarantine/"))
        self.assertEqual(recovered[0]["candidate_sha"], git(self.repo, "rev-parse", "--verify", recovered[0]["quarantine_ref"]))
        audit = self.one("SELECT details_json FROM audit_events WHERE event_type='REMOTE_RECOVERED_WORK_IMPORTED'")
        self.assertFalse(json.loads(audit["details_json"])["applied"])

        # ---- A changed nothing: task state, the completed attempt, the current result and its digest
        self.controller.reconcile_runtime()
        self.controller.reconcile_worker_machines()
        after = self.snapshot(task_id)
        self.assertEqual(before, after, "A's late hand-over changed no task, attempt, result, transfer or job state")
        self.assertEqual("ACCEPTED", after["task"]["state"])
        current = next(row for row in after["attempts"] if row["attempt_id"] == attempt_b["attempt_id"])
        self.assertEqual(("SUCCEEDED", packet_b, "c" * 40), (current["status"], current["result_packet_json"], current["result_commit_sha"]))
        self.assertEqual(("FINISHED", digest_b), after["jobs"][job_b][:2], "the current result's digest is B's")
        stale = next(row for row in after["attempts"] if row["attempt_id"] == attempt_a["attempt_id"])
        self.assertIsNone(stale["result_packet_json"], "A's work is evidence and never a result")
        self.assertEqual(UNCHARGED_ATTEMPT_STATUS, stale["status"])
        self.assertEqual(git(self.repo, "rev-parse", "HEAD"), base_sha, "the evidence is never applied to the project")

        # ---- nothing is retained without an owner
        # (retention removes a job's staged files only when the job has ended and its recovered work is decided, never while it is RECEIVED: retention.py ``_staging_decided``)
        self.assertTrue((job_directory(self.controller.settings.runtime_dir, job_a) / "artifacts" / "partial").is_file(), "the staged partial is A's job's own file")
        self.assertEqual("STOPPED", self.one("SELECT state FROM worker_jobs WHERE job_id=?", (job_a,))["state"], "A's job has ended")
        self.assertIsNotNone(recovered[0]["decided_at"], "its import decision is recorded, so retention may remove A's staged files")
        released = self.service.heartbeat(self.machine, job_a, {"state": "holding"})
        self.assertIn("release", [item["command"] for item in released["commands"]], "the machine is told it may let its copy go")
        self.service.heartbeat(self.machine, job_a, {"state": "holding", "acknowledged": ["release"]})
        self.assertIsNotNone(self.one("SELECT released_at FROM worker_jobs WHERE job_id=?", (job_a,))["released_at"])
        with self.assertRaises(WorkerRefusal) as refused:
            self.service.artifact_slot(self.machine, job_a, "partial")
        self.assertEqual("lease_gone", refused.exception.code, "a released job takes no further upload")
        self.assertEqual(before, self.snapshot(task_id))
