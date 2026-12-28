"""S-X4: the folders the controller stages for a machine (packet, bundle, documents) are cleaned up once the job has ended and its import decision is recorded.

Never an un-imported bundle, never a running job's folder, never a folder no job record explains.  A removed request's staged documents go with its documents.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand import retention
from forgecommand.config import Settings
from forgecommand.controller import Controller
from tests import fast_fixtures

REPO = Path(__file__).resolve().parents[1]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class WorkerStagingRetentionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(REPO / "config", self.root / "config")
        self.controller = Controller.from_root(self.root)
        self.settings = Settings.from_root(self.root)
        self.staging = Path(self.settings.runtime_dir) / "worker-staging"
        self.staging.mkdir(parents=True, mode=0o700, exist_ok=True)
        policy_path = self.root / "config" / "retention-policy.json"
        policy = json.loads(policy_path.read_text())
        policy["classes"]["worker_staging"] = {"enabled": True, "min_age_days": 1}
        policy_path.write_text(json.dumps(policy))
        self.later = datetime.now(UTC) + timedelta(days=3)

    def job(self, name: str, state: str, *, attempt: str | None = None, partial: bool = False) -> Path:
        """A staged folder with its job record (raw rows: only the columns this cleanup reads matter)."""
        folder = self.staging / name
        (folder / "inputs").mkdir(parents=True, mode=0o700)
        (folder / "inputs" / "packet").write_bytes(b"packet")
        (folder / "inputs" / "documents").write_bytes(b"a staged copy of a document")
        if partial:
            (folder / "artifacts" / "partial").mkdir(parents=True)
        raw = sqlite3.connect(self.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("PRAGMA ignore_check_constraints=ON")
        raw.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,task_id,attempt_id,dispatch_id,runner_id,lease_id,state,endpoint_name,base_sha,packet_sha256,offered_at,finished_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (name, "STEP", "machine-one", f"task-{name}", attempt, name, "runner-" + name, "lease-" + name, state, "endpoint", "a" * 40, "b" * 64,
                                                            "2026-01-01T00:00:00+00:00", "2026-01-01T00:10:00+00:00"))
        raw.commit()
        return folder

    def transfer(self, attempt: str, state: str) -> None:
        raw = sqlite3.connect(self.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("PRAGMA ignore_check_constraints=ON")
        raw.execute("INSERT INTO result_transfers(transfer_id,attempt_id,task_id,machine_id,source_runner_id,source_worktree_id,manifest_digest,base_sha,artifact_sha256,artifact_bytes,packet_sha256,"
                    "state,requested_at,requested_by,request_reason,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("tr-" + attempt, attempt, "task-x", "machine-one", "runner", "wt", "c" * 64, "a" * 40, "d" * 64, 10, "e" * 64, state, "2026-01-01T00:00:00+00:00", "test", "test", "2026-01-01T00:00:00+00:00"))
        raw.commit()

    def plan(self) -> dict:
        return retention.plan_gc(self.settings, now=self.later)

    def test_an_ended_job_with_a_recorded_import_decision_is_removed_and_the_removal_is_recorded(self) -> None:
        done = self.job("job-imported", "FINISHED", attempt="att-1")
        self.transfer("att-1", "VERIFIED")
        withdrawn = self.job("job-withdrawn", "WITHDRAWN")
        plan = self.plan()
        self.assertEqual(sorted([str(done), str(withdrawn)]), sorted(item["subject"] for item in plan["delete"]))
        self.assertIn("worker_staging", plan["enabled_classes"])
        applied = retention.apply_gc(self.settings, confirm=plan["plan_digest"], now=self.later)
        self.assertEqual(2, applied["DELETED"])
        self.assertFalse(done.exists() or withdrawn.exists())
        recorded = [json.loads(row[0]) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='GC_WORKER_STAGING'")]
        self.assertEqual(2, len(recorded))
        self.assertTrue(all(item["outcome"] == "DELETED" for item in recorded))

    def test_nothing_is_removed_that_could_be_the_only_copy_or_is_still_in_use(self) -> None:
        running = self.job("job-running", "ACCEPTED")
        waiting = self.job("job-no-decision", "FINISHED", attempt="att-2")                  # finished, but its result was never imported or rejected
        requested = self.job("job-requested", "FINISHED", attempt="att-3")
        self.transfer("att-3", "REQUESTED")
        partial = self.job("job-partial", "STOPPED", partial=True)                           # a partial bundle with no recorded decision
        orphan = self.staging / "no-record"
        (orphan / "inputs").mkdir(parents=True, mode=0o700)
        plan = self.plan()
        self.assertEqual([], plan["delete"])
        reasons = " ".join(plan["kept_reasons"])
        for expected in ("is ACCEPTED, not ended", "no recorded import decision", "partial result bundle", "no job record"):
            self.assertIn(expected, reasons)
        for folder in (running, waiting, requested, partial, orphan):
            self.assertTrue(folder.exists(), folder)

    def test_a_young_folder_and_a_disabled_class_are_left_alone(self) -> None:
        done = self.job("job-recent", "WITHDRAWN")
        self.assertEqual([], retention.plan_gc(self.settings, now=datetime(2026, 1, 1, 12, tzinfo=UTC))["delete"], "younger than the policy's minimum age")
        policy_path = self.root / "config" / "retention-policy.json"
        policy = json.loads(policy_path.read_text())
        policy["classes"]["worker_staging"]["enabled"] = False
        policy_path.write_text(json.dumps(policy))
        self.assertEqual([], self.plan()["delete"])
        self.assertTrue(done.exists())

    def test_the_shipped_policy_and_an_older_policy_file_without_the_class_both_load_with_it_off(self) -> None:
        shipped = json.loads((REPO / "config" / "retention-policy.json").read_text())
        self.assertEqual({"enabled": False, "min_age_days": 1}, shipped["classes"]["worker_staging"])
        policy_path = self.root / "config" / "retention-policy.json"
        older = json.loads(policy_path.read_text())
        del older["classes"]["worker_staging"]
        policy_path.write_text(json.dumps(older))
        self.assertEqual({"enabled": False, "min_age_days": 1}, retention.load_policy(self.settings)["classes"]["worker_staging"])

    def test_a_removed_requests_staged_documents_go_with_its_documents_once_the_job_has_ended(self) -> None:
        from forgecommand.documents import Documents
        ended = self.job("job-ended", "FINISHED", attempt="att-9")
        live = self.job("job-live", "ACCEPTED")
        raw = sqlite3.connect(self.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("PRAGMA ignore_check_constraints=ON")
        for job, task in (("job-ended", "task-job-ended"), ("job-live", "task-job-live")):
            raw.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status,task_type,title,read_scope_json,required_inputs_json,outputs_json) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", ("plan-1", "n-" + job, task, 0, "[]", "{}", "READY", "implementation", "t", "[]", "[]", "[]"))
        raw.execute("INSERT INTO request_documents(document_id,request_id,name,media_type,size_bytes,digest,uploader,uploaded_at,scan_status,scan_summary,sent_anyway) VALUES('doc-1','rq-0123456789abcdef','a.txt','text/plain',1,?, 'test','2026-01-01T00:00:00+00:00','CLEAN','',0)", ("f" * 64,))
        raw.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES('plan-1','rq-0123456789abcdef','2026-01-01T00:00:00+00:00')")
        raw.commit()
        Documents(self.controller.db, lambda: self.settings).remove_for_request("rq-0123456789abcdef", "the request was removed")
        self.assertFalse((ended / "inputs" / "documents").exists(), "the ended job's staged copy of the documents is gone")
        self.assertTrue((ended / "inputs" / "packet").exists(), "the rest of its folder is left to the retention policy")
        self.assertTrue((live / "inputs" / "documents").exists(), "a job still running keeps what it was given")


if __name__ == "__main__":
    unittest.main()
