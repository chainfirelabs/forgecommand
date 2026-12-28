"""RC-F2k: the grant checks storage again, so a machine that moved to disk after the claim does not get a memory-only folder.

The memory check in folder_snapshot.prepare_remote runs after the claim, and the job is granted later.  A report in between can move the machine from memory to disk.
Here every storage value reaches the database through the machine's own report (WorkerService.report), the claim runs the real prepare_remote over a real scratch folder, and
the grant is the real WorkerService.offer.  Only "does the machine take folders at all" is stubbed to yes.  Neutral names; no network and no live controller.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from forgecommand import directory_grants, folder_snapshot
from forgecommand.machine_ca import fingerprint_of
from forgecommand.project_cache import ACCESS_RELEASE_PREFIX
from forgecommand.pull_adapter import PullAdapter, job_directory, write_private
from tests.test_px11_r8_retained_release import MACHINE, ReleaseWorld, setUpModule  # noqa: F401
from tests.test_rc_f1_folders_controller import ATTEMPT, DECISION, GRANT, JOB, LEASE, PROJECT, STAMP, TASK
from tests.test_rc_f2i_store_snapshot_storage import _Adapter
from tests.test_work_project_migration import project as insert_project

AGAIN = "job-folder-2"


class GrantStorageWorld(ReleaseWorld):
    def setUp(self) -> None:
        super().setUp()
        self.approve()
        self.runtime = Path(self.controller.settings.runtime_dir)
        self.adapter = _Adapter(self.db, self.runtime)
        self.shared = self.state_dir.parent / "shared"
        (self.shared / "reference-data").mkdir(parents=True)
        (self.shared / "reference-data" / "notes.txt").write_text("example notes\n", encoding="utf-8")
        self.worker_service.settings = SimpleNamespace(directory_grant_roots=(str(self.shared),))
        self.answers: list[bool] = []

    def machine(self) -> dict[str, Any]:
        return dict(self.controller.enrollment.authenticate(fingerprint_of(self.identity.certificate_path.read_text())))

    def claim(self, require_memory: bool) -> None:
        """A live grant, then the claim: the real prepare_remote with the adapter's storage_of, its entries kept as the attempt's packet, and the step's job offered."""
        path = self.shared / "reference-data"
        with self.db.transaction() as connection:
            insert_project(connection, PROJECT)
            connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,?,?, '[]', 'p', 0, ?)",
                               (DECISION, PROJECT, "directory_access", f"{PROJECT}:a", STAMP))
            for event in ("PENDING", "ANSWERED", "APPLIED"):
                connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)",
                                   (DECISION, event, "recommended" if event != "PENDING" else None, "alice", STAMP))
            connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at,name,remote_ok,remote_ok_by,remote_ok_at,"
                               "require_memory) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                               (GRANT, PROJECT, str(path), str(self.shared), DECISION, "alice", STAMP, "reference-data", 1, "alice", STAMP, int(require_memory)))
        frozen = {"grant_id": GRANT, "path": str(path), "mount": f"{directory_grants.MOUNT_ROOT}/1", "name": "reference-data", "remote_ok": True, "require_memory": require_memory}
        seen = os.stat(path)
        entries = folder_snapshot.prepare_remote({"directory_grants": [frozen]}, machine_id=MACHINE, machine_name="example-machine", receives_folders=self.adapter.receives_folders,
                                                 storage_of=self.adapter.snapshot_storage, recheck=lambda: [SimpleNamespace(grant_id=GRANT, dev=seen.st_dev, ino=seen.st_ino)],
                                                 target=self.runtime / "staged-folders")
        self.assertEqual([entry["require_memory"] for entry in entries], [require_memory])
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES('p','1','p1','{}','now')")
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                               "network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               ("repo-folder-1", "1", "github", "o", "none", "none", str(self.shared), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,current_attempt,"
                               "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", (TASK, "repo-folder-1", "RUNNING", "o", "LOW", "none", '["src/**"]', "[]", 1, "now", "now"))
        self.entries = entries
        self.offer_job(JOB, ATTEMPT, 1)

    def offer_job(self, job_id: str, attempt_id: str, number: int) -> None:
        """The attempt keeps the claimed entries as its packet, and its job is offered to the machine."""
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,"
                               "task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                               (attempt_id, TASK, number, job_id, "a" * 40, str(self.shared / "result.json"), json.dumps({"directory_snapshots": self.entries}), "v", "p1", "1.0",
                                "RUNNING"))
        adapter = PullAdapter(self.db, self.runtime)
        directory = job_directory(self.runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700, exist_ok=True)
        (directory / "artifacts").mkdir(mode=0o700, exist_ok=True)
        digest, size = write_private(directory / "inputs" / "packet", b'{"packet": true}')
        with self.db.transaction() as connection:
            adapter.create_job(connection, job_id=job_id, kind="STEP", machine_id=MACHINE, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name="local-model",
                               base_sha="a" * 40, packet_sha256=digest, inputs=[{"name": "packet", "sha256": digest, "bytes": size}], documents_delivered=False,
                               task_id=TASK, attempt_id=attempt_id, lease_id=LEASE if job_id == JOB else f"lease-{job_id}")

    def grant(self) -> bool:
        """The real grant (WorkerService.offer); what record_copy_sent answered is kept in ``answers``."""
        real = folder_snapshot.record_copy_sent

        def watched(*args: Any, **kwargs: Any) -> bool:
            answer = real(*args, **kwargs)
            self.answers.append(answer)
            return answer
        with mock.patch.object(folder_snapshot, "record_copy_sent", watched):
            return self.worker_service.offer(self.machine(), {"free_slots": 1})["job"] is not None

    def copy_rows(self) -> list[dict[str, Any]]:
        return [json.loads(row["details_json"]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type=?", (folder_snapshot.COPY_SENT,))]

    def job(self, job_id: str = JOB) -> Any:
        return self.db.query("SELECT state,stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (job_id,))[0]


class GrantChecksStorageTests(GrantStorageWorld):
    def test_a_machine_that_moved_to_disk_after_the_claim_is_refused_at_the_grant(self) -> None:
        self.report(snapshot_storage="memory")
        self.claim(require_memory=True)
        self.report(snapshot_storage="disk")
        self.assertFalse(self.grant())
        self.assertEqual(self.answers, [False])
        self.assertEqual(self.copy_rows(), [])
        job = self.job()
        self.assertEqual((job["state"], job["stop_kind"]), ("STOPPED", "never-accepted"))
        self.assertTrue(job["stop_proof"].startswith(ACCESS_RELEASE_PREFIX))
        self.assertFalse(self.grant())      # (the released job is not handed out again)
        # the step can be picked again: back in memory, the next attempt's job is granted with one copy row
        self.report(snapshot_storage="memory")
        self.offer_job(AGAIN, "attempt-folder-2", 2)
        self.assertTrue(self.grant())
        self.assertEqual(self.job(AGAIN)["state"], "GRANTED")
        self.assertEqual([(row["job_id"], row["storage_expected"]) for row in self.copy_rows()], [(AGAIN, "memory")])

    def test_a_machine_that_says_nothing_at_the_grant_is_refused(self) -> None:
        self.report(snapshot_storage="memory")
        self.claim(require_memory=True)
        self.report()
        self.assertFalse(self.grant())
        self.assertEqual((self.answers, self.copy_rows()), ([False], []))

    def test_a_machine_in_memory_throughout_is_granted(self) -> None:
        self.report(snapshot_storage="memory")
        self.claim(require_memory=True)
        self.report(snapshot_storage="memory")
        self.assertTrue(self.grant())
        self.assertEqual(self.answers, [True])
        self.assertEqual([(row["job_id"], row["storage_expected"]) for row in self.copy_rows()], [(JOB, "memory")])

    def test_a_plain_folder_on_a_disk_machine_is_granted(self) -> None:
        self.report(snapshot_storage="disk")
        self.claim(require_memory=False)
        self.assertTrue(self.grant())
        self.assertEqual(self.answers, [True])
        self.assertEqual([(row["job_id"], row["storage_expected"]) for row in self.copy_rows()], [(JOB, "disk")])


del ReleaseWorld, GrantStorageWorld      # (bases only)
