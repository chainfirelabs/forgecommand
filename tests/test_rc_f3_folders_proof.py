"""RC-F3 proof: a step that reads a shared folder runs on a second machine through the real worker, over the pull path and over SSH.

The controller cuts a copy of the approved folder and sends it with the step.  The worker places the copy read-only, starts the agent through the real bubblewrap launch with the copy
mounted, the stand-in agent reads a file in the copy and writes what it read into the changed file, and the worker drops the copy when the agent ends.  The worker's removal notice
reaches the controller and is recorded.  The result then comes home through the transfer and passes the controller's checks.

KNOWN DEFECTS (both proofs fail until they are fixed in the product; nothing here works around them):
1. src/forgecommand/dispatch.py line 2095 (``_pre_claim_refusal``): ``frozen or grants`` counts every frozen grant, so a folder approved for remote use still keeps the step on the local
   machine.  The step stays READY and each cycle prepares and cancels an attempt.  The code should look only at the frozen grants that were not approved for remote use.
2. src/forgecommand/database.py line 3562: the ``folders`` job input is refused by the worker_job_inputs name check (see SchemaTakesFoldersInputTests).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand import folder_snapshot
from forgecommand.config import Settings
from forgecommand.kube_adapter import build_machine_adapter
from tests import worker_e2e
from tests.ssh_e2e import NEEDS as NEEDS_SSH_WORLD, SshWorld
from tests.worker_e2e import AGENT_SOURCE, E2EWorld, setUpModule  # noqa: F401

SLOW_END_TO_END = True          # the runner (scripts/run_tests_parallel.py) reads this tag without importing: --skip-slow leaves this module out of a quick run

BWRAP = "/usr/bin/bwrap"
SECOND = "machine-b"
FOLDER_NAME = "reference-data"
FILE_TEXT = "alpha data\n"
PROJECT = "pj-0123456789abcdef"
REQUEST = "rq-0123456789abcdef"
GRANT = "dg-aaaaaaaaaaaaaaaa"
DECISION = "dc-aaaaaaaaaaaaaaaa"
STAMP = "2026-10-28T00:00:00+00:00"
CHANGED = "# changed by the worker\\n"
READS_THE_COPY = ('"# folder: " + ask("fs/read_text_file", {"sessionId": SESSION, "path": "/grants/1/a.txt"})["content"].strip() + "\\n"')

BWRAP_REASON = "bubblewrap is not installed at /usr/bin/bwrap, so the real sandbox launch cannot be proved here"
SSHD_REASON = "OpenSSH (sshd, ssh, ssh-keygen) is not installed here, so the SSH path cannot be proved"
OTHER_REASON = "OpenSSL and git are needed"
NEEDS_TOOLS = bool(shutil.which("openssl") and shutil.which("git"))


class FolderStepMixin:
    """A stand-in agent that reads a file in the shared folder copy, and a project whose one approved folder is sent to the second machine."""

    def setUp(self) -> None:      # noqa: N802
        agent_folder = tempfile.TemporaryDirectory()
        self.addCleanup(agent_folder.cleanup)
        source = Path(agent_folder.name) / "folder_agent.py"
        text = AGENT_SOURCE.read_text()
        self.assertIn(f'"content": "{CHANGED}"', text)
        source.write_text(text.replace(f'"content": "{CHANGED}"', f'"content": {READS_THE_COPY}'))
        patcher = patch.object(worker_e2e, "AGENT_SOURCE", source)
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        self.service.settings = lambda: self.controller.settings      # the real service is built with the controller's settings, so the handover can read the allowed folders
        self.controller.machine_adapter = self.adapter = build_machine_adapter(self.controller)
        self.share = Path(self.temp.name) / "share"
        self.folder = self.share / FOLDER_NAME
        self.folder.mkdir(parents=True)
        (self.folder / "a.txt").write_text(FILE_TEXT, encoding="utf-8")
        (self.folder / "notes").mkdir()
        (self.folder / "notes" / "b.md").write_text("# b\n", encoding="utf-8")
        roots = (str(self.share),)
        self.controller.settings = replace(self.controller.settings, directory_grant_roots=roots)
        original = Settings.from_root

        def reloaded(root, *args, **kwargs):
            """The controller reads its settings again in each cycle; the reading carries the allowed folder, as a controller.json that lists it would."""
            return replace(original(root, *args, **kwargs), directory_grant_roots=roots)
        reload_patch = patch.object(Settings, "from_root", staticmethod(reloaded))
        reload_patch.start()
        self.addCleanup(reload_patch.stop)

    # ---- the project and its approved folder
    def link_project(self, task_id: str) -> None:
        """The step's plan belongs to a work project that has one live grant, approved for remote use under the name reference-data."""
        db = self.controller.db
        plan_id = db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0]
        with db.transaction() as connection:
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,'ACTIVE',?,?)", (PROJECT, "Docs", "alice", STAMP, STAMP))
            connection.execute("INSERT INTO work_project_members(work_project_id,member_id,role,granted_by,granted_at) VALUES(?,'alice','owner','alice',?)", (PROJECT, STAMP))
            connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,'submit')", (REQUEST, PROJECT, STAMP))
            connection.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES(?,?,?)", (plan_id, REQUEST, STAMP))
            connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,'directory_access',?,'[]','p',0,?)",
                               (DECISION, PROJECT, f"{PROJECT}:a", STAMP))
            for state in ("PENDING", "ANSWERED", "APPLIED"):
                connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)", (DECISION, state, "recommended" if state != "PENDING" else None, "alice", STAMP))
            connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at,name,remote_ok,remote_ok_by,remote_ok_at,require_memory) "
                               "VALUES(?,?,?,?,?,'alice',?,?,1,'alice',?,0)", (GRANT, PROJECT, str(self.folder), str(self.share), DECISION, STAMP, FOLDER_NAME, STAMP))

    def second_row(self) -> dict:
        return dict(self.controller.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (SECOND,))[0])

    def approve_second(self) -> None:
        self.controller.approve_machine(SECOND, actor="operator", admin=True, trust_zone="managed", repositories=[self.repository_id_of()], concurrency=1)

    def repository_id_of(self) -> str:
        from tests.test_machine_dispatch import REPOSITORY
        return REPOSITORY

    def prefer_second(self) -> None:
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET cost_rank=1 WHERE machine_id=?", (SECOND,))

    def events(self) -> list[str]:
        rows = self.controller.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'FOLDER_COPY_%' AND event_type<>? ORDER BY audit_id", (folder_snapshot.BYTES_SERVED,))
        return [str(row[0]) for row in rows]

    def jobs_of(self, task_id: str) -> list:
        return self.controller.db.query("SELECT machine_id,kind,state FROM worker_jobs WHERE task_id=?", (task_id,))

    def candidate_text(self, path: str = "feature.py") -> str:
        transfer = self.controller.db.query("SELECT * FROM result_transfers WHERE state='VERIFIED' ORDER BY rowid DESC")[0]
        shown = subprocess.run(["git", "-C", str(self.repo), "show", f"{transfer['local_candidate_sha']}:{path}"], capture_output=True, text=True, check=True)
        return shown.stdout

    def copies_on_the_worker(self, root: Path) -> list[str]:
        """The files and folders left under the worker's snapshot root, as relative paths (the tombstone folder is listed with what is in it)."""
        base = root / "snapshots"
        if not base.exists():
            return []
        found: list[str] = []
        for folder, names, files in os.walk(base):
            found.extend(str(Path(folder, name).relative_to(base)) for name in (*names, *files))
        return sorted(found)

    def where_it_stopped(self, task_id: str) -> str:
        """The step's state, its jobs, the copy events and the last audit rows, for a failure message."""
        db = self.controller.db
        recent = [f"{row['event_type']}: {str(row['reason'])[:200]}" for row in db.query("SELECT event_type,reason FROM audit_events ORDER BY audit_id DESC LIMIT 8")]
        refused = [str(dict(row))[:900] for row in db.query("SELECT * FROM audit_events WHERE event_type IN ('CAPABILITY_UNAVAILABLE','REMOTE_LEASE_SUSPENDED','DISPATCH_DEFERRED') ORDER BY audit_id DESC LIMIT 3")]
        return f"task {self.task_state(task_id)}, jobs {[tuple(row) for row in self.jobs_of(task_id)]}, copy events {self.events()}, recent audit {recent}, refusal {refused}"

    def assert_folder_step_verified(self, task_id: str, worker_root: Path) -> None:
        try:
            self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the result to come home verified")
        except AssertionError:
            self.fail(f"the result did not come home: {self.where_it_stopped(task_id)}")
        self.pump(lambda: self.task_state(task_id) not in ("RESULT_PENDING", "RUNNING", "LEASED"), message="the step to be verified")
        db = self.controller.db
        self.assertEqual([(SECOND, "STEP", "FINISHED")], [tuple(row) for row in self.jobs_of(task_id)])
        self.assertNotIn(self.task_state(task_id), ("REWORK", "STALLED", "FAILED"))
        attempt = db.query("SELECT * FROM attempts WHERE task_id=?", (task_id,))[0]
        self.assertEqual("VERIFIED", json.loads(attempt["verification_json"])["status"], "the controller's result check passed")
        result = json.loads(attempt["result_packet_json"])
        self.assertEqual(("SUCCESS", ["feature.py"]), (result["status"], result["changed_files"]))
        self.assertEqual("# folder: " + FILE_TEXT.strip(), self.candidate_text().strip(), "the agent read the file in the copy the worker placed")
        self.assertEqual("VERIFIED", db.query("SELECT state FROM result_transfers")[0]["state"])
        packet = json.loads(attempt["task_packet_json"])
        self.assertEqual([FOLDER_NAME], [item["name"] for item in packet["directory_snapshots"]], "the step was frozen with the approved folder as a snapshot")
        self.assertNotIn("directory_grants", packet, "the stored packet names no path of this machine")
        self.assertIn("folders", {row["name"] for row in db.query("SELECT name FROM worker_job_inputs WHERE job_id IN (SELECT job_id FROM worker_jobs WHERE task_id=?)", (task_id,))})
        self.pump(lambda: folder_snapshot.COPY_REMOVED in self.events(), seconds=60, message="the removal of the copy to be recorded")
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED], self.events(), "one copy was sent and one removal was acknowledged")
        left = self.copies_on_the_worker(worker_root)
        self.assertEqual([], [name for name in left if name.endswith(("a.txt", "b.md"))], f"no copied file is left on the worker: {left}")
        self.assertEqual([], [name for name in left if "/" not in name and name not in ("tombstones",)], f"no copy folder is left on the worker: {left}")


class SchemaTakesFoldersInputTests(unittest.TestCase):
    """KNOWN DEFECT (found by this proof, product file not changed here): the staged ``folders`` input is stored in ``worker_job_inputs``, whose name check lists only
    packet, bundle, documents and skills (src/forgecommand/database.py line 3562, schema 97).  The insert fails and the launch is held for reconciliation.  This test fails until a
    schema step adds ``folders`` to the list."""

    def test_the_job_input_table_accepts_a_folders_input(self) -> None:
        from forgecommand.database import Database
        with tempfile.TemporaryDirectory() as scratch:
            database = Database(Path(scratch) / "controller.sqlite3")
            database.migrate()
            rows = database.query("SELECT sql FROM sqlite_master WHERE name='worker_job_inputs'")
        self.assertIn("'folders'", rows[0][0], "the worker_job_inputs name check does not list folders")


@unittest.skipUnless(NEEDS_TOOLS, OTHER_REASON)
@unittest.skipUnless(os.path.exists(BWRAP), BWRAP_REASON)
class PullPathProofTests(FolderStepMixin, E2EWorld):
    def bring_up_second(self) -> None:
        """Enrol, approve as managed, run the machine test through the real worker, and wait until the machine is approved."""
        self.enroll_worker(SECOND)
        self.approve_second()
        self.start_worker()
        self.pump(lambda: self.second_row()["state"] == "APPROVED", message="the test job of the second machine")
        self.prefer_second()

    def test_a_step_that_reads_a_shared_folder_copy_runs_on_the_second_machine_and_the_copy_is_removed(self) -> None:
        self.bring_up_second()
        task_id = self.plan_step("folder-read")
        self.link_project(task_id)
        self.controller.refresh_ready()
        self.assert_folder_step_verified(task_id, self.worker_root)


@unittest.skipUnless(NEEDS_TOOLS, OTHER_REASON)
@unittest.skipUnless(os.path.exists(BWRAP), BWRAP_REASON)
@unittest.skipUnless(NEEDS_SSH_WORLD, SSHD_REASON)
class SshPathProofTests(FolderStepMixin, SshWorld):
    def bring_up_second(self) -> None:
        """Add the machine, check it, approve it as managed, let its test job run over the session, and wait until it is approved."""
        self.add_machine(SECOND)
        self.assertTrue(self.controller.ssh_check(SECOND, actor="admin")["passed"])
        self.approve_second()
        self.start_sessions()
        self.pump(lambda: self.second_row()["state"] == "APPROVED", seconds=120, message="the test job of the second machine over SSH")
        self.prefer_second()

    def test_a_step_that_reads_a_shared_folder_copy_runs_over_ssh_and_the_copy_is_removed(self) -> None:
        self.bring_up_second()
        task_id = self.plan_step("folder-read")
        self.link_project(task_id)
        self.controller.refresh_ready()
        self.assert_folder_step_verified(task_id, self.worker_root)
        self.assertEqual("CONNECTED", self.session_row(SECOND)["state"])


if __name__ == "__main__":
    unittest.main()
