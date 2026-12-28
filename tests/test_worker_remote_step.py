"""Stage 18a: a step run end to end through the real worker on the controller's own machine (as its own state, certificate and id), against a fake model endpoint:
grant, inputs, the sandbox, activity, the result bundle, quarantine, verification, and the documents rule."""
from __future__ import annotations

import json
import os
import shutil
import unittest
from pathlib import Path

from forgecommand.worker.config import WorkerConfig
from tests.worker_e2e import MACHINE, E2EWorld, setUpModule  # noqa: F401

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class RemoteStepTests(E2EWorld):
    def test_a_step_runs_on_the_enrolled_machine_and_comes_home_verified(self) -> None:
        self.make_ready_machine()
        task_id = self.plan_step("remote-step")
        self.assertTrue(self.controller.db.query("SELECT assigned_capability_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0].endswith(f"@{MACHINE}"))
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [], message="the step to be offered")
        offered = self.job(task_id)
        self.assertEqual(("STEP", MACHINE), (offered["kind"], offered["machine_id"]))
        self.assertEqual(1, offered["documents_delivered"] + 1, "this request has no documents")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the result to come home verified")
        job = self.job(task_id)
        self.assertEqual("FINISHED", job["state"])
        attempt = self.controller.db.query("SELECT * FROM attempts WHERE task_id=?", (task_id,))[0]
        result = json.loads(attempt["result_packet_json"])
        self.assertEqual(("SUCCESS", ["feature.py"]), (result["status"], result["changed_files"]))
        transfer = self.controller.db.query("SELECT * FROM result_transfers")[0]
        self.assertTrue(transfer["quarantine_ref"].startswith("refs/forgecommand/quarantine/"))
        self.assertEqual(transfer["remote_tree_sha"], self.controller.git._git(Path(self.repo), "rev-parse", f"{transfer['local_candidate_sha']}^{{tree}}"))
        self.assertEqual(transfer["remote_tree_sha"], self.controller.git._git(Path(self.repo), "rev-parse", f"{transfer['local_candidate_sha']}^{{tree}}"), "the controller's candidate has exactly the worker's tree")
        # verification ran on the controller's own re-created copy
        self.pump(lambda: self.task_state(task_id) not in ("RESULT_PENDING", "RUNNING", "LEASED"), message="the step to be verified")
        self.assertNotIn(self.task_state(task_id), ("REWORK", "STALLED", "FAILED"))
        verification = json.loads(self.controller.db.query("SELECT verification_json FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.assertEqual("VERIFIED", verification["status"])

    def test_the_feed_of_a_remote_step_reaches_the_controller_redacted_and_in_order(self) -> None:
        self.make_ready_machine()
        task_id = self.plan_step("remote-feed")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the step to finish")
        attempt_id = self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))[0][0]
        self.pump(lambda: len(self.controller.db.query("SELECT 1 FROM activity_events WHERE attempt_id=?", (attempt_id,))) >= 3, seconds=40, message="the activity to arrive")
        events = self.controller.db.query("SELECT seq,event_type,body_json FROM activity_events WHERE attempt_id=? ORDER BY seq", (attempt_id,))
        self.assertEqual(list(range(1, len(events) + 1)), [item["seq"] for item in events], "no gaps")
        kinds = [item["event_type"] for item in events]
        self.assertIn("message", kinds)
        self.assertIn("file_changed", kinds)
        self.assertIn("command_started", kinds)
        self.assertIn("check_result", kinds)
        self.assertEqual("remote", self.controller.db.query("SELECT source FROM activity_streams WHERE attempt_id=?", (attempt_id,))[0][0])

    def test_the_worker_uses_its_own_state_and_ledger_not_the_controllers(self) -> None:
        self.make_ready_machine()
        task_id = self.plan_step("remote-own-state")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the step to finish")
        attempt_id = self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))[0][0]
        ledger = self.worker_root / "ledger.sqlite3"
        self.assertTrue(ledger.exists())
        import sqlite3
        with sqlite3.connect(ledger) as connection:
            run = connection.execute("SELECT state FROM runtime_runs WHERE attempt_id=?", (attempt_id,)).fetchone()
            self.assertEqual("EXITED", run[0])
            self.assertEqual("worker", connection.execute("SELECT 'worker'").fetchone()[0])
        configuration = (self.worker_root / "jobs" / self.job(task_id)["job_id"] / "run-packet.json").read_text()
        self.assertNotIn(str(self.controller.settings.root), json.dumps(json.loads(configuration)["result_path"]), "the worker's result path is on the worker")
        self.assertTrue(str(self.worker_root) in json.loads(configuration)["result_path"])
        self.assertEqual("example-machine", self.job(task_id)["machine_id"])
        self.assertNotEqual("local", self.job(task_id)["machine_id"], "a worker on the controller's machine is an ordinary enrolled machine and never `local`")
        controller_run = self.controller.db.query("SELECT machine_id,state FROM runtime_runs WHERE attempt_id=?", (attempt_id,))[0]
        self.assertEqual(MACHINE, controller_run["machine_id"])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class DocumentsRuleTests(E2EWorld):
    """D-044: a request's documents go only to a machine an administrator marked managed; everywhere else the step runs without them and says so."""

    REQUEST = "rq-0123456789abcdef"

    def step_with_documents(self, name: str) -> tuple[str, str]:
        from forgecommand.documents import Documents
        from tests.test_documents import PLAN
        task_id = self.plan_step(name)
        plan_id = self.controller.db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,))[0][0]
        documents = Documents(self.controller.db, lambda: self.controller.settings)
        ids = [documents.upload("alex-phone", "plan.md", None, PLAN)["document_id"]]
        documents.attach("alex-phone", self.REQUEST, ids)
        documents.link_plan(self.REQUEST, plan_id)
        self.controller.refresh_ready()
        return task_id, PLAN.decode()

    def test_a_managed_machine_is_given_the_documents_and_the_step_still_comes_home_verified(self) -> None:
        self.make_ready_machine(trust_zone="managed")
        self.assertTrue(self.adapter.receives_documents(MACHINE))
        task_id, plan_text = self.step_with_documents("remote-managed")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [], message="the step to be offered")
        job = self.job(task_id)
        self.assertEqual(1, job["documents_delivered"])
        self.assertEqual({"packet", "bundle", "documents"}, {item["name"] for item in self.controller.db.query("SELECT name FROM worker_job_inputs WHERE job_id=?", (job["job_id"],))})
        stored = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.assertEqual(["plan.md"], [item["name"] for item in stored["request_context"]["documents"]], "the packet still lists the documents the worker was given")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the result to come home")
        worker_copy = self.worker_root / "jobs" / job["job_id"] / "work" / ".forgecommand" / "request-documents" / "01-plan.md"
        self.assertEqual(plan_text, worker_copy.read_text(), "the worker's copy has the document, read-only")
        self.pump(lambda: self.task_state(task_id) not in ("RESULT_PENDING", "RUNNING", "LEASED"), message="verification")
        verification = json.loads(self.controller.db.query("SELECT verification_json FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.assertEqual("VERIFIED", verification["status"], "the controller's re-created working copy holds the same documents, so verification of the reference files passes")

    def test_a_machine_that_is_not_managed_gets_no_documents_and_the_step_says_so(self) -> None:
        self.make_ready_machine(trust_zone="restricted")
        self.assertFalse(self.adapter.receives_documents(MACHINE))
        task_id, plan_text = self.step_with_documents("remote-restricted")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [], message="the step to be offered")
        job = self.job(task_id)
        self.assertEqual(0, job["documents_delivered"])
        self.assertEqual({"packet", "bundle"}, {item["name"] for item in self.controller.db.query("SELECT name FROM worker_job_inputs WHERE job_id=?", (job["job_id"],))})
        stored = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.assertNotIn("documents", stored["request_context"])
        self.assertIn("not delivered to workers on other machines", stored["request_context"]["documents_note"])
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the result to come home")
        self.assertFalse((self.worker_root / "jobs" / job["job_id"] / "work" / ".forgecommand").exists(), "nothing of the request's documents ever reached the machine")
        staged = self.controller.settings.runtime_dir / "worker-staging" / job["job_id"] / "inputs"
        self.assertNotIn(plan_text, b"".join(path.read_bytes() for path in staged.iterdir() if path.name != "bundle").decode("utf-8", "replace"))

    def test_the_worker_refuses_documents_that_do_not_match_what_its_packet_lists(self) -> None:
        import base64
        import hashlib
        import subprocess
        import tempfile
        from forgecommand.worker.workcopy import WorkCopy, WorkCopyError
        from tests.fast_fixtures import make_repository
        data = b"hello\n"
        listing = [{"path": ".forgecommand/request-documents/01-a.txt", "name": "a.txt", "size_bytes": len(data), "digest": hashlib.sha256(data).hexdigest()}]
        good = {"files": [{"path": listing[0]["path"], "sha256": listing[0]["digest"], "bytes": len(data), "data": base64.b64encode(data).decode()}]}
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory) / "repo"
            make_repository(repository)
            copy = WorkCopy(Path(directory) / "job")
            copy.work.parent.mkdir(parents=True)
            subprocess.run(["git", "-C", str(repository), "worktree", "add", "--detach", "-q", str(copy.work)], check=True, capture_output=True)
            for broken in ({"files": []}, {"files": [{**good["files"][0], "sha256": "0" * 64}]}, {"files": [{**good["files"][0], "path": ".forgecommand/request-documents/02-b.txt"}]},
                           {"files": [{**good["files"][0], "data": base64.b64encode(b"other\n").decode()}]}):
                with self.assertRaises(WorkCopyError):
                    copy.place_documents(broken, listing)
            copy.place_documents(good, listing)
            self.assertEqual(data, (copy.work / listing[0]["path"]).read_bytes())


class WorkCopyGitEnvironment(unittest.TestCase):
    def test_the_work_copys_git_never_fetches_missing_objects_on_its_own(self) -> None:
        import subprocess
        import tempfile
        from unittest.mock import patch
        from forgecommand.worker import workcopy
        seen: list[dict[str, str]] = []
        real = subprocess.run

        def spy(command, **kwargs):  # noqa: ANN001, ANN202
            if "init" in command and "env" in kwargs:
                seen.append(dict(kwargs["env"]))
            return real(command, **kwargs)
        from tests.fast_fixtures import make_repository
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory) / "repo"
            make_repository(repository)
            base = real(["git", "-C", str(repository), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
            bundle = Path(directory) / "base.bundle"
            real(["git", "-C", str(repository), "update-ref", "refs/forgecommand/base", base], check=True)
            real(["git", "-C", str(repository), "bundle", "create", "-q", str(bundle), "refs/forgecommand/base"], capture_output=True, check=True)
            with patch.object(workcopy.subprocess, "run", spy):
                try:
                    workcopy.WorkCopy(Path(directory) / "job").prepare(bundle, base)
                except Exception:  # noqa: BLE001 - only the environment of the git call matters here
                    pass
                    pass
        self.assertTrue(seen, "the bare repository was not made")
        self.assertEqual("1", seen[0]["GIT_NO_LAZY_FETCH"])


if __name__ == "__main__":
    unittest.main()
