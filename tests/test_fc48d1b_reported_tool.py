"""FC-48d1b: a remote worker reports the agent tool it actually ran, and the qualification case reader refuses a remote case whose reported tool differs from the bound one.

The bound triple is the one the controller put in the step's own task packet.  The report (``agent_tool_reported`` in the result packet) is untrusted evidence: a mismatch or an absence
fails the case; a match grants nothing beyond what the case's own controller-verified evidence earns.  A case that ran on the controller's machine ignores the field."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import qualification_run as run
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.worker import executor
from forgecommand.worker.executor import JobExecution
from tests.worker_e2e import E2EWorld, setUpModule  # noqa: F401  (the module's scratch databases)

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")
VERSION = "example-agent/1.0"
SHA = hashlib.sha256(b"qualified agent bytes").hexdigest()
OTHER_SHA = hashlib.sha256(b"other agent bytes").hexdigest()
BOUND = {"adapter_id": RUNTIME_ADAPTER_ID, "version": VERSION, "sha256": SHA}


class FakeDatabase:
    """Just the tables the verdict reads, in memory (rows are readable by name)."""

    def __init__(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript("""
            CREATE TABLE attempts(attempt_id, task_id, attempt_number, status, base_sha, result_commit_sha, result_packet_json, task_packet_json, verification_json);
            CREATE TABLE integration_jobs(task_id, status, integration_sha, verification_json, created_at);
            CREATE TABLE attempt_qualifications(attempt_id, status, reason_code);
            CREATE TABLE worker_jobs(attempt_id, kind);""")

    def query(self, sql: str, args: tuple = ()) -> list:
        return self.connection.execute(sql, args).fetchall()


def controller_with(*, reported: object, bound: object = BOUND, remote: bool = True) -> SimpleNamespace:
    """A controller whose one attempt reached the human gate on a clean NO_CHANGE assessment, with a worker report of ``reported`` ("absent" leaves the field out)."""
    database = FakeDatabase()
    packet = {"status": "NO_CHANGE", "summary": "nothing to change"}
    if reported != "absent":
        packet["agent_tool_reported"] = reported
    template = {"worker_configuration": {} if bound is None else {"agent_tool": bound}}
    verification = {"status": "VERIFIED", "changed_files": [], "checks": [{"command": "true", "passed": True, "returncode": 0}]}
    connection = database.connection
    connection.execute("INSERT INTO attempts VALUES('a-1','t-1',1,'NO_CHANGE','b','',?,?,?)", (json.dumps(packet), json.dumps({"result_template": template}), json.dumps(verification)))
    connection.execute("INSERT INTO integration_jobs VALUES('t-1','VERIFIED_NO_CHANGE','','{}','2026-01-01')")
    connection.execute("INSERT INTO attempt_qualifications VALUES('a-1','QUALIFIED','OK')")
    if remote:
        connection.execute("INSERT INTO worker_jobs VALUES('a-1','STEP')")
    return SimpleNamespace(db=database)


CASE = SimpleNamespace(expects_change=False, changed=(), role="assessment", behaviour=None, assertions=())


def judge(controller: SimpleNamespace, *, agent_runtime: bool = True) -> tuple[bool, str, dict]:
    details: dict = {}
    passed, reason = run._judge_gate(controller, CASE, "t-1", details, agent_runtime=agent_runtime)
    return passed, reason, details


class ReaderTests(unittest.TestCase):
    def test_a_matching_report_changes_nothing(self) -> None:
        self.assertEqual((True, ""), judge(controller_with(reported=dict(BOUND)))[:2])

    def test_the_same_version_with_other_bytes_reported_is_a_fail_naming_both_hashes(self) -> None:          # S5
        passed, reason, details = judge(controller_with(reported={**BOUND, "sha256": OTHER_SHA}))
        self.assertFalse(passed)
        self.assertIn(SHA[:12], reason)
        self.assertIn(OTHER_SHA[:12], reason)
        self.assertIn("different agent tool", reason)
        self.assertIn("Next:", reason)
        self.assertIn("agent_tool_check", details)

    def test_a_difference_in_any_member_is_a_fail(self) -> None:
        for member, value in (("version", "example-agent/9.9"), ("adapter_id", "example-other")):
            self.assertFalse(judge(controller_with(reported={**BOUND, member: value}))[0], member)

    def test_an_absent_or_malformed_report_on_a_remote_agent_case_is_a_fail(self) -> None:
        for reported in ("absent", None, {}, "text", {**BOUND, "sha256": ""}, {"adapter_id": RUNTIME_ADAPTER_ID, "version": VERSION}, {**BOUND, "sha256": 7}):
            passed, reason, _ = judge(controller_with(reported=reported))
            self.assertFalse(passed, repr(reported))
            self.assertIn("did not report which agent tool", reason)
            self.assertIn(SHA[:12], reason)

    def test_a_step_with_no_recorded_bound_tool_cannot_be_checked_and_is_a_fail(self) -> None:
        passed, reason, _ = judge(controller_with(reported=dict(BOUND), bound=None))
        self.assertFalse(passed)
        self.assertIn("records no agent tool", reason)

    def test_a_local_case_ignores_the_field(self) -> None:
        for reported in ("absent", {**BOUND, "sha256": OTHER_SHA}, "text"):
            self.assertEqual((True, ""), judge(controller_with(reported=reported, remote=False))[:2], repr(reported))

    def test_another_runtime_is_not_checked(self) -> None:
        self.assertEqual((True, ""), judge(controller_with(reported="absent"), agent_runtime=False)[:2])

    def test_a_match_does_not_hide_a_failed_verification(self) -> None:
        controller = controller_with(reported=dict(BOUND))
        controller.db.connection.execute("UPDATE attempts SET verification_json=?", (json.dumps({"status": "FAILED", "checks": []}),))
        self.assertFalse(judge(controller)[0])


class WorkerReportTests(unittest.TestCase):
    def job(self, directory: Path) -> JobExecution:
        job = JobExecution.__new__(JobExecution)
        job.directory = directory
        return job

    def test_the_launched_copy_is_recorded_and_read_back_and_a_bad_record_reports_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            job = self.job(Path(temp))
            self.assertIsNone(job._launched_tool(), "the machine's own test job records nothing")
            job._record_launched_tool(SimpleNamespace(version=VERSION, sha256=SHA))
            self.assertEqual(BOUND, job._launched_tool())
            self.assertEqual(0o600, (Path(temp) / executor.LAUNCHED_TOOL_FILE).stat().st_mode & 0o777)
            (Path(temp) / executor.LAUNCHED_TOOL_FILE).write_text('{"sha256": 7}', encoding="utf-8")
            self.assertIsNone(job._launched_tool())
            (Path(temp) / executor.LAUNCHED_TOOL_FILE).write_text("not json", encoding="utf-8")
            self.assertIsNone(job._launched_tool())


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class WholePath(E2EWorld):
    def test_a_real_step_reports_the_copy_it_launched_and_the_report_is_kept_by_ingestion(self) -> None:
        self.make_ready_machine()
        sha = hashlib.sha256(self.agent.read_bytes()).hexdigest()
        task_id = self.plan_step("reported-tool")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the step to come home verified")
        attempt = self.controller.db.query("SELECT result_packet_json,task_packet_json FROM attempts WHERE task_id=?", (task_id,))[0]
        expected = {"adapter_id": RUNTIME_ADAPTER_ID, "version": "omp/18.0.6", "sha256": sha}
        self.assertEqual(expected, json.loads(attempt["result_packet_json"])["agent_tool_reported"])
        self.assertEqual(expected, json.loads(attempt["task_packet_json"])["result_template"]["worker_configuration"]["agent_tool"], "what was bound is what was reported")


if __name__ == "__main__":
    unittest.main()
