"""RC-S5g: when the agent does not start, the worker logs how its supervisor ended, how long it waited and what the run row recorded.

A start failure can leave ``supervisor.log`` empty: the supervisor was ended by a signal, was still running silently at the start deadline, or wrote its reason only in the
``runtime_runs`` row.  The worker now logs one ERROR line that says which, next to the end of the supervisor log.  The row is read before the worker's own UPDATE overwrites its
evidence, its reason is passed through ``redact_text`` and bounded, and the line never raises.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from forgecommand.security import REDACTION_MARKER
from forgecommand.worker import executor
from forgecommand.worker.executor import JobExecution, JobFailed

SENTENCE = "The agent did not start on this machine, so the step was not run."
# A made-up token in the shape of a hosted-git personal token: a known prefix and 36 letters and digits.
FAKE_TOKEN = "ghp_" + "Kp4Lm7" * 4 + "Vw2Xy5Zt8Rq1"


def row(state: str = "FAILED", evidence: object = None) -> dict:
    return {"state": state, "evidence_json": evidence}


class StartStatusLineTests(unittest.TestCase):
    def line(self, **kwargs) -> str:
        arguments = {"returncode": 1, "timed_out": False, "waited": 0.0, "row": None, **kwargs}
        with self.assertLogs("forgecommand.worker", level="ERROR") as captured:
            executor.log_start_status("job-1", **arguments)
        self.assertEqual(1, len(captured.records))
        self.assertEqual(logging.ERROR, captured.records[0].levelno)
        message = captured.records[0].getMessage()
        self.assertNotIn("\n", message)
        self.assertTrue(message.startswith("job job-1: the agent did not start; "))
        return message

    def test_an_exited_supervisor_gives_its_code_and_the_wait(self) -> None:
        message = self.line(returncode=3, waited=1.26)
        self.assertIn("the supervisor exited with code 3 before the worker stopped it", message)
        self.assertIn("waited 1.3 s", message)

    def test_a_signalled_supervisor_gives_the_signal_name(self) -> None:
        self.assertIn("the supervisor was ended by signal SIGKILL before the worker stopped it", self.line(returncode=-9))
        self.assertIn("the supervisor was ended by signal 200 before the worker stopped it", self.line(returncode=-200))

    def test_a_supervisor_still_running_at_the_deadline_was_stopped_by_the_worker(self) -> None:
        message = self.line(returncode=None, timed_out=True, waited=45.04)
        self.assertIn("the supervisor was still running at the deadline and the worker stopped it", message)
        self.assertIn("waited 45.0 s", message)
        early = self.line(returncode=None, timed_out=False)
        self.assertIn("the supervisor was still running when the run row ended the wait and the worker stopped it", early)

    def test_a_row_with_a_reason_gives_its_state_and_reason(self) -> None:
        message = self.line(row=row("FAILED", json.dumps({"reason": "the model endpoint refused the connection", "other": 1})))
        self.assertIn("run row FAILED, reason: the model endpoint refused the connection", message)

    def test_no_row_says_so(self) -> None:
        self.assertTrue(self.line(row=None).endswith("; no run row"))

    def test_a_bad_or_missing_reason_is_said_plainly(self) -> None:
        for evidence in (None, "{not json", json.dumps(["a"]), json.dumps({"other": 1}), json.dumps({"reason": ""})):
            with self.subTest(evidence=evidence):
                self.assertTrue(self.line(row=row("STARTING", evidence)).endswith("; run row STARTING, no recorded reason"))

    def test_a_secret_reason_is_redacted_and_a_long_reason_is_cut(self) -> None:
        message = self.line(row=row("FAILED", json.dumps({"reason": f"credential {FAKE_TOKEN} was offered\nby the agent"})))
        self.assertNotIn(FAKE_TOKEN, message)
        self.assertNotIn("Zt8Rq1", message)
        self.assertIn(REDACTION_MARKER, message)
        self.assertIn("was offered by the agent", message)
        long = self.line(row=row("FAILED", json.dumps({"reason": "r" * 1000})))
        reason = long.split("reason: ", 1)[1]
        self.assertEqual(executor.START_STATUS_REASON_CHARS, len(reason))
        self.assertEqual(300, executor.START_STATUS_REASON_CHARS)

    def test_the_line_never_raises(self) -> None:
        class Broken:
            def __getitem__(self, _key):
                raise RuntimeError("unreadable row")
        message = self.line(row=Broken())
        self.assertIn("the supervisor exited with code 1", message)
        self.assertIn("run row could not be read (RuntimeError)", message)


class SignalledSupervisor:
    """A supervisor that a signal has already ended."""

    pid = 4242

    def __call__(self, _command, **_kwargs):
        return self

    def poll(self) -> int:
        return -9


class StartAgentWiringTests(unittest.TestCase):
    """The real ``_start_agent`` logs the line, with the row as it was before the worker's own UPDATE."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_the_start_failure_logs_the_status_with_the_row_before_the_update(self) -> None:
        job = JobExecution.__new__(JobExecution)
        job.job_id, job.kind, job.process = "job-1", "STEP", None
        job.packet = {"task_id": "t", "attempt_id": "a", "dispatch_id": "d", "runtime_limit": 60, "read_scope": [], "allowed_write_scope": [], "required_checks": []}
        job.config = SimpleNamespace(root=self.root, policy=lambda: None, ledger_path=self.root / "worker.sqlite3")
        job.runner_id, job.runner, job.ledger = "runner", SimpleNamespace(), MagicMock()
        job.workcopy = SimpleNamespace(work=self.root / "work")
        job.live_questions, job.agent_configuration = None, None
        tool = SimpleNamespace(program=self.root / "agent", version="omp/18.0.6", sha256="0" * 64)
        updated = []
        job.ledger.transaction.side_effect = lambda: (updated.append(True), MagicMock())[1]

        def run_row():
            reason = "the agent did not reach its running state" if updated else "the supervisor recorded its own cause"
            return row("FAILED" if updated else "STARTING", json.dumps({"reason": reason}))

        def written(*, root, **_kwargs):
            root.mkdir(parents=True, exist_ok=True)
            (root / "models.yml").write_text("models: {}\n", encoding="utf-8")
            (root / "base.yml").write_text("base: {}\n", encoding="utf-8")

        store = MagicMock()
        store.transition.return_value = True
        store.bind_starting_process.return_value = True
        with patch.object(job, "_refuse_shared_directories", create=True), \
                patch.object(job, "_qualified_agent_tool", return_value=tool, create=True), \
                patch.object(job, "_record_launched_tool", create=True), \
                patch.object(job, "folder_options", return_value=({}, {}), create=True), \
                patch.object(job, "_run_row", side_effect=run_row, create=True), \
                patch.object(executor, "runner_directory", return_value=self.root / "runner"), \
                patch.object(executor, "OmpNativesCache", MagicMock()), \
                patch.object(executor, "OMPACPLaunch", MagicMock(build=MagicMock(return_value=SimpleNamespace(arguments=())))), \
                patch.object(executor, "record_prepared_run"), \
                patch.object(executor, "write_omp_acp_configuration", written), \
                patch.object(executor, "publish_omp_acp_model_catalog"), \
                patch.object(executor, "bind_run_configuration"), \
                patch.object(executor, "template_identity", return_value="worker-a"), \
                patch.object(executor, "supervisor_configuration", return_value={}), \
                patch.object(executor, "RuntimeRunStore", return_value=store), \
                patch.object(executor, "process_identity", return_value=object()), \
                patch.object(executor.subprocess, "Popen", SignalledSupervisor()), \
                self.assertLogs("forgecommand.worker", level="ERROR") as captured, \
                self.assertRaises(JobFailed) as caught:
            job._start_agent(SimpleNamespace(model_identity="example/model", url="http://127.0.0.1:8001/v1", supports_developer_role=True,  # noqa: SLF001 - the worker's launch step
                                             supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384))
        self.assertEqual(SENTENCE, str(caught.exception))
        self.assertTrue(updated)
        status = [record.getMessage() for record in captured.records if "supervisor log" not in record.getMessage()]
        self.assertEqual(1, len(status))
        self.assertIn("the supervisor was ended by signal SIGKILL before the worker stopped it", status[0])
        self.assertIn("run row STARTING, reason: the supervisor recorded its own cause", status[0])
        self.assertTrue(os.path.isdir(self.root / "runner"))


if __name__ == "__main__":
    unittest.main()
