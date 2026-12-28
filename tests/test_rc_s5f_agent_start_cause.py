"""RC-S5f: when the agent does not start, the worker's own log keeps the end of the supervisor log.

The supervisor writes its output to ``supervisor.log`` in the runner folder, and that folder goes away with the pod, so before this change the only trace of a start failure was the
sentence the controller is told.  The worker now logs a bounded, redacted tail of that file at ERROR before it raises.  These tests drive the real ``_start_agent`` (the launch step,
patched around as the FC-48d1a worker tests patch it) with a supervisor that ends at once.
"""
from __future__ import annotations

import logging
import os
import shutil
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
FAKE_TOKEN = "ghp_" + "Zx9Qw8" * 6


class EndedSupervisor:
    """A supervisor process that has already ended; ``write`` runs at launch with the log descriptor the worker opened."""

    def __init__(self, write) -> None:
        self.pid = 4242
        self.write = write

    def __call__(self, _command, **kwargs):
        self.write(kwargs["stdout"])
        return self

    def poll(self) -> int:
        return 1


class AgentStartCauseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.runner_dir = self.root / "runner"

    def start(self, write) -> JobFailed:
        job = JobExecution.__new__(JobExecution)
        job.job_id, job.kind, job.process = "job-1", "STEP", None
        job.packet = {"task_id": "t", "attempt_id": "a", "dispatch_id": "d", "runtime_limit": 60, "read_scope": [], "allowed_write_scope": [], "required_checks": []}
        job.config = SimpleNamespace(root=self.root, policy=lambda: None, ledger_path=self.root / "worker.sqlite3")
        job.runner_id, job.runner, job.ledger = "runner", SimpleNamespace(), MagicMock()
        job.workcopy = SimpleNamespace(work=self.root / "work")
        job.live_questions, job.agent_configuration = None, None
        tool = SimpleNamespace(program=self.root / "agent", version="omp/18.0.6", sha256="0" * 64)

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
                patch.object(job, "_run_row", return_value=None, create=True), \
                patch.object(executor, "runner_directory", return_value=self.runner_dir), \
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
                patch.object(executor.subprocess, "Popen", EndedSupervisor(write)), \
                self.assertRaises(JobFailed) as caught:
            job._start_agent(SimpleNamespace(model_identity="example/model", url="http://127.0.0.1:8001/v1", supports_developer_role=True,  # noqa: SLF001 - the worker's launch step
                                             supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384))
        return caught.exception

    def logged(self, write) -> tuple[JobFailed, list[logging.LogRecord]]:
        with self.assertLogs("forgecommand.worker", level="ERROR") as captured:
            failure = self.start(write)
        # RC-S5g logs the supervisor's exit status on its own line; these tests look at the supervisor log lines only.
        return failure, [record for record in captured.records if "supervisor log" in record.getMessage()]

    def test_the_end_of_the_supervisor_log_is_logged_redacted(self) -> None:
        socket_path = str(self.runner_dir / "state" / "agent.sock")
        lines = ["supervisor: starting", f"supervisor: credential {FAKE_TOKEN} was offered", f"supervisor: could not reach {socket_path}", "supervisor: ended before RUNNING"]
        failure, records = self.logged(lambda log: os.write(log, ("\n".join(lines) + "\n").encode("utf-8")))
        self.assertEqual(SENTENCE, str(failure))
        self.assertEqual(1, len(records))
        record = records[0]
        self.assertEqual(logging.ERROR, record.levelno)
        message = record.getMessage()
        self.assertIn("job job-1: the agent did not start; the end of the supervisor log follows:\n", message)
        self.assertNotIn(FAKE_TOKEN, message)
        self.assertIn(REDACTION_MARKER, message)
        self.assertIn(f"supervisor: could not reach {socket_path}", message)
        self.assertTrue(message.endswith("supervisor: ended before RUNNING"))

    def test_a_large_log_gives_only_its_bounded_tail(self) -> None:
        body = "".join(f"filler line {number:06d}\n" for number in range(20000)) + "the last line\n"
        _failure, records = self.logged(lambda log: os.write(log, body.encode("utf-8")))
        message = records[0].getMessage()
        tail = message.split("follows:\n", 1)[1]
        self.assertLessEqual(len(tail.encode("utf-8")), executor.SUPERVISOR_LOG_TAIL_BYTES)
        self.assertLessEqual(len(tail.splitlines()), executor.SUPERVISOR_LOG_TAIL_LINES)
        self.assertNotIn("filler line 000000", message)
        self.assertIn("filler line 019999", message)
        self.assertTrue(tail.endswith("the last line"))

    def test_a_token_cut_by_the_read_boundary_leaves_no_fragment(self) -> None:
        # A second made-up token of the same shape with a distinctive tail; the read boundary falls inside it, so its last 20 characters open the window.
        token = "ghp_" + "Kp4Lm7" * 4 + "Vw2Xy5Zt8Rq1"
        kept = 20
        waiting = "".join(f"supervisor: waiting {number:02d} " + "." * 170 + "\n" for number in range(20))
        pad = executor.SUPERVISOR_LOG_TAIL_BYTES - (kept + 1) - len(waiting) - len("supervisor: ended before RUNNING\n")
        after = waiting + "supervisor: " + "." * (pad - 1) + " ended before RUNNING\n"
        body = "".join(f"filler line {number:06d}\n" for number in range(50)) + f"supervisor: credential {token}\n" + after
        window = body.encode("utf-8")[-executor.SUPERVISOR_LOG_TAIL_BYTES:]
        self.assertTrue(window.startswith(token[-kept:].encode("utf-8") + b"\n"))  # the boundary cuts the token, as the test intends
        _failure, records = self.logged(lambda log: os.write(log, body.encode("utf-8")))
        message = records[0].getMessage()
        self.assertNotIn("Zt8Rq1", message)
        self.assertIn("supervisor: waiting 00 ", message)
        self.assertTrue(message.endswith(" ended before RUNNING"))

    def test_a_window_with_no_newline_logs_nothing_of_it(self) -> None:
        body = "supervisor: starting\n" + "Zt8Rq1" * 1000
        _failure, records = self.logged(lambda log: os.write(log, body.encode("utf-8")))
        self.assertEqual(1, len(records))
        message = records[0].getMessage()
        self.assertIn("its supervisor log is empty", message)
        self.assertNotIn("Zt8Rq1", message)

    def test_a_missing_log_gives_one_line(self) -> None:
        failure, records = self.logged(lambda _log: os.unlink(self.runner_dir / "supervisor.log"))
        self.assertEqual(SENTENCE, str(failure))
        self.assertEqual(1, len(records))
        self.assertIn("supervisor log is missing", records[0].getMessage())

    def test_a_symlink_is_not_followed(self) -> None:
        secret = self.root / "elsewhere.txt"
        secret.write_text(f"outside content {FAKE_TOKEN}\n", encoding="utf-8")

        def swap(_log: int) -> None:
            os.unlink(self.runner_dir / "supervisor.log")
            os.symlink(secret, self.runner_dir / "supervisor.log")

        failure, records = self.logged(swap)
        self.assertEqual(SENTENCE, str(failure))
        self.assertEqual(1, len(records))
        message = records[0].getMessage()
        self.assertIn("is a symbolic link, so it was not followed", message)
        self.assertNotIn("outside content", message)

    def test_a_fifo_or_folder_is_not_read(self) -> None:
        for name, make in (("fifo", os.mkfifo), ("folder", os.mkdir)):
            with self.subTest(kind=name):
                shutil.rmtree(self.runner_dir, ignore_errors=True)  # each subtest starts with no runner folder, as a fresh job does

                def swap(_log: int, make=make) -> None:
                    os.unlink(self.runner_dir / "supervisor.log")
                    make(self.runner_dir / "supervisor.log")

                failure, records = self.logged(swap)
                self.assertEqual(SENTENCE, str(failure))
                self.assertEqual(1, len(records))
                self.assertIn("is not a regular file, so it was not read", records[0].getMessage())


if __name__ == "__main__":
    unittest.main()
