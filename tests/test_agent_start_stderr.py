"""When the agent tool exits at start, the run evidence says why.

Before: ``ACPProcessRunner.start`` started the agent with ``stderr=DEVNULL``, so an agent that ended before answering left only
"ACP process ended before responding" (no exit status, no error output) and the dispatch was classed as a controller fault.  Now the
agent's error output is read on a thread into a bounded buffer (the last 8 KiB), redacted, and recorded with the exit status in the run
evidence; such a run is an agent start failure whose next step names ``forgecommand agent-tool status`` and the sandbox check.

Concurrency: the reader thread is recorded only once it has started (under the runner's lock); it ends when the process ends, even when
another process still holds the pipe; the buffer never holds more than the bound.  Fakes only: a tiny Python program, no model, no network.
"""
from __future__ import annotations

import os
import sys
import threading
import time
import unittest
from unittest.mock import Mock, patch

from forgecommand.runtime import acp
from forgecommand.runtime import acp_supervisor

TOKEN = b"t" * 32


def runner_for(code: str) -> acp.ACPProcessRunner:
    launch = acp.OMPACPLaunch((sys.executable, "-c", code), dict(os.environ))
    return acp.ACPProcessRunner(launch=launch, store=Mock(), runner_id="run-1", token=TOKEN, transition_on_start=False)


def ended(runner: acp.ACPProcessRunner) -> None:
    runner.process.wait(timeout=10)


class StderrTailTests(unittest.TestCase):
    def test_an_agent_that_exits_at_start_leaves_its_error_output_and_exit_status(self) -> None:
        runner = runner_for("import sys; sys.stderr.write('error: cannot reserve the address space\\napi_key=sk-abcdefghijklmnopqrstuvwxyz0123456789\\n'); sys.exit(3)")
        runner.start()
        ended(runner)
        tail = runner.stderr_tail()
        self.assertIn("error: cannot reserve the address space", tail)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz0123456789", tail, "the tail is redacted")
        self.assertEqual(3, runner.process.returncode)
        runner.close()

    def test_the_buffer_keeps_only_the_last_bytes(self) -> None:
        runner = runner_for("import sys; sys.stderr.write(''.join('line %d\\n' % n for n in range(40000)) + 'THE-END\\n'); sys.exit(1)")
        runner.start()
        ended(runner)
        tail = runner.stderr_tail()
        self.assertLessEqual(len(tail.encode()), acp.STDERR_TAIL_BYTES)
        self.assertTrue(tail.rstrip().endswith("THE-END"))
        runner.close()

    def test_the_reader_ends_when_the_process_ends_even_if_a_child_keeps_the_pipe(self) -> None:
        # The agent starts a grandchild that inherits stderr and outlives it: EOF never comes, the reader must still end.
        code = ("import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True); "
                "sys.stderr.write('started\\n'); sys.exit(1)")
        runner = runner_for(code)
        runner.start()
        ended(runner)
        reader = runner._stderr_thread
        self.assertIsNotNone(reader)
        reader.join(timeout=3)
        self.assertFalse(reader.is_alive(), "the stderr reader must end when the agent process ends")
        self.assertIn("started", runner.stderr_tail())
        runner.close()

    def test_no_reader_is_recorded_that_did_not_start_and_the_agent_is_stopped(self) -> None:
        runner = runner_for("import time; time.sleep(30)")
        with patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            with self.assertRaises(Exception):
                runner.start()
        self.assertIsNone(runner._stderr_thread)
        self.assertIsNone(runner.process, "a runner whose stderr cannot be read does not keep the agent")

    def test_the_reader_works_when_the_pipe_has_a_descriptor_above_1024(self) -> None:
        """Batch 4 review: select.select refuses a descriptor >= FD_SETSIZE (1024); a busy controller has many open sockets, so the
        reader must not give up and close the pipe (the agent would then die of SIGPIPE on its next error line)."""
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < 1400:
            self.skipTest("this machine allows too few open files to reach a descriptor above 1024")
        if soft < 1400:
            resource.setrlimit(resource.RLIMIT_NOFILE, (1400, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        held = [os.open(os.devnull, os.O_RDONLY) for _ in range(1100)]
        self.addCleanup(lambda: [os.close(fd) for fd in held])
        runner = runner_for("import sys, time; time.sleep(0.6); sys.stderr.write('late error line\\n'); sys.stderr.flush(); sys.exit(4)")
        self.assertGreaterEqual(max(held), 1024, "the test needs the next pipe above FD_SETSIZE")
        runner.start()
        ended(runner)
        self.assertEqual(4, runner.process.returncode, "the agent was not killed by a closed stderr pipe")
        self.assertIn("late error line", runner.stderr_tail())
        runner.close()


class StartFailureEvidenceTests(unittest.TestCase):
    def test_an_agent_that_ended_before_its_session_is_an_agent_start_failure_with_its_next_step(self) -> None:
        runner = runner_for("import sys; sys.stderr.write('bwrap: setting up uid map: Permission denied\\n'); sys.exit(1)")
        runner.start()
        ended(runner)
        time.sleep(0.3)
        evidence = acp_supervisor.agent_start_evidence(runner, session_ready=False)
        self.assertEqual("AGENT_START_FAILED", evidence["failure_kind"])
        self.assertEqual(1, evidence["exit_code"])
        self.assertIn("bwrap: setting up uid map: Permission denied", evidence["stderr_tail"])
        self.assertIn("forgecommand agent-tool status", evidence["next_step"])
        self.assertIn("forgecommand doctor --prerequisites", evidence["next_step"])
        runner.close()

    def test_a_session_that_was_ready_is_not_a_start_failure(self) -> None:
        runner = runner_for("import sys; sys.exit(0)")
        runner.start()
        ended(runner)
        evidence = acp_supervisor.agent_start_evidence(runner, session_ready=True)
        self.assertNotIn("failure_kind", evidence)
        self.assertEqual(0, evidence["exit_code"])
        runner.close()


class DispatchRefusalTests(unittest.TestCase):
    def refusal(self, evidence: dict):
        import json
        from forgecommand.acp_runtime_controller import AcpRuntimeMixin
        fake = Mock()
        fake.db.query.return_value = [{"evidence_json": json.dumps(evidence)}]
        return AcpRuntimeMixin._agent_start_failure(fake, "run-1")

    def test_the_refusal_quotes_the_agent_and_names_the_next_step(self) -> None:
        failed = self.refusal({"failure_kind": "AGENT_START_FAILED", "exit_code": 1, "stderr_tail": "\nbwrap: Permission denied\nmore\n",
                               "next_step": acp_supervisor.AGENT_START_NEXT_STEP})
        self.assertTrue(failed.agent_start_failed)
        self.assertIn("the agent tool ended at start with exit status 1: bwrap: Permission denied.", str(failed))
        self.assertIn("forgecommand agent-tool status", str(failed))

    def test_other_failures_keep_the_generic_refusal(self) -> None:
        self.assertIsNone(self.refusal({"reason": "ACP process ended before responding", "runner_shutdown_proven": True}))


if __name__ == "__main__":
    unittest.main()
