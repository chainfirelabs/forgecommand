"""FUN-01: an agent program that answers with a session id already recorded for the same machine.

The unique index on runtime_runs(machine_id, session_id) stays.  A run that hits it fails with the named cause ``RUNTIME_SESSION_REUSED``, and
``task show`` says so under "Why it stopped" with a next step, never "The cause is not recorded" or the database's own words.  Fakes only.
"""
from __future__ import annotations

import re
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, render, stopped_work
from forgecommand.errors import ConductorError
from forgecommand.runtime import acp, acp_supervisor
from forgecommand.states import TaskState
from tests import fast_fixtures
from tests.test_machine_dispatch import MachineFixture
from tests.test_plan_checks import DispatchWorld

FAKE_AGENT = Path(__file__).with_name("fake_agent.py")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def fake_agent_session() -> str:
    """The one session id the stand-in agent program gives every run (read from its source, which this test does not change)."""
    found = re.search(r'^SESSION = "([^"]+)"$', FAKE_AGENT.read_text(encoding="utf-8"), re.MULTILINE)
    assert found is not None
    return found.group(1)


class IndexCatchTests(unittest.TestCase):
    def test_only_the_machine_session_index_is_this_cause(self) -> None:
        self.assertTrue(acp.is_session_reuse(sqlite3.IntegrityError("UNIQUE constraint failed: runtime_runs.machine_id, runtime_runs.session_id")))
        self.assertFalse(acp.is_session_reuse(sqlite3.IntegrityError("UNIQUE constraint failed: runtime_runs.runner_id")))
        self.assertFalse(acp.is_session_reuse(sqlite3.IntegrityError("CHECK constraint failed: state")))

    def test_the_supervisor_keeps_the_named_cause_and_its_next_step_on_the_failed_run(self) -> None:
        evidence = acp_supervisor.failure_agent_evidence(None, acp.RuntimeSessionReused(), session_ready=False)
        self.assertEqual((acp.RUNTIME_SESSION_REUSED, acp.SESSION_REUSED_NEXT_STEP), (evidence["failure_kind"], evidence["next_step"]))
        self.assertEqual({}, acp_supervisor.failure_agent_evidence(None, acp.ACPProtocolError("other"), session_ready=False))


@patch("forgecommand.controller.endpoint_healthy", return_value=True)
class TwoTasksOneDatabaseTests(DispatchWorld):
    """Two tasks one after the other on one controller database, each run answering with the stand-in agent's constant session id."""

    def setUp(self) -> None:
        super().setUp()
        controller = self.controller
        session = fake_agent_session()

        class Runner:
            def stop(self, token: bytes) -> bool:
                return bool(token)

        def start(*, runner_id, token, launch, prompt, control_socket_path, task_packet, worktree, worker_identity, model_identity, agent_tool=None):
            # What the real supervisor does around its agent: STARTING with a process (one that has already ended, so its stop is proven), then READY with
            # the session id the agent gave.  A refused READY goes through the supervisor's own failure record and the controller's own start-failure reader.
            ended = subprocess.Popen([sys.executable, "-c", ""])
            ended.wait()
            controller.acp_store.transition(runner_id, "PREPARED", "STARTING", pid=ended.pid)
            try:
                controller.acp_store.transition(runner_id, "STARTING", "READY", session_id=session)
            except acp.RuntimeSessionReused as exc:
                acp_supervisor._record_failure(controller.acp_store, runner_id, str(exc), runner_shutdown_proven=True,  # noqa: SLF001
                                               agent=acp_supervisor.failure_agent_evidence(None, exc, session_ready=False))
                failed = controller._agent_start_failure(runner_id)  # noqa: SLF001
                raise failed if failed is not None else ConductorError("ACP supervisor did not reach prompt-accepted RUNNING state") from exc
            controller.acp_store.transition(runner_id, "READY", "RUNNING")
            runner = Runner()
            controller._acp_runners[runner_id] = (runner, token)  # noqa: SLF001
            return session, runner

        self.controller._start_acp_runtime = start  # noqa: SLF001

    def test_the_second_task_stops_with_the_named_cause_in_task_show(self, _health) -> None:
        self.add("FIRST", ["python3 -m py_compile x.py"])
        self.controller.dispatch_task("FIRST")
        self.assertEqual("RUNNING", self.controller.db.query("SELECT state FROM tasks WHERE task_id='FIRST'")[0]["state"])
        self.add("SECOND", ["python3 -m py_compile x.py"])
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task("SECOND")
        self.assertNotIn("UNIQUE constraint", str(caught.exception))
        self.assertEqual(TaskState.STALLED, self.controller.db.query("SELECT state FROM tasks WHERE task_id='SECOND'")[0]["state"])
        evidence = self.controller.db.query("SELECT state,evidence_json FROM runtime_runs WHERE task_id='SECOND'")[0]
        self.assertEqual("FAILED", evidence["state"])
        self.assertIn(acp.RUNTIME_SESSION_REUSED, evidence["evidence_json"])
        self.assertNotIn("UNIQUE constraint", evidence["evidence_json"])
        shown = render.render(("task", "show"), {**self.controller.task_detail("SECOND"), "detail": cli._task_show_detail(self.controller, "SECOND")})      # (what `task show` prints)  # noqa: SLF001
        self.assertIn("Why it stopped: " + stopped_work.CAUSE_LABELS[stopped_work.RUNTIME_SESSION_REUSED], shown)
        self.assertIn("a session id that was already used on this machine, so the controller did not trust the run", shown)
        self.assertIn("forgecommand agent-tool status", shown)
        self.assertNotIn("The cause is not recorded", shown)
        self.assertNotIn("UNIQUE constraint", shown)
        with self.controller.db.transaction(immediate=False) as connection:
            described = stopped_work.describe(connection, "SECOND")
        self.assertEqual(stopped_work.RUNTIME_SESSION_REUSED, described["cause"])


class RemoteLaunchTests(MachineFixture):
    def test_a_machine_that_reuses_a_session_id_holds_the_work_with_the_named_cause(self) -> None:
        self.adapter.fixed_session = "repeat-session"
        self.dispatch_remote("first-remote")
        second = self.plan_task("second-remote")
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(second)
        self.assertEqual(acp.RUNTIME_SESSION_REUSED, getattr(caught.exception, "runtime_cause", None))
        self.assertNotIn("UNIQUE constraint", str(caught.exception))
        run = self.one("SELECT state,session_id,evidence_json FROM runtime_runs WHERE task_id=?", (second,))
        self.assertIsNone(run["session_id"])
        self.assertIn(acp.RUNTIME_SESSION_REUSED, run["evidence_json"])
        self.assertEqual(TaskState.RECONCILE_PENDING, self.one("SELECT state FROM tasks WHERE task_id=?", (second,))["state"])

    def test_any_other_integrity_error_is_not_this_cause(self) -> None:
        self.onboard()
        task_id = self.plan_task("other-error")
        with patch.object(type(self.controller), "_remote_record_running", side_effect=sqlite3.IntegrityError("NOT NULL constraint failed: runtime_runs.state")):
            with self.assertRaises(sqlite3.IntegrityError):
                self.controller.dispatch_task(task_id)


if __name__ == "__main__":
    unittest.main()
