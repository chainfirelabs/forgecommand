"""Slice 12C recovery tests: host reboot (serve startup recovery) and interrupted or expired publication."""
from __future__ import annotations

import json
import subprocess
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand import service
from forgecommand.controller import Controller
from forgecommand.errors import ConductorError
from forgecommand.states import TaskState
from tests import test_controller as _controller_tests
from tests.environment_advance_fixture import ReceiptFixture


from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.assume_qualified_dispatch()  # D-013: these tests are not about qualification


class _Server:
    """Stands in for the HTTP server and stops the loop after a fixed number of ticks."""

    def __init__(self, ticks: int, handlers: dict[int, object]) -> None:
        self.ticks, self.count, self.handlers, self.timeout = ticks, 0, handlers, 0.0

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        pass

    def shutdown(self) -> None:
        pass

    def handle_request(self) -> None:
        self.count += 1
        if self.count >= self.ticks:
            for number, handler in self.handlers.items():
                handler(number, None)

    def server_close(self) -> None:
        pass


class HostRebootRecoveryTests(unittest.TestCase):
    """Reuses the controller test fixture by composition so the fixture's own tests are not collected again."""

    def setUp(self) -> None:
        self.fixture = _controller_tests.ControllerTests("test_configuration_sync_is_idempotent_but_persists_real_changes")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)  # the fixture's patches must not leak into other tests
        self.addCleanup(self.fixture.tearDown)
        self.controller, self.root = self.fixture.controller, self.fixture.root

    def dispatch(self, task_id: str):
        return self.fixture.dispatch(task_id)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_reboot_serve_recovers_once_and_never_redispatches_an_active_attempt(self, _health) -> None:
        receipt = self.dispatch("reboot-task")
        attempts_before = len(self.controller.db.query("SELECT 1 FROM attempts WHERE task_id='reboot-task'"))
        # Host reboot: every in-memory object is gone; a fresh controller reopens the same durable state.
        fresh = Controller.from_root(self.root)
        fresh.settings = replace(fresh.settings, omp_execution_transport="herdr-tui")
        launches: list[str] = []
        fresh.herdr.health = lambda: {"healthy": True}
        fresh.herdr.create_workspace = lambda **_: launches.append("workspace") or {"result": {"root_pane": {"pane_id": "w2:p1", "workspace_id": "w2"}}}
        fresh.herdr.start_omp = lambda *a, **k: launches.append("omp") or {"result": {}}
        fresh.herdr.prompt_agent = lambda *a, **k: {"result": {}}
        order: list[str] = []
        real_recover, real_dispatch = fresh.recover, fresh.dispatch_ready
        fresh.recover = lambda: order.append("recover") or real_recover()
        fresh.dispatch_ready = lambda: order.append("dispatch") or real_dispatch()
        handlers: dict[int, object] = {}
        server = _Server(4, handlers)
        with patch("forgecommand.service.ThreadingHTTPServer", return_value=server), \
                patch("forgecommand.service._maintenance_sleep", side_effect=lambda stopping, seconds: server.handle_request()), patch("forgecommand.service.make_handler", return_value=object()), \
                patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
            service.serve(fresh, maintenance_interval_seconds=0.0)
        self.assertEqual(1, order.count("recover"))
        self.assertEqual("recover", order[0])
        self.assertGreaterEqual(order.count("dispatch"), 2)
        self.assertEqual([], launches, "recovery and the dispatch tick must not launch a second worker for an attempt that already holds a lease")
        self.assertEqual(attempts_before, len(fresh.db.query("SELECT 1 FROM attempts WHERE task_id='reboot-task'")))
        self.assertEqual(1, len(fresh.db.query("SELECT 1 FROM leases WHERE attempt_id=?", (receipt["attempt_id"],))))
        # The lock was released when the loop ended: the next start can take it.
        from forgecommand.controller_lock import acquire_controller_lock
        acquire_controller_lock(Path(fresh.settings.database).parent).release()


class PublicationRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.helper = ReceiptFixture("runTest")
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)  # the fixture's patches must not leak into other tests
        self.addCleanup(self.helper.tearDown)

    def attestations(self, controller: Controller, intent: str) -> int:
        return len(controller.db.query("SELECT 1 FROM environment_publication_observations WHERE intent_id=? AND observation_kind='ATTESTATION'", (intent,)))

    def test_restart_between_approve_local_and_attest_attests_exactly_once(self) -> None:
        execution, intent = self.helper._approved()
        self.assertEqual(TaskState.READY_FOR_MANUAL_PUBLICATION, self.helper.controller.db.query("SELECT state FROM tasks")[0]["state"])
        # The controller process dies after approve-local; a fresh one resumes from durable state.
        restarted = Controller.from_root(self.helper.controller_root)
        self.assertEqual("PENDING", restarted.environment_publication_status(intent)["receipt_state"])
        first = restarted.attest_environment_publication(intent, idempotency_key="attest-after-restart", attestation="operator pushed it", actor="operator", reason="receipt")
        self.assertEqual("RECORDED", first["receipt_state"])
        self.assertFalse(first["idempotent_replay"])
        # A second restart and an exact retry of the same attestation change nothing.
        again = Controller.from_root(self.helper.controller_root)
        replay = again.attest_environment_publication(intent, idempotency_key="attest-after-restart", attestation="operator pushed it", actor="operator", reason="receipt")
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(1, self.attestations(again, intent))
        again.contract_ledger_replay()

    def test_exact_retry_of_approve_local_after_restart_is_idempotent(self) -> None:
        captured: dict = {}
        real = self.helper.controller.approve_environment_publication_local
        self.helper.controller.approve_environment_publication_local = lambda plan, **kw: captured.update(plan=plan, kw=kw) or real(plan, **kw)
        _execution, intent = self.helper._approved()
        controller = Controller.from_root(self.helper.controller_root)
        before = len(controller.db.query("SELECT 1 FROM environment_publication_intents"))
        replay = controller.approve_environment_publication_local(captured["plan"], **captured["kw"])
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(intent, replay["intent_id"])
        self.assertEqual(before, len(controller.db.query("SELECT 1 FROM environment_publication_intents")))

    def test_an_expired_publication_plan_is_refused_and_creates_no_intent(self) -> None:
        h = self.helper
        execution_id, packet, result_path = h._bound_result_attempt(reviewer=True)
        attempt = h.controller.db.query("SELECT * FROM attempts")[0]
        worktree = Path(h.controller.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (attempt["attempt_id"],))[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(h._complete_result(packet, status="SUCCESS", base_sha=attempt["base_sha"], changed_files=["src/fixture.py"])))
        h.controller._release_acp_result_ownership_for_verification = Mock()
        h.controller.environment_review_runner = Mock(return_value={"decision": "PASS", "summary": "approved", "findings": [], "rework_instructions": []})
        h.controller.environment_advance(execution_id)
        subprocess.run(["git", "-C", str(h.repo), "remote", "add", "origin", "LOCAL_ONLY_PENDING_REVIEW"], check=True)
        node_id = h.controller.db.query("SELECT node_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]["node_id"]
        stale = h.controller.environment_publication_plan(execution_id, node_id, remote="origin", ref="refs/heads/manual-release", expected_ref_sha="ABSENT",
                                                          actor="operator", now=datetime.now(UTC) - timedelta(hours=3))
        with self.assertRaisesRegex(ConductorError, "expired"):
            h.controller.approve_environment_publication_local(stale, confirm=stale["plan_digest"], actor="operator", reason="too late")
        self.assertEqual([], h.controller.db.query("SELECT 1 FROM environment_publication_intents"))
        self.assertNotEqual(TaskState.READY_FOR_MANUAL_PUBLICATION, h.controller.db.query("SELECT state FROM tasks")[0]["state"])


if __name__ == "__main__":
    unittest.main()
