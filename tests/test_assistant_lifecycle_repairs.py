"""Regression checks for lifecycle repair-packet authority invariants."""
from __future__ import annotations

import tempfile
import threading
import sqlite3
import unittest
from pathlib import Path

from forgecommand.adapter_ledger import AdapterEvidenceLedger
from forgecommand.assistant_cancellation import AssistantCancellationLedger
from forgecommand.assistant_lifecycle import AssistantCancellationCommand, AssistantLifecycleController
from forgecommand.database import Database
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class LifecycleOriginalPathRegressions(unittest.TestCase):
    """Direct, deterministic reproductions from the R3/R5/R8 repair packet."""

    def setUp(self) -> None:
        # Reuse the real lifecycle runner and deterministic fake process used
        # by the contract suite; these are behavioral paths, not mocks of the
        # controller methods under test.
        from tests.test_assistant_lifecycle_contract import LifecycleContractFixture
        self.fixture = LifecycleContractFixture("test_real_supervised_runner_commits_started_before_process_and_pending_finalizes")
        self.fixture.setUp()

    def tearDown(self) -> None:
        self.fixture.tearDown()

    def _command(self, body, *, remaining_ms=1):
        digest = self.fixture.db.query("SELECT payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?", (body["invocation_id"],))[0]["payload_sha256"]
        return AssistantCancellationCommand("1.0", "cancel-original", "root-original", body["invocation_id"], digest, body["session_id"], body["instance_id"], "OPERATOR", remaining_ms)

    def test_r3_one_ms_lock_wait_returns_without_root_or_late_signal(self) -> None:
        from forgecommand.assistant_invocations import _invocation_lock
        body, _request, _pending = self.fixture._run("invoke-r3-lock")
        lock = _invocation_lock(self.fixture.db.path, body["invocation_id"])
        outcome = []
        lock.acquire()
        try:
            worker = threading.Thread(target=lambda: outcome.append(self.fixture.runner.cancel(self._command(body), actor="operator", reason="deadline")))
            worker.start(); worker.join(0.25)
            self.assertFalse(worker.is_alive(), "one-ms cancellation must not wait for the lease lock")
        finally:
            lock.release()
        self.assertEqual((outcome[0].state, outcome[0].replayed), ("IN_PROGRESS", False))
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), [])

    def test_r3_one_ms_sqlite_writer_wait_returns_without_late_root(self) -> None:
        body, _request, _pending = self.fixture._run("invoke-r3-writer")
        writer = self.fixture.db.connect()
        writer.execute("BEGIN IMMEDIATE")
        outcome = []
        try:
            worker = threading.Thread(target=lambda: outcome.append(self.fixture.runner.cancel(self._command(body), actor="operator", reason="writer")))
            worker.start(); worker.join(0.25)
            self.assertFalse(worker.is_alive(), "deadline-bounded SQLite wait must return")
        finally:
            writer.rollback(); writer.close()
        self.assertEqual(outcome[0].state, "IN_PROGRESS")
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), [])

    def test_r3_internal_writer_wait_is_closed_and_other_sqlite_faults_propagate(self) -> None:
        body, _request, _pending = self.fixture._run("invoke-r3-internal-writer")
        record = self.fixture.controller._records[body["invocation_id"]]
        self.fixture.controller._install_context(record.context, self.fixture.controller._runner_capability)
        writer = self.fixture.db.connect()
        writer.execute("BEGIN IMMEDIATE")
        try:
            with self.assertRaises(ConfigurationError):
                self.fixture.controller.request_cancel(record.proof, "TIMEOUT", 1)
        finally:
            writer.rollback(); writer.close()
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), [])
        with self.assertRaises(sqlite3.OperationalError):
            with self.fixture.controller._deadline_transaction(1.0) as connection:
                connection.execute("SELECT * FROM table_that_does_not_exist")

    def test_r5_exact_lifecycle_pending_retry_returns_owned_alias(self) -> None:
        body, request, pending = self.fixture._run("invoke-r5-pending")
        replay = self.fixture.runner.run(profile=self.fixture.profile, intent=body, request=request, actor="operator", reason="retry")
        self.assertTrue(replay.replayed)
        self.assertIsNot(replay, pending)
        self.assertEqual(replay.invocation_id, pending.invocation_id)

    def test_r4_terminal_replay_rejects_larger_original_root_budget(self) -> None:
        request = __import__("tests.test_assistant_process_supervisor", fromlist=["_request"])._request()
        from tests.test_assistant_invocations import intent
        body = intent(self.fixture.profile, request, invocation_id="invoke-r4-budget", key="key-r4-budget")
        entered, release, result = threading.Event(), threading.Event(), []
        original = self.fixture.controller.launch_lease
        def gated(*args):
            entered.set(); release.wait(1); return original(*args)
        self.fixture.controller.launch_lease = gated
        worker = threading.Thread(target=lambda: result.append(self.fixture.runner.run(profile=self.fixture.profile, intent=body, request=request, actor="operator", reason="run")))
        worker.start(); self.assertTrue(entered.wait(1))
        first = self.fixture.runner.cancel(self._command(body, remaining_ms=1), actor="operator", reason="stop")
        self.assertEqual(first.state, "TERMINAL")
        with self.assertRaises(ConfigurationError):
            self.fixture.runner.cancel(self._command(body, remaining_ms=7000), actor="operator", reason="expanded")
        release.set(); worker.join(1)
        self.fixture.controller.launch_lease = original

    def test_r7_completed_bound_unknown_needs_fresh_absent_before_capacity_clears(self) -> None:
        from forgecommand.assistant_control import AssistantCancelObservation
        body, _request, terminal = self.fixture._run_with_cancel_observation(
            "invoke-r7-unknown", "TIMEOUT", AssistantCancelObservation("UNKNOWN", "NONE", False, None, "UNKNOWN_FAILURE"))
        self.assertEqual(terminal.event_type, "UNKNOWN")
        self.assertEqual(self.fixture.controller.reconcile(actor="operator", reason="fresh", remaining_ms=7000), ())
        self.assertIn(body["invocation_id"], self.fixture.controller._restart_absent_clearances)
        _next_body, _next_request, pending = self.fixture._run("invoke-r7-next")
        from forgecommand.assistant_invocations import PendingAssistantInvocation
        self.assertIsInstance(pending, PendingAssistantInvocation)
        self.assertEqual(len(self.fixture.spawned), 2)
        self.assertFalse(pending.replayed)

    def test_r7_public_restart_cancel_uses_exact_operator_root_and_replays(self) -> None:
        body, _request, _pending = self.fixture._run("invoke-r7-public-restart")
        self.fixture.controller._records.pop(body["invocation_id"])
        supervisor = self.fixture.controller.supervisor
        original_cancel = supervisor.cancel
        supervisor.cancel = lambda _request: self.fail("restart path must not adopt a local supervisor handle")
        try:
            first = self.fixture.runner.cancel(self._command(body, remaining_ms=7000), actor="operator", reason="restart")
            replay = self.fixture.runner.cancel(self._command(body, remaining_ms=7000), actor="operator", reason="retry")
        finally:
            supervisor.cancel = original_cancel
        self.assertEqual((first.state, first.result.event_type), ("TERMINAL", "UNKNOWN"))
        self.assertTrue(replay.replayed)
        roots = self.fixture.db.query("SELECT cancellation_id,event_id,request_kind FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (body["invocation_id"],))
        self.assertEqual([(row["cancellation_id"], row["event_id"], row["request_kind"]) for row in roots], [("cancel-original", "root-original", "OPERATOR")])
        self.assertEqual(len(self.fixture.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],))), 1)

    def test_r6_foreign_finalizers_cannot_replay_losing_lifecycle_pending(self) -> None:
        from forgecommand.assistant_control import AssistantCancelObservation
        from forgecommand.assistant_invocations import AssistantInvocationRunner
        body, _request, pending = self.fixture._run("invoke-r6-foreign")
        record = self.fixture.controller._records[body["invocation_id"]]
        self.fixture.controller._install_context(record.context, self.fixture.controller._runner_capability)
        request = self.fixture.controller.request_cancel(record.proof, "TIMEOUT", 7000)
        self.fixture.controller.record_cancel_observation(request, AssistantCancelObservation("UNKNOWN", "NONE", False, None, "UNKNOWN_FAILURE"))
        self.fixture.controller.terminal_from_observation(body["invocation_id"], actor="operator", reason="loser")
        foreign = AssistantInvocationRunner(self.fixture.evidence, implementation=self.fixture.controller.supervisor, lifecycle=self.fixture.controller)
        generic = AssistantInvocationRunner(self.fixture.evidence, implementation=lambda _request: None)
        for runner in (foreign, generic):
            with self.assertRaises(ConfigurationError):
                runner.finalize_clarification(pending, actor="operator", reason="foreign")
        replay = self.fixture.runner.finalize_clarification(pending, actor="operator", reason="owner")
        self.assertEqual((replay.event_type, replay.replayed), ("UNKNOWN", True))

    def test_r8_prebuilt_supervisor_cannot_be_rebound_inside_factory(self) -> None:
        from forgecommand.assistant_process_supervisor import CodexPlannerProcessSupervisor, IdentityRead, InspectedExecutableIdentity, _Temporary

        class Authority:
            def launch_lease(self, *_): raise AssertionError("not called")
            def authorize_cancel(self, *_): raise AssertionError("not called")
            def request_cancel(self, *_): raise AssertionError("not called")
            def record_cancel_observation(self, *_): raise AssertionError("not called")
            def authorize_telemetry(self, *_): raise AssertionError("not called")

        existing = CodexPlannerProcessSupervisor(
            self.fixture.profile, InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test"), Authority(),
            process_factory=lambda *_a, **_k: None,
            identity_reader=lambda _pid, expected: IdentityRead("MATCH", expected),
            executable_inspector=lambda _path: (7, 8, "a" * 64),
            temporary_factory=lambda: _Temporary("/fake", "/fake/schema", lambda: None), environment={})

        def builder(authority):
            existing.authority = authority
            return existing

        with self.assertRaises(ConfigurationError):
            AssistantLifecycleController.create(self.fixture.cancellation, builder,
                wall_clock=lambda: "2026-10-03T00:00:00+00:00", monotonic=lambda: 0.0,
                id_factory=lambda: "id", restart_identity_reader=lambda _i: None,
                signal_sender=lambda *_a: None, waiter=lambda _s: None)


class LifecycleRepairTests(unittest.TestCase):
    def test_command_rejects_changed_root_identity_before_any_authority(self) -> None:
        command = AssistantCancellationCommand("1.0", "cancel-one", "root-one", "invoke-one", "a" * 64, "session-one", "instance-one", "OPERATOR", 1)
        self.assertEqual(command.to_object()["cancel_requested_event_id"], "root-one")
        with self.assertRaises(ConfigurationError):
            AssistantCancellationCommand("1.0", "cancel-one", "root-one", "invoke-one", "A" * 64, "session-one", "instance-one", "OPERATOR", 1)

    def test_controller_cannot_be_directly_constructed_or_context_injected(self) -> None:
        with self.assertRaises(ConfigurationError): AssistantLifecycleController()
        self.assertFalse(hasattr(AssistantLifecycleController, "install_context"))

    def test_database_path_not_object_identity_is_lifecycle_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.db"; db = Database(path); db.migrate()
            # This verifies the supporting ledgers can be separately wrapped
            # around the same resolved path without relying on Python identity.
            self.assertEqual(str(AdapterEvidenceLedger(db).db.path), str(AssistantCancellationLedger(Database(path)).db.path))


if __name__ == "__main__": unittest.main()
