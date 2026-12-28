"""Frozen deterministic restart and internal-root lifecycle matrices.

The contract fixture is imported as a module alias so its unittest fixture is
not rediscovered as part of this focused module.
"""
from __future__ import annotations

import unittest
import json
import threading
from dataclasses import replace
from unittest.mock import patch

from forgecommand.assistant_control import AssistantCancelObservation
from forgecommand.assistant_invocations import AssistantInvocationRunner, PendingAssistantInvocation
from forgecommand.assistant_lifecycle import (
    AssistantCancellationCommand,
    AssistantLifecycleController,
    RestartIdentityRead,
    RestartProcessIdentity,
)
from forgecommand.assistant_process_supervisor import CodexPlannerProcessSupervisor, InspectedExecutableIdentity, IdentityRead, _Temporary
from forgecommand.errors import ConfigurationError

import tests.test_assistant_lifecycle_contract as _contract
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RestartLifecycleMatrix(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = _contract.LifecycleContractFixture(
            "test_real_supervised_runner_commits_started_before_process_and_pending_finalizes"
        )
        self.fixture.setUp()

    def tearDown(self) -> None:
        self.fixture.tearDown()

    def _bound_identity(self, invocation_id: str) -> RestartProcessIdentity:
        row = self.fixture.db.query(
            "SELECT pid,boot_id,process_start_ticks,process_group_id,executable_path,executable_digest "
            "FROM assistant_process_bindings WHERE invocation_id=?",
            (invocation_id,),
        )[0]
        return RestartProcessIdentity(
            row["pid"], row["boot_id"], row["process_start_ticks"],
            row["process_group_id"], row["executable_path"], row["executable_digest"],
        )

    def _public_command(self, body: dict, *, cancellation_id: str = "matrix-cancel", root_id: str = "matrix-root", remaining_ms: int = 7000) -> AssistantCancellationCommand:
        digest = self.fixture.db.query(
            "SELECT payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?",
            (body["invocation_id"],),
        )[0]["payload_sha256"]
        return AssistantCancellationCommand(
            "1.0", cancellation_id, root_id, body["invocation_id"], digest,
            body["session_id"], body["instance_id"], "OPERATOR", remaining_ms,
        )

    def test_public_runner_retry_reconciles_bound_started_before_unknown(self) -> None:
        body, request, _pending = self.fixture._run("runner-retry")
        self.fixture.controller._records.clear()
        reads = []
        self.fixture.controller._restart_identity_reader = lambda identity: (
            reads.append(identity) or RestartIdentityRead("ABSENT")
        )
        from forgecommand import assistant_invocations
        with patch.dict(assistant_invocations._PENDING, {}, clear=True), \
             patch.dict(assistant_invocations._PENDING_BY_OBJECT, {}, clear=True):
            result = self.fixture.runner.run(
                profile=self.fixture.profile, intent=body, request=request,
                actor="operator", reason="restart retry",
            )
        self.assertEqual("UNKNOWN", result.event_type)
        self.assertTrue(result.replayed)
        self.assertEqual(1, len(reads))
        self.assertEqual(2, len(self.fixture.db.query(
            "SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)
        )))

    def test_public_runner_retry_deadline_preserves_started_authority(self) -> None:
        """An exhausted lifecycle budget cannot fall through to generic UNKNOWN."""
        body, request, _pending = self.fixture._run("runner-retry-deadline")
        self.fixture.controller._records.clear()
        self.fixture.controller._restart_identity_reader = lambda _identity: self.fail(
            "deadline expiry must not read a protected identity"
        )
        from forgecommand import assistant_invocations
        with patch.dict(assistant_invocations._PENDING, {}, clear=True), \
             patch.dict(assistant_invocations._PENDING_BY_OBJECT, {}, clear=True), \
             patch.object(self.fixture.controller, "_monotonic", side_effect=(0.0, 8.0)):
            with self.assertRaisesRegex(ConfigurationError, "reconciliation is incomplete"):
                self.fixture.runner.run(
                    profile=self.fixture.profile, intent=body, request=request,
                    actor="operator", reason="restart retry deadline",
                )
        self.assertEqual(["STARTED"], [row["event_type"] for row in self.fixture.db.query(
            "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id",
            (body["invocation_id"],),
        )])
        self.assertEqual([], self.fixture.db.query(
            "SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)
        ))

    def test_g17_restart_states_and_identity_mismatches_are_parameterized(self) -> None:
        """Restart always remains UNKNOWN; only an exact live identity may signal."""
        cases = (
            ("ABSENT", (), ()),
            ("MATCH_TERM_KILL", ("MATCH",), ()),
            ("MISMATCH", ("MISMATCH",), ()),
            ("UNREADABLE", ("UNREADABLE",), ()),
        )
        # Run each scenario in a fresh fixture so durable rows and fake reads
        # cannot influence one another.
        for number, (label, _read_spec, _unused) in enumerate(cases):
            with self.subTest(state=label):
                if number:
                    self.tearDown()
                    self.setUp()
                invocation_id = f"matrix-g17-{number}"
                body, _request, _pending = self.fixture._run(invocation_id)
                identity = self._bound_identity(invocation_id)
                if label == "MATCH_TERM_KILL":
                    reads = (RestartIdentityRead("MATCH", identity),) * 3
                    expected_signals = (-identity.process_group_id, -identity.process_group_id)
                elif label == "ABSENT":
                    reads, expected_signals = (RestartIdentityRead("ABSENT"),), ()
                else:
                    reads, expected_signals = (RestartIdentityRead(label),), ()
                sent: list[int] = []
                iterator = iter(reads if isinstance(reads, tuple) else (reads,))
                self.fixture.controller._restart_identity_reader = lambda _identity: next(iterator)
                self.fixture.controller._signal_sender = lambda pgid, _sig: sent.append(pgid)
                self.fixture.controller._records.pop(body["invocation_id"])
                result = self.fixture.controller.reconcile(actor="operator", reason="restart", remaining_ms=7000)
                self.assertEqual(len(result), 1)
                self.assertEqual(sent, list(expected_signals))
                self.assertEqual(result[0].event_type, "UNKNOWN")
                if label == "MATCH_TERM_KILL":
                    signal_rows = self.fixture.db.query("SELECT signal_stage,stop_proven FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='UNKNOWN'", (invocation_id,))
                    self.assertEqual((signal_rows[0]["signal_stage"], bool(signal_rows[0]["stop_proven"])), ("KILL", False))
                self.assertEqual(
                    self.fixture.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=?", (invocation_id,))[1]["event_type"],
                    "UNKNOWN",
                )

        # Every projected identity field is independently authenticated.
        fields = ("pid", "boot_id", "process_start_ticks", "process_group_id", "executable_path", "executable_digest")
        for field in fields:
            with self.subTest(identity_field=field):
                self.tearDown(); self.setUp()
                invocation_id = f"matrix-g17-field-{field}"
                body, _request, _pending = self.fixture._run(invocation_id)
                identity = self._bound_identity(invocation_id)
                values = {
                    "pid": identity.pid + 1,
                    "boot_id": "00000000-0000-0000-0000-000000000001",
                    "process_start_ticks": str(int(identity.process_start_ticks) + 1),
                    "process_group_id": identity.process_group_id + 1,
                    "executable_path": identity.executable_path + ".other",
                    "executable_digest": "b" * 64,
                }
                altered = replace(identity, **{field: values[field]})
                sent: list[int] = []
                self.fixture.controller._restart_identity_reader = lambda _identity, altered=altered: RestartIdentityRead("MATCH", altered)
                self.fixture.controller._signal_sender = lambda pgid, _sig: sent.append(pgid)
                self.fixture.controller._records.pop(body["invocation_id"])
                self.fixture.controller.reconcile(actor="operator", reason="restart", remaining_ms=7000)
                self.assertEqual(sent, [])

    def test_g17_existing_root_and_command_conflict_are_targeted(self) -> None:
        body, _request, _pending = self.fixture._run("matrix-g17-conflict")
        self.fixture.controller._records.pop(body["invocation_id"])
        self.fixture.controller._restart_identity_reader = lambda _identity: RestartIdentityRead("ABSENT")
        first = self.fixture.runner.cancel(self._public_command(body), actor="operator", reason="first")
        self.assertEqual(first.state, "TERMINAL")
        with self.assertRaises(ConfigurationError):
            self.fixture.runner.cancel(self._public_command(body, cancellation_id="other-cancel", root_id="other-root"), actor="operator", reason="conflict")
        self.assertEqual(
            self.fixture.db.query("SELECT count(*) AS n FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (body["invocation_id"],))[0]["n"],
            1,
        )

    def test_g17_public_cancel_is_exact_target_and_peer_stays_started(self) -> None:
        first, _request, _pending = self.fixture._run("matrix-g17-target")
        peer, _request, _pending = self.fixture._run("matrix-g17-peer")
        self.fixture.controller._records.pop(first["invocation_id"])
        self.fixture.controller._restart_identity_reader = lambda _identity: RestartIdentityRead("ABSENT")
        result = self.fixture.runner.cancel(self._public_command(first), actor="operator", reason="target")
        self.assertEqual(result.state, "TERMINAL")
        self.assertEqual(self.fixture.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=?", (peer["invocation_id"],))[0]["event_type"], "STARTED")
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (peer["invocation_id"],)), [])

    def test_g7_all_internal_root_kinds_are_durable_before_authorization(self) -> None:
        for number, kind in enumerate(("TIMEOUT", "STDOUT_LIMIT", "STDERR_LIMIT", "CONTROLLER_ABORT")):
            with self.subTest(kind=kind):
                if number:
                    self.tearDown(); self.setUp()
                body, _request, _pending = self.fixture._run(f"matrix-g7-{number}")
                record = self.fixture.controller._records[body["invocation_id"]]
                self.fixture.controller._install_context(record.context, self.fixture.controller._runner_capability)
                request = self.fixture.controller.request_cancel(record.proof, kind, 7000)
                root = self.fixture.db.query("SELECT request_kind,event_type FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))[0]
                self.assertEqual((root["request_kind"], root["event_type"]), (kind, "CANCEL_REQUESTED"))
                self.assertEqual(self.fixture.controller.authorize_cancel(request)["request_kind"], kind)

    def test_g7_denied_or_faulted_root_never_signals(self) -> None:
        body, _request, _pending = self.fixture._run("matrix-g7-fault")
        record = self.fixture.controller._records[body["invocation_id"]]
        self.fixture.controller._install_context(record.context, self.fixture.controller._runner_capability)
        sent: list[tuple[int, int]] = []
        self.fixture.controller._signal_sender = lambda pgid, sig: sent.append((pgid, sig))
        original = self.fixture.cancellation.append_cancellation_event
        self.fixture.cancellation.append_cancellation_event = lambda *args, **kwargs: (_ for _ in ()).throw(ConfigurationError("fault"))
        try:
            with self.assertRaises(ConfigurationError):
                self.fixture.controller.request_cancel(record.proof, "TIMEOUT", 7000)
        finally:
            self.fixture.cancellation.append_cancellation_event = original
        self.assertEqual(sent, [])
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), [])
        with self.assertRaises(ConfigurationError):
            self.fixture.controller.request_cancel(object(), "TIMEOUT", 7000)
        self.assertEqual(sent, [])

    def test_g12_same_root_waiter_is_bounded_and_result_won_finalizes_once(self) -> None:
        body, _request, pending = self.fixture._run("matrix-g12")
        supervisor = self.fixture.controller.supervisor
        entered, release = threading.Event(), threading.Event()
        calls = []
        original_cancel = supervisor.cancel

        def blocked_cancel(request):
            calls.append(request)
            entered.set()
            self.assertTrue(release.wait(2))
            record = self.fixture.controller._records[request.invocation_id]
            self.fixture.controller._install_context(record.context, self.fixture.controller._runner_capability)
            self.fixture.controller.record_cancel_observation(
                request, AssistantCancelObservation("RESULT_WON", "NONE", True, 0, None)
            )
            return supervisor._replay[2] if supervisor._replay is not None else AssistantCancelObservation("RESULT_WON", "NONE", True, 0, None)

        supervisor.cancel = blocked_cancel
        owner_result, waiter_result = [], []
        try:
            owner = threading.Thread(target=lambda: owner_result.append(self.fixture.runner.cancel(self._public_command(body), actor="operator", reason="owner")))
            owner.start(); self.assertTrue(entered.wait(2))
            waiter = threading.Thread(target=lambda: waiter_result.append(self.fixture.runner.cancel(self._public_command(body, cancellation_id="matrix-cancel", root_id="matrix-root"), actor="operator", reason="waiter")))
            waiter.start(); waiter.join(2)
            self.assertFalse(waiter.is_alive())
            self.assertEqual((waiter_result[0].state, waiter_result[0].replayed), ("IN_PROGRESS", True))
            self.assertEqual(len(calls), 1)
            release.set(); owner.join(2)
        finally:
            release.set(); supervisor.cancel = original_cancel
        self.assertEqual(owner_result[0].state, "RESULT_PENDING")
        result = self.fixture.runner.finalize_clarification(pending, actor="operator", reason="accepted")
        self.assertEqual(result.event_type, "CLARIFICATION")
        self.assertEqual(len(self.fixture.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))), 2)
        self.assertEqual(len(self.fixture.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],))), 1)

    def test_r3_public_restart_root_then_writer_keeps_exact_deadline(self) -> None:
        body, _request, _pending = self.fixture._run("matrix-r3-root-writer")
        self.fixture.controller._records.pop(body["invocation_id"])
        entered, release = threading.Event(), threading.Event()
        errors, outcome = [], []
        def hold_writer():
            writer = self.fixture.db.connect()
            try:
                writer.execute("BEGIN IMMEDIATE")
                entered.set()
                release.wait(2)
            finally:
                writer.rollback(); writer.close()
        holder = threading.Thread(target=hold_writer)
        def reader(_identity):
            holder.start()
            self.assertTrue(entered.wait(1))
            return RestartIdentityRead("ABSENT")
        self.fixture.controller._restart_identity_reader = reader
        sent = []; self.fixture.controller._signal_sender = lambda pgid, sig: sent.append((pgid, sig))
        def cancel():
            try:
                outcome.append(self.fixture.runner.cancel(self._public_command(body, remaining_ms=1), actor="operator", reason="r3"))
            except Exception as exc:
                errors.append(exc)
        worker = threading.Thread(target=cancel)
        worker.start()
        try:
            self.assertTrue(entered.wait(1))
            worker.join(0.25)
            self.assertFalse(worker.is_alive(), "terminal writer wait must use the entry deadline")
            before = self.fixture.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))
            roots = self.fixture.db.query("SELECT event_type FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))
            self.assertEqual([row["event_type"] for row in before], ["STARTED"])
            self.assertEqual([row["event_type"] for row in roots], ["CANCEL_REQUESTED"])
        finally:
            release.set(); worker.join(2)
            if holder.ident is not None:
                holder.join(2)
        self.assertEqual(errors, [])
        self.assertFalse(worker.is_alive()); self.assertEqual(sent, [])
        self.assertEqual(outcome[0].state, "IN_PROGRESS")
        self.assertEqual(self.fixture.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],)), before)
        self.assertEqual(self.fixture.db.query("SELECT event_type FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), roots)
        self.assertEqual(self.fixture.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],)), [])

    def test_r3_local_bound_pending_writer_blocks_terminal_without_late_rows(self) -> None:
        body, _request, _pending = self.fixture._run("matrix-r3-local")
        supervisor = self.fixture.controller.supervisor
        original = supervisor.cancel
        entered, release = threading.Event(), threading.Event()
        def hold():
            db = self.fixture.db.connect()
            try:
                db.execute("BEGIN IMMEDIATE"); entered.set(); release.wait(2)
            finally:
                db.rollback(); db.close()
        holder = threading.Thread(target=hold)
        def cancel(request):
            observation = AssistantCancelObservation("STOP_PROVEN", "NONE", True, 0, "CANCELLATION")
            self.fixture.controller.record_cancel_observation(request, observation)
            holder.start(); self.assertTrue(entered.wait(1))
            return observation
        supervisor.cancel = cancel
        outcome, errors = [], []
        def invoke():
            try:
                outcome.append(self.fixture.runner.cancel(self._public_command(body, remaining_ms=1), actor="operator", reason="local"))
            except Exception as exc:
                errors.append(exc)
        worker = threading.Thread(target=invoke)
        worker.start()
        try:
            self.assertTrue(entered.wait(1)); worker.join(0.25)
            self.assertFalse(worker.is_alive(), "local terminal wait must use the entry deadline")
            self.assertEqual(outcome[0].state, "IN_PROGRESS")
            self.assertIsNotNone(self.fixture.controller._records[body["invocation_id"]].observation)
        finally:
            release.set(); worker.join(2)
            if holder.ident is not None:
                holder.join(2)
            supervisor.cancel = original
        self.assertEqual(errors, [])
        self.assertEqual([r["event_type"] for r in self.fixture.db.query("SELECT event_type FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))], ["CANCEL_REQUESTED"])
        self.assertEqual([r["event_type"] for r in self.fixture.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))], ["STARTED"])
        self.assertEqual(self.fixture.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],)), [])

    def test_r3_public_budget_retains_command_max_not_projected_remainder(self) -> None:
        for initial, replay, conflict in ((7000, 7000, False), (1000, 1001, True)):
            with self.subTest(initial=initial, replay=replay):
                fixture = _contract.LifecycleContractFixture("test_real_supervised_runner_commits_started_before_process_and_pending_finalizes")
                fixture.setUp()
                try:
                    body, _request, _pending = fixture._run(f"matrix-r3-budget-{initial}")
                    digest = fixture.db.query("SELECT payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?", (body["invocation_id"],))[0]["payload_sha256"]
                    command = AssistantCancellationCommand("1.0", "budget-cancel", "budget-root", body["invocation_id"], digest, body["session_id"], body["instance_id"], "OPERATOR", initial)
                    query = fixture.db.query
                    advanced = []
                    def elapsed_query(sql, *args, **kwargs):
                        result = query(sql, *args, **kwargs)
                        if "SELECT payload_json,payload_sha256 FROM assistant_invocation_intents" in sql and not advanced:
                            fixture.clock[0] += 0.003; advanced.append(True)
                        return result
                    fixture.db.query = elapsed_query
                    requests = []
                    fixture.controller.supervisor.cancel = lambda request: requests.append(request) or AssistantCancelObservation("UNKNOWN", "NONE", False, None, "UNKNOWN_FAILURE")
                    self.assertEqual(fixture.runner.cancel(command, actor="operator", reason="first").state, "IN_PROGRESS")
                    self.assertLess(requests[0].remaining_ms, initial)
                    self.assertEqual(fixture.controller._root_budgets[body["invocation_id"]], initial)
                    if conflict:
                        with self.assertRaises(ConfigurationError):
                            fixture.runner.cancel(replace(command, remaining_ms=replay), actor="operator", reason="retry")
                    else:
                        result = fixture.runner.cancel(replace(command, remaining_ms=replay), actor="operator", reason="retry")
                        self.assertEqual((result.state, result.replayed), ("IN_PROGRESS", True))
                    self.assertEqual(len(query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))), 1)
                finally:
                    fixture.tearDown()

    def test_g12_restart_helper_writer_wait_uses_entry_deadline(self) -> None:
        body, _request, _pending = self.fixture._run("matrix-g12-writer")
        self.fixture.controller._records.pop(body["invocation_id"])
        writer = self.fixture.db.connect(); writer.execute("BEGIN IMMEDIATE")
        outcome, errors = [], []
        def cancel() -> None:
            try:
                outcome.append(self.fixture.runner.cancel(self._public_command(body, remaining_ms=1), actor="operator", reason="bounded"))
            except Exception as exc:
                errors.append(exc)
        worker = threading.Thread(target=cancel); worker.start()
        try:
            worker.join(1)
        finally:
            writer.rollback(); writer.close()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [], f"bounded restart cancellation raised: {errors!r}")
        self.assertEqual(outcome[0].state, "IN_PROGRESS")
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), [])

    def test_g11_all_finalizers_reject_foreign_and_forged_handles_after_unknown(self) -> None:
        structured = _contract.StructuredAgentTests(); structured.setUp()
        try:
            plan_request = dict(structured.request.__dict__)
            plan_body = json.dumps(structured.codex_plan_response()).encode()
        finally:
            structured.tearDown()
        for number, finalizer in enumerate(("finalize_success", "finalize_clarification", "finalize_failure"), 1):
            with self.subTest(finalizer=finalizer):
                if number > 1:
                    self.tearDown(); self.setUp()
                if finalizer == "finalize_clarification":
                    response = b'{"kind":"CLARIFICATION","questions":["Which file?"],"task_brief_json":"","plan_spec_json":""}'
                else:
                    response = plan_body
                self.fixture.controller.supervisor._process_factory = lambda *_a, body=response, **_k: _contract._Process(body)
                body, _request, pending = self.fixture._run(f"matrix-g11-{number}", request=plan_request)
                record = self.fixture.controller._records[body["invocation_id"]]
                self.fixture.controller._install_context(record.context, self.fixture.controller._runner_capability)
                cancel_request = self.fixture.controller.request_cancel(record.proof, "TIMEOUT", 7000)
                self.fixture.controller.record_cancel_observation(cancel_request, AssistantCancelObservation("UNKNOWN", "NONE", False, None, "UNKNOWN_FAILURE"))
                durable = self.fixture.controller.terminal_from_observation(body["invocation_id"], actor="operator", reason="loser")
                self.assertEqual(durable.event_type, "UNKNOWN")
                replay = (getattr(self.fixture.runner, finalizer)(pending, actor="operator", reason="replay")
                          if finalizer != "finalize_failure" else self.fixture.runner.finalize_failure(pending, failure_class="TIMEOUT", actor="operator", reason="replay"))
                self.assertEqual((replay.event_type, replay.replayed), ("UNKNOWN", True))
                foreign = AssistantInvocationRunner(self.fixture.evidence, implementation=self.fixture.controller.supervisor, lifecycle=self.fixture.controller)
                generic = AssistantInvocationRunner(self.fixture.evidence, implementation=lambda _request: None)
                forged = replace(pending, output_digest="0" * 64)
                for runner, handle in ((foreign, pending), (generic, pending), (self.fixture.runner, forged)):
                    with self.assertRaises(ConfigurationError):
                        if finalizer == "finalize_failure":
                            runner.finalize_failure(handle, failure_class="TIMEOUT", actor="operator", reason="foreign")
                        else:
                            getattr(runner, finalizer)(handle, actor="operator", reason="foreign")
                    # The terminal is already durable; no foreign handle may
                    # create a second event or usage observation.

    def test_g15_binding_append_fault_leaves_unbound_unknown_quarantine(self) -> None:
        body_id = "matrix-g15-fault"
        original = self.fixture.cancellation.append_process_binding
        spawned_before = len(self.fixture.spawned)
        def fail_binding(*args, **kwargs):
            raise ConfigurationError("injected binding append fault")
        self.fixture.cancellation.append_process_binding = fail_binding
        try:
            body, _request, result = self.fixture._run(body_id)
        finally:
            self.fixture.cancellation.append_process_binding = original
        self.assertEqual(result.event_type, "UNKNOWN")
        self.assertEqual(len(self.fixture.spawned), spawned_before + 1)
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_process_bindings WHERE invocation_id=?", (body_id,)), [])
        self.assertEqual(self.fixture.db.query("SELECT event_type FROM assistant_cancellation_events WHERE invocation_id=?", (body_id,)), [])
        self.assertEqual(self.fixture.db.query("SELECT input_tokens,output_tokens,reason FROM adapter_usage_observations WHERE invocation_id=?", (body_id,))[0]["reason"], "NOT_REPORTED_BY_ADAPTER")
        self.fixture.controller.reconcile(actor="operator", reason="restart", remaining_ms=7000)
        def build(authority):
            return CodexPlannerProcessSupervisor(
                self.fixture.profile,
                InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test"),
                authority,
                process_factory=lambda *_a, **_k: self.fixture.spawned.append(_contract._Process(b'{}')) or self.fixture.spawned[-1],
                identity_reader=lambda _pid, expected: IdentityRead("MATCH", expected),
                executable_inspector=lambda _path: (7, 8, "a" * 64),
                temporary_factory=lambda: _Temporary("/fake/cwd", "/fake/schema.json", lambda: None),
                environment={"HOME": "secret", "PATH": "path"},
            )
        fresh_ids = iter(("fresh-id-1", "fresh-id-2", "fresh-id-3", "fresh-id-4", "fresh-id-5", "fresh-id-6"))
        fresh = AssistantLifecycleController.create(
            self.fixture.cancellation, build,
            wall_clock=lambda: "2026-10-03T00:00:00+00:00", monotonic=lambda: 0.0,
            id_factory=lambda: next(fresh_ids), restart_identity_reader=lambda _i: RestartIdentityRead("ABSENT"),
            signal_sender=lambda *_a: None, waiter=lambda _s: None,
        )
        runner_ids = iter(("fresh-run-1", "fresh-run-2", "fresh-run-3", "fresh-run-4", "fresh-run-5", "fresh-run-6"))
        fresh_runner = AssistantInvocationRunner(
            self.fixture.evidence, implementation=fresh.supervisor, lifecycle=fresh,
            clock=lambda: "2026-10-03T00:00:00+00:00", id_factory=lambda: next(runner_ids),
        )
        next_request = _contract._request()
        next_body = _contract.intent(self.fixture.profile, next_request, invocation_id="matrix-g15-next", key="key-matrix-g15-next")
        next_result = fresh_runner.run(profile=self.fixture.profile, intent=next_body, request=next_request, actor="operator", reason="restart")
        self.assertIn(next_result.event_type, {"UNKNOWN", "FAILED"})
        self.assertEqual(len(self.fixture.spawned), spawned_before + 1)


if __name__ == "__main__":
    unittest.main()
