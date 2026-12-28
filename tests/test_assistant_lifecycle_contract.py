"""Deterministic integration checks for the frozen assistant lifecycle contract.

These tests deliberately use the existing fake process primitives and a temporary
schema-28 database.  No provider, service, network, live process, or signal is
used.
"""
from __future__ import annotations

import itertools
import json
import tempfile
import threading
import unittest
from pathlib import Path

from forgecommand.adapter_ledger import AdapterEvidenceLedger
from forgecommand.assistant_cancellation import AssistantCancellationLedger
from forgecommand.assistant_control import AssistantCancelObservation
from forgecommand.assistant_control import AssistantTelemetryRequest
from forgecommand.assistant_invocations import AssistantInvocationRunner, PendingAssistantInvocation
from forgecommand.assistant_lifecycle import (
    AssistantCancellationCommand, AssistantLifecycleController, RestartIdentityRead,
    RestartProcessIdentity,
)
from forgecommand.assistant_process_supervisor import CodexEnvironmentReviewProcessSupervisor, CodexPlannerProcessSupervisor, InspectedExecutableIdentity, IdentityRead, _Temporary
from forgecommand.database import Database
from forgecommand.errors import ConfigurationError
from forgecommand.environment_contracts import payload_sha256

from tests.test_assistant_invocations import intent
from tests.test_assistant_process_supervisor import (_Process, _profile, _request,
    _review_request, _reviewer_identity, _reviewer_profile)
from forgecommand.structured_agents import REVIEW_RESPONSE_SCHEMA
from tests.test_structured_agents import StructuredAgentTests
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class LifecycleContractFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "lifecycle.db")
        self.db.migrate()
        self.evidence = AdapterEvidenceLedger(self.db)
        self.cancellation = AssistantCancellationLedger(self.db)
        self.clock = [0.0]
        self.ids = itertools.count(1)
        self.spawned = []
        self.prompt_checks = []
        self.profile = _profile()

        def build(authority):
            def factory(*_args, **_kwargs):
                process = _Process(b'{"kind":"CLARIFICATION","questions":["Which file?"],"task_brief_json":"","plan_spec_json":""}')
                original_write = process.stdin.write
                def checked_write(value):
                    self.prompt_checks.append((
                        len(self.db.query("SELECT * FROM assistant_invocation_events WHERE event_type='STARTED'")),
                        len(self.db.query("SELECT * FROM assistant_process_bindings")),
                    ))
                    return original_write(value)
                process.stdin.write = checked_write
                self.spawned.append(process)
                return process
            return CodexPlannerProcessSupervisor(
                self.profile,
                InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test"),
                authority,
                process_factory=factory,
                identity_reader=lambda _pid, expected: IdentityRead("MATCH", expected),
                executable_inspector=lambda _path: (7, 8, "a" * 64),
                temporary_factory=lambda: _Temporary("/fake/cwd", "/fake/schema.json", lambda: None),
                environment={"HOME": "secret", "PATH": "path"},
            )

        self.controller = AssistantLifecycleController.create(
            self.cancellation, build, wall_clock=lambda: "2026-10-03T00:00:00+00:00",
            monotonic=lambda: self.clock[0], id_factory=lambda: f"id-{next(self.ids)}",
            restart_identity_reader=lambda _identity: RestartIdentityRead("ABSENT"),
            signal_sender=lambda _pgid, _sig: self.fail("restart must not signal ABSENT"),
            waiter=lambda seconds: self.clock.__setitem__(0, self.clock[0] + seconds),
        )
        self.runner = AssistantInvocationRunner(
            self.evidence, implementation=self.controller.supervisor, lifecycle=self.controller,
            clock=lambda: "2026-10-03T00:00:00+00:00", id_factory=lambda: f"id-{next(self.ids)}",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(self, invocation_id="invoke-one", request=None):
        request = request or _request()
        # The supervisor profile uses the same canonical shape as the test helper
        # profile, so construct the durable identity from its projected payload.
        body = intent(self.profile, request, invocation_id=invocation_id, key=f"key-{invocation_id}")
        return body, request, self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="test")

    def _run_with_cancel_observation(self, invocation_id, kind, observation, request=None):
        supervisor = self.controller.supervisor
        original = supervisor.complete
        def complete(request):
            value = original(request)
            context = self.controller._current()
            record = self.controller._records[context.invocation_id]
            cancel_request = self.controller.request_cancel(record.proof, kind, 7000)
            self.controller.record_cancel_observation(cancel_request, observation)
            return value
        supervisor.complete = complete
        try:
            return self._run(invocation_id, request=request)
        finally:
            supervisor.complete = original

    def test_real_supervised_runner_commits_started_before_process_and_pending_finalizes(self) -> None:
        before = {row["name"]: self.db.query(f"SELECT count(*) AS n FROM {row['name']}")[0]["n"] for row in self.db.query("SELECT name FROM sqlite_master WHERE type='table'")}
        body, _request_body, pending = self._run()
        self.assertIsInstance(pending, PendingAssistantInvocation)
        self.assertEqual(len(self.spawned), 1)
        self.assertEqual([row["event_type"] for row in self.db.query("SELECT event_type FROM assistant_invocation_events ORDER BY sequence_id")], ["STARTED"])
        self.assertEqual(self.db.query("SELECT * FROM assistant_process_bindings WHERE invocation_id=?", (body["invocation_id"],))[0]["invocation_id"], body["invocation_id"])
        self.assertEqual(self.prompt_checks, [(1, 1)])
        result = self.runner.finalize_clarification(pending, actor="operator", reason="accepted")
        self.assertEqual(result.event_type, "CLARIFICATION")
        self.assertEqual(len(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],))), 1)
        after = {row["name"]: self.db.query(f"SELECT count(*) AS n FROM {row['name']}")[0]["n"] for row in self.db.query("SELECT name FROM sqlite_master WHERE type='table'")}
        changed = {name for name in before if before[name] != after[name]}
        self.assertTrue(changed <= {"assistant_adapter_profiles", "assistant_invocation_intents", "assistant_invocation_events", "assistant_process_bindings", "adapter_usage_observations", "sqlite_sequence"})

    def test_runner_telemetry_restores_context_without_durable_mutation(self) -> None:
        body, _request_body, pending = self._run("invoke-telemetry")
        self.assertIsInstance(pending, PendingAssistantInvocation)
        proof = self.controller._records[body["invocation_id"]].proof
        self.assertIsNotNone(proof)
        request = AssistantTelemetryRequest(body["invocation_id"], self.controller._records[body["invocation_id"]].context.invocation_digest, body["session_id"], body["instance_id"], proof.process_binding_id, proof.process_binding_digest)
        before = [tuple(row) for row in self.db.query("SELECT * FROM assistant_invocation_events")]
        observation = self.runner.telemetry(request)
        self.assertEqual(observation.to_object()["reason"], "NOT_REPORTED_BY_ADAPTER")
        self.assertFalse(hasattr(self.controller._context, "value"))
        self.assertEqual(before, [tuple(row) for row in self.db.query("SELECT * FROM assistant_invocation_events")])
        wrong = request.to_object(); wrong["process_binding_digest"] = "f" * 64
        with self.assertRaises(ConfigurationError): self.runner.telemetry(wrong)

    def test_pre_spawn_cancel_is_atomic_and_exact_retry_replays_without_spawn(self) -> None:
        request = _request()
        body = intent(self.profile, request, invocation_id="invoke-cancel-gated", key="key-invoke-cancel-gated")
        # STARTED is durable, but the supervisor has not acquired the launch
        # lease, so cancellation must win the exact invocation lock and deny spawn.
        gate_entered, release = threading.Event(), threading.Event()
        original_lease = self.controller.launch_lease
        def gated_lease(*args):
            gate_entered.set(); release.wait(2)
            return original_lease(*args)
        self.controller.launch_lease = gated_lease
        result_box = []
        worker = threading.Thread(target=lambda: result_box.append(self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="test")))
        worker.start()
        self.assertTrue(gate_entered.wait(2))
        digest = self.db.query("SELECT payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?", (body["invocation_id"],))[0]["payload_sha256"]
        command = AssistantCancellationCommand("1.0", "cancel-one", "root-one", body["invocation_id"], digest, body["session_id"], body["instance_id"], "OPERATOR", 7000)
        result = self.runner.cancel(command, actor="operator", reason="operator requested")
        release.set(); worker.join(2)
        self.assertEqual((result.state, result.result.event_type), ("TERMINAL", "CANCELED"))
        self.assertEqual(len(self.spawned), 0)
        self.assertEqual(result_box[0].event_type, "CANCELED")

    def test_command_conflicts_and_missing_observation_fail_closed(self) -> None:
        with self.assertRaises(ConfigurationError):
            AssistantCancellationCommand.from_object({"schema_version": "1.0"})
        timeout = AssistantCancellationCommand("1.0", "c", "r", "i", "a" * 64, "s", "x", "TIMEOUT", 1)
        self.assertEqual(timeout.request_kind, "TIMEOUT")
        with self.assertRaises(ConfigurationError):
            AssistantCancellationCommand("1.0", "c", "r", "i", "a" * 64, "s", "x", "CONTROLLER_ABORT", 1)
        # Use a genuinely failed invocation so late cancel proves that no
        # cancellation root is manufactured after a terminal failure.
        self.controller.supervisor._process_factory = lambda *_args, **_kwargs: _Process(b"not-json")
        body, _request_body, failed = self._run("invoke-conflict")
        self.assertEqual(failed.event_type, "FAILED")
        digest = self.db.query("SELECT payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?", (body["invocation_id"],))[0]["payload_sha256"]
        command = AssistantCancellationCommand("1.0", "cancel-one", "root-one", body["invocation_id"], digest, body["session_id"], body["instance_id"], "OPERATOR", 1)
        # Entered launch has a bound child, but the command's one-ms budget is
        # still bounded and cannot be silently replaced by the 7-second default.
        late = self.runner.cancel(command, actor="operator", reason="bounded")
        self.assertEqual(late.state, "TERMINAL")
        self.assertEqual(self.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), [])

    def test_restart_without_binding_is_unknown_null_usage_and_quarantined(self) -> None:
        request = _request()
        body = intent(self.profile, request, invocation_id="invoke-restart", key="key-restart")
        durable = dict(body, recorded_at="2026-10-03T00:00:00+00:00", actor="operator", reason="test")
        self.evidence.append_assistant_profile(self.profile, actor="operator", reason="test")
        self.evidence.append_invocation_intent(durable, actor="operator", reason="test")
        started = {"event_id": "event-restart", "invocation_id": body["invocation_id"], "event_type": "STARTED", "predecessor_event_id": None, "predecessor_event_digest": None, "output_digest": None, "failure_class": None, "failure_digest": None, "recorded_at": durable["recorded_at"]}
        self.evidence.append_invocation_event(started, actor="operator", reason="test")
        reconciled = self.controller.reconcile(actor="operator", reason="restart", remaining_ms=7000)
        self.assertEqual([(item.event_type, item.failure_class) for item in reconciled], [("UNKNOWN", "UNKNOWN_FAILURE")])
        self.assertEqual(self.db.query("SELECT * FROM assistant_process_bindings WHERE invocation_id=?", (body["invocation_id"],)), [])
        usage = self.db.query("SELECT source,input_tokens,output_tokens,reason FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],))
        self.assertEqual([(row["source"], row["input_tokens"], row["output_tokens"], row["reason"]) for row in usage], [("CONTROLLER_OBSERVED", None, None, "NOT_REPORTED_BY_ADAPTER")])

    def test_restart_identity_types_are_fail_closed_and_construction_is_sealed(self) -> None:
        identity = RestartProcessIdentity(9, "00000000-0000-0000-0000-000000000000", "1", 9, "/opt/codex", "a" * 64)
        self.assertEqual(RestartIdentityRead("MATCH", identity).identity, identity)
        self.assertEqual(RestartIdentityRead("ABSENT").identity, None)
        with self.assertRaises(ConfigurationError): AssistantLifecycleController()
        with self.assertRaises(ConfigurationError): self.controller.launch_lease("wrong", "wrong", 7000)

    def test_internal_cancel_kinds_map_to_one_terminal_and_one_null_usage(self) -> None:
        expected = {
            "TIMEOUT": ("FAILED", "TIMEOUT"),
            "STDOUT_LIMIT": ("FAILED", "MALFORMED_RESULT"),
            "STDERR_LIMIT": ("FAILED", "MALFORMED_RESULT"),
            "CONTROLLER_ABORT": ("FAILED", "INTERNAL_CONTROLLER_FAILURE"),
        }
        for number, (kind, terminal) in enumerate(expected.items(), 1):
            with self.subTest(kind=kind):
                body, _request_body, result = self._run_with_cancel_observation(f"invoke-{number}", kind, AssistantCancelObservation("STOP_PROVEN", "TERM", True, -15, terminal[1]))
                self.assertEqual((result.event_type, result.failure_class), terminal)
                self.assertEqual(len(self.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))), 2)
                self.assertEqual(len(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],))), 1)

    def test_unknown_cancel_observation_preserves_stage_and_stop_proof(self) -> None:
        for number, (stage, proven) in enumerate((("NONE", False),), 20):
            with self.subTest(stage=stage, proven=proven):
                body, _request_body, result = self._run_with_cancel_observation(f"invoke-unknown-{number}", "TIMEOUT", AssistantCancelObservation("UNKNOWN", stage, proven, None, "UNKNOWN_FAILURE"))
                self.assertEqual((result.event_type, result.failure_class), ("UNKNOWN", "UNKNOWN_FAILURE"))
                event = self.db.query("SELECT event_type,signal_stage,stop_proven FROM assistant_cancellation_events WHERE invocation_id=? ORDER BY sequence_id DESC", (body["invocation_id"],))[0]
                self.assertEqual((event["event_type"], event["signal_stage"], bool(event["stop_proven"])), ("UNKNOWN", stage, proven))

    def test_terminal_triple_append_failures_roll_back_and_exact_retry_commits_once(self) -> None:
        for number, target in enumerate(("terminal", "usage", "cancellation"), 60):
            with self.subTest(target=target):
                original_event = self.evidence.append_invocation_event
                original_usage = self.evidence.append_usage
                original_cancel = self.cancellation.append_cancellation_event
                calls = {"event": 0, "usage": 0, "cancel": 0}
                try:
                    def event_fail(*args, **kwargs):
                        calls["event"] += 1
                        value = original_event(*args, **kwargs)
                        body = args[0] if args else kwargs.get("body", {})
                        if target == "terminal" and body.get("event_type") != "STARTED":
                            raise ConfigurationError("injected terminal append failure")
                        return value
                    def usage_fail(*args, **kwargs):
                        calls["usage"] += 1
                        value = original_usage(*args, **kwargs)
                        if target == "usage":
                            raise ConfigurationError("injected usage append failure")
                        return value
                    def cancel_fail(*args, **kwargs):
                        calls["cancel"] += 1
                        value = original_cancel(*args, **kwargs)
                        if target == "cancellation" and calls["cancel"] == 2:
                            raise ConfigurationError("injected cancellation append failure")
                        return value
                    self.evidence.append_invocation_event = event_fail
                    self.evidence.append_usage = usage_fail
                    self.cancellation.append_cancellation_event = cancel_fail
                    with self.assertRaises(ConfigurationError):
                        self._run_with_cancel_observation(f"invoke-fault-{number}", "TIMEOUT", AssistantCancelObservation("STOP_PROVEN", "TERM", True, -15, "TIMEOUT"))
                finally:
                    self.evidence.append_invocation_event = original_event
                    self.evidence.append_usage = original_usage
                    self.cancellation.append_cancellation_event = original_cancel
                invocation = f"invoke-fault-{number}"
                self.assertEqual([row["event_type"] for row in self.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=?", (invocation,))], ["STARTED"])
                self.assertEqual(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (invocation,)), [])
                self.assertEqual(len(self.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (invocation,))), 1)
                result = self.controller.terminal_from_observation(invocation, actor="operator", reason="retry")
                self.assertEqual((result.event_type, result.failure_class), ("FAILED", "TIMEOUT"))
                self.assertEqual(len(self.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id=?", (invocation,))), 2)
                self.assertEqual(len(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (invocation,))), 1)
                self.assertEqual(len(self.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (invocation,))), 2)

    def test_result_won_all_pending_types_finalize_and_rollback_atomically(self) -> None:
        structured = StructuredAgentTests()
        structured.setUp()
        try:
            plan_body = json.dumps(structured.codex_plan_response()).encode()
            plan_request = dict(structured.request.__dict__)
        finally:
            structured.tearDown()
        cases = (("success", "SUCCEEDED", "finalize_success"), ("clarification", "CLARIFICATION", "finalize_clarification"), ("failure", "SUCCEEDED", "finalize_failure"))
        for number, (label, expected_event, finalizer) in enumerate(cases, 80):
            with self.subTest(finalizer=label):
                if label == "clarification":
                    self.controller.supervisor._process_factory = lambda *_args, **_kwargs: _Process(b'{"kind":"CLARIFICATION","questions":["Which file?"],"task_brief_json":"","plan_spec_json":""}')
                else:
                    self.controller.supervisor._process_factory = lambda *_args, body=plan_body, **_kwargs: _Process(body)
                body, _request_body, pending = self._run_with_cancel_observation(f"invoke-finalizer-{number}", "TIMEOUT", AssistantCancelObservation("RESULT_WON", "NONE", True, 0, None), request=plan_request)
                self.assertIsInstance(pending, PendingAssistantInvocation)
                with self.assertRaisesRegex(RuntimeError, "rollback"):
                    with self.db.transaction() as connection:
                        if finalizer == "finalize_failure":
                            self.runner.finalize_failure(pending, failure_class="TIMEOUT", actor="operator", reason="rollback", connection=connection)
                        else:
                            getattr(self.runner, finalizer)(pending, actor="operator", reason="rollback", connection=connection)
                        raise RuntimeError("rollback")
                self.assertEqual(self.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))[0]["event_type"], "STARTED")
                self.assertEqual(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],)), [])
                if finalizer == "finalize_failure":
                    result = self.runner.finalize_failure(pending, failure_class="TIMEOUT", actor="operator", reason="retry")
                else:
                    result = getattr(self.runner, finalizer)(pending, actor="operator", reason="retry")
                self.assertEqual(result.event_type, "FAILED" if finalizer == "finalize_failure" else expected_event)
                self.assertEqual(len(self.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))), 2)
                self.assertEqual(len(self.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))), 2)
                self.assertEqual(len(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],))), 1)

    def test_result_won_callback_all_finalizers_and_caller_rollback(self) -> None:
        body, _request_body, pending = self._run_with_cancel_observation("invoke-result-won-40", "TIMEOUT", AssistantCancelObservation("RESULT_WON", "NONE", True, 0, None))
        result = self.runner.finalize_clarification(pending, actor="operator", reason="accepted")
        self.assertEqual(result.event_type, "CLARIFICATION")
        self.assertEqual(len(self.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))), 2)
        self.assertEqual(len(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],))), 1)

        body, _request_body, pending = self._run_with_cancel_observation("invoke-result-won-rollback", "TIMEOUT", AssistantCancelObservation("RESULT_WON", "NONE", True, 0, None))
        with self.assertRaisesRegex(RuntimeError, "rollback"):
            with self.db.transaction() as connection:
                self.runner.finalize_clarification(pending, actor="operator", reason="accepted", connection=connection)
                raise RuntimeError("rollback")
        self.assertEqual(self.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))[0]["event_type"], "STARTED")
        self.assertEqual(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],)), [])

class ReviewerLifecycleContractTests(unittest.TestCase):
    """Exercise the reviewer facade through the public lifecycle runner."""

    def setUp(self) -> None:
        LifecycleContractFixture.setUp(self)
        self.profile = _reviewer_profile()
        # The facade/lifecycle matrix intentionally owns no Fleet fixture; the
        # ledger's separately-covered qualified-record validation is replaced
        # only here so this remains a deterministic process/lifecycle test.
        self.evidence._validate_assistant_binding = lambda _connection, _profile: None
        self.spawned, self.prompt_checks = [], []

        def build(authority):
            def factory(*_args, **_kwargs):
                process = _Process(b'{"decision":"PASS","summary":"bounded review","findings":[],"rework_instructions":[]}')
                write = process.stdin.write
                def checked(value):
                    self.prompt_checks.append((
                        len(self.db.query("SELECT * FROM assistant_invocation_events WHERE event_type='STARTED'")),
                        len(self.db.query("SELECT * FROM assistant_process_bindings")),
                    ))
                    return write(value)
                process.stdin.write = checked
                self.spawned.append(process)
                return process
            return CodexEnvironmentReviewProcessSupervisor(
                self.profile, InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test"), authority,
                reviewer_identity=_reviewer_identity(), process_factory=factory,
                identity_reader=lambda _pid, expected: IdentityRead("MATCH", expected),
                executable_inspector=lambda _path: (7, 8, "a" * 64),
                temporary_factory=lambda: _Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
                environment={"HOME": "secret", "PATH": "path"},
            )

        self.controller = AssistantLifecycleController.create(
            self.cancellation, build, wall_clock=lambda: "2026-10-03T00:00:00+00:00",
            monotonic=lambda: self.clock[0], id_factory=lambda: f"id-{next(self.ids)}",
            restart_identity_reader=lambda _identity: RestartIdentityRead("ABSENT"),
            signal_sender=lambda _pgid, _sig: self.fail("restart must not signal ABSENT"),
            waiter=lambda seconds: self.clock.__setitem__(0, self.clock[0] + seconds),
        )
        self.runner = AssistantInvocationRunner(self.evidence, implementation=self.controller.supervisor,
            lifecycle=self.controller, clock=lambda: "2026-10-03T00:00:00+00:00",
            id_factory=lambda: f"id-{next(self.ids)}")

    def tearDown(self) -> None:
        LifecycleContractFixture.tearDown(self)

    def _review_intent(self, request, invocation_id):
        body = intent(self.profile, request, invocation_id=invocation_id, key=f"key-{invocation_id}")
        return {**body, "invocation_kind": "REVIEWER", "role": "reviewer", "candidate_sha": "b" * 40,
                "evidence_digest": "c" * 64, "response_schema_digest": payload_sha256(REVIEW_RESPONSE_SCHEMA)}

    def test_reviewer_public_runner_orders_started_binding_prompt_and_finalizes(self) -> None:
        request = _review_request(); body = self._review_intent(request, "review-lifecycle")
        pending = self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="review")
        self.assertIsInstance(pending, PendingAssistantInvocation)
        self.assertEqual(self.prompt_checks, [(1, 1)])
        self.assertEqual([row["event_type"] for row in self.db.query(
            "SELECT event_type FROM assistant_invocation_events ORDER BY sequence_id")], ["STARTED"])
        result = self.runner.finalize_success(pending, actor="operator", reason="accepted")
        self.assertEqual(result.event_type, "SUCCEEDED")
        self.assertEqual(self.db.query("SELECT reason FROM adapter_usage_observations")[0]["reason"], "NOT_REPORTED_BY_ADAPTER")

    def test_reviewer_public_runner_restart_reconciles_bound_started_without_respawn(self) -> None:
        request = _review_request(); body = self._review_intent(request, "review-restart")
        pending = self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="review")
        self.assertIsInstance(pending, PendingAssistantInvocation)
        self.controller._records.clear()
        from forgecommand import assistant_invocations
        from unittest.mock import patch
        reads = []
        self.controller._restart_identity_reader = lambda identity: reads.append(identity) or RestartIdentityRead("ABSENT")
        with patch.dict(assistant_invocations._PENDING, {}, clear=True), patch.dict(assistant_invocations._PENDING_BY_OBJECT, {}, clear=True):
            result = self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="restart")
        self.assertEqual((result.event_type, len(reads), len(self.spawned)), ("UNKNOWN", 1, 1))
        self.assertEqual(2, len(self.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))))

    def test_reviewer_registered_cancel_and_null_usage_are_durable(self) -> None:
        request = _review_request(); body = self._review_intent(request, "review-cancel")
        pending = self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="review")
        self.assertIsInstance(pending, PendingAssistantInvocation)
        digest = self.db.query("SELECT payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?", (body["invocation_id"],))[0]["payload_sha256"]
        command = AssistantCancellationCommand("1.0", "review-cancel-root", "review-root", body["invocation_id"],
            digest, body["session_id"], body["instance_id"], "OPERATOR", 7000)
        result = self.runner.cancel(command, actor="operator", reason="cancel reviewer")
        self.assertEqual(result.state, "IN_PROGRESS")
        self.assertEqual([row["event_type"] for row in self.db.query(
            "SELECT event_type FROM assistant_cancellation_events WHERE invocation_id=? ORDER BY event_id", (body["invocation_id"],)
        )], ["CANCEL_REQUESTED"])
        self.assertEqual(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id=?", (body["invocation_id"],)), [])


if __name__ == "__main__":
    unittest.main()
