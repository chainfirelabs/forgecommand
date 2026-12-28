"""Focused 10.3.3A1 durable assistant invocation regressions."""
from __future__ import annotations

import hashlib
import itertools
import tempfile
import threading
import unittest
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from forgecommand.adapter_contracts import ASSISTANT_PROTOCOL, AdapterRegistry, AssistantAdapterProfile, DeterministicFakeAssistant
from forgecommand.adapter_ledger import AdapterEvidenceLedger
from forgecommand.assistant_invocations import AssistantInvocationObservation, AssistantInvocationRunner, PendingAssistantInvocation
from forgecommand.database import Database
from forgecommand.environment_contracts import canonical_json_bytes, payload_sha256
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


DIGEST = "a" * 64
SHA = "b" * 40


def profile() -> AssistantAdapterProfile:
    payload = {
        "adapter_id": "codex-default-v1", "adapter_kind": "codex-cli", "adapter_protocol": ASSISTANT_PROTOCOL,
        "executable": "/opt/codex", "endpoint_binding": None, "provider": "openai", "model": "test-model",
        "build": "test-build", "harness_digest": DIGEST, "configuration_digest": DIGEST,
        "roles": ["planner"], "capabilities": {"structured_output": True, "tools_disabled": True,
        "read_only": True, "cancellation": True, "offline": False, "usage_reporting": False},
        "limits": {"timeout_seconds": 1, "input_bytes": 100, "output_bytes": 100, "stderr_bytes": 100, "max_concurrency": 1},
        "network_policy": "PROVIDER_REQUIRED", "credential_profile_id": None, "qualification_binding": None,
    }
    return AssistantAdapterProfile.from_object({"schema_version": "1.0", "object_id": "codex-default-v1", "payload": payload, "payload_sha256": payload_sha256(payload)})


def intent(item: AssistantAdapterProfile, request: dict[str, object], *, invocation_id: str = "invoke-one", key: str = "key-one") -> dict[str, object]:
    p = item.envelope.payload
    return {"invocation_id": invocation_id, "adapter_id": item.envelope.object_id, "adapter_digest": item.digest,
            "invocation_kind": "PLANNER", "role": "planner", "repository_id": "repo-one", "base_sha": SHA,
            "candidate_sha": None, "evidence_digest": None, "provider": p["provider"], "model": p["model"],
            "build": p["build"], "harness_digest": p["harness_digest"], "configuration_digest": p["configuration_digest"],
            "credential_profile_id": None, "effective_limits_digest": payload_sha256({"limits": item.to_object()["payload"]["limits"]}),
            "session_id": "session-" + invocation_id, "instance_id": "instance-" + invocation_id,
            "request_digest": hashlib.sha256(canonical_json_bytes(request)).hexdigest(), "response_schema_digest": DIGEST,
            "fallback_chain_digest": DIGEST, "fallback_from_invocation_id": None, "offline_policy": "ONLINE", "idempotency_key": key}


class AssistantInvocationRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "ledger.db"); self.db.migrate()
        self.ledger = AdapterEvidenceLedger(self.db)
        self.profile = profile()
        self.ids = itertools.count(1)
        self.runner = AssistantInvocationRunner(self.ledger, implementation=lambda request: AssistantInvocationObservation("SUCCEEDED", {"only": "digest"}), clock=lambda: "2026-01-01T00:00:00+00:00", id_factory=lambda: str(next(self.ids)))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_started_is_durable_before_implementation_and_success_is_digest_only(self) -> None:
        seen: list[int] = []
        delivered: list[object] = []
        def implementation(request):
            seen.append(len(self.db.query("SELECT * FROM assistant_invocation_events")))
            delivered.append(request)
            return AssistantInvocationObservation("SUCCEEDED", {"response": "secret-never-persisted"})
        request = {"x": 1, "request_secret": "request-secret-never-persisted"}
        result = self.runner.run(profile=self.profile, intent=intent(self.profile, request), request=request, actor="operator", reason="test", implementation=implementation)
        self.assertEqual(seen, [1]); self.assertIsInstance(result, PendingAssistantInvocation)
        self.assertIsNot(delivered[0], request)
        with self.assertRaises(TypeError): delivered[0]["mutate"] = True  # type: ignore[index]
        with self.assertRaises(TypeError): result.output["mutate"] = True
        self.assertEqual([row["event_type"] for row in self.db.query("SELECT event_type FROM assistant_invocation_events ORDER BY sequence_id")], ["STARTED"])
        terminal = self.runner.finalize_success(result, actor="operator", reason="validated")
        self.assertEqual(terminal.event_type, "SUCCEEDED")
        self.assertEqual(self.db.query("SELECT source,reason FROM adapter_usage_observations")[0]["source"], "CONTROLLER_OBSERVED")
        self.assertEqual(self.db.query("SELECT source,reason FROM adapter_usage_observations")[0]["reason"], "NOT_REPORTED_BY_ADAPTER")
        with self.db.transaction(immediate=False) as connection:
            tables = [row["name"] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            values = [str(value) for table in tables for row in connection.execute(f"SELECT * FROM {table}") for value in row]
        self.assertNotIn("secret-never-persisted", "".join(values))
        self.assertNotIn("request-secret-never-persisted", "".join(values))

    def test_terminal_replay_is_exact_and_conflicts_fail_closed(self) -> None:
        request = {"x": 1}; body = intent(self.profile, request)
        pending = self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="test")
        first = self.runner.finalize_success(pending, actor="operator", reason="validated")
        replay = self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="changed")
        self.assertTrue(replay.replayed); self.assertEqual((replay.event_type, replay.output_digest), (first.event_type, first.output_digest))
        conflict = dict(body); conflict["request_digest"] = DIGEST
        with self.assertRaises(ConfigurationError):
            self.runner.run(profile=self.profile, intent=conflict, request=request, actor="operator", reason="test")

    def test_concurrent_same_runner_calls_once_then_replays(self) -> None:
        entered, release = threading.Event(), threading.Event()
        calls: list[int] = []
        request = {"concurrent": True}; body = intent(self.profile, request, invocation_id="invoke-concurrent", key="key-concurrent")
        def implementation(_request):
            calls.append(1); entered.set(); release.wait(5)
            return AssistantInvocationObservation("SUCCEEDED", {"stable": True})
        results: list[object] = []
        first = threading.Thread(target=lambda: results.append(self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="test", implementation=implementation)))
        second_runner = AssistantInvocationRunner(self.ledger, clock=lambda: "2026-01-01T00:00:00+00:00")
        second = threading.Thread(target=lambda: results.append(second_runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="test", implementation=implementation)))
        first.start(); self.assertTrue(entered.wait(5)); second.start(); release.set(); first.join(5); second.join(5)
        self.assertEqual(calls, [1]); self.assertEqual(sorted(result.replayed for result in results), [False, True])  # type: ignore[attr-defined]

    def test_clarification_failure_cancel_and_started_recovery_are_terminal_with_null_usage(self) -> None:
        cases = (("CLARIFICATION", {"questions": ["one"]}, "CLARIFICATION"), ("FAILED", None, "FAILED"), ("CANCELED", None, "CANCELED"))
        for number, (outcome, output, expected) in enumerate(cases, 2):
            request = {"case": number}
            result = self.runner.run(profile=self.profile, intent=intent(self.profile, request, invocation_id=f"invoke-{number}", key=f"key-{number}"), request=request, actor="operator", reason="test", implementation=lambda _request, o=outcome, value=output: AssistantInvocationObservation(o, value))
            if expected == "CLARIFICATION": result = self.runner.finalize_clarification(result, actor="operator", reason="validated")
            self.assertEqual(result.event_type, expected)
        # A durable STARTED without a terminal record is never re-executed.
        request = {"case": "recover"}; body = intent(self.profile, request, invocation_id="invoke-recover", key="key-recover")
        self.ledger.append_assistant_profile(self.profile, actor="operator", reason="test")
        durable = dict(body, recorded_at="2026-01-01T00:00:00+00:00", actor="operator", reason="test")
        self.ledger.append_invocation_intent(durable, actor="operator", reason="test")
        started = {"event_id": "event-recover", "invocation_id": "invoke-recover", "event_type": "STARTED", "predecessor_event_id": None, "predecessor_event_digest": None, "output_digest": None, "failure_class": None, "failure_digest": None, "recorded_at": "2026-01-01T00:00:00+00:00"}
        self.ledger.append_invocation_event(started, actor="operator", reason="test")
        recovered = self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="recovery", implementation=lambda _: (_ for _ in ()).throw(AssertionError("must not run")))
        self.assertTrue(recovered.replayed); self.assertEqual((recovered.event_type, recovered.failure_class), ("UNKNOWN", "UNKNOWN_FAILURE"))
        self.assertEqual(len(self.db.query("SELECT * FROM adapter_usage_observations")), 4)

    def test_registry_returns_exact_compiled_implementation(self) -> None:
        fake = DeterministicFakeAssistant()
        registry = AdapterRegistry((fake,))
        self.assertIs(registry.compiled_assistant_implementation(self.profile), fake)
        self.assertIs(registry.assistant_implementation(self.profile), fake.descriptor)

    def test_caller_transaction_rollback_keeps_only_started_and_no_usage(self) -> None:
        request = {"rollback": True}
        pending = self.runner.run(profile=self.profile, intent=intent(self.profile, request, invocation_id="invoke-rollback", key="key-rollback"), request=request, actor="operator", reason="test")
        with self.assertRaisesRegex(RuntimeError, "forced"):
            with self.db.transaction() as connection:
                self.runner.finalize_success(pending, actor="operator", reason="validated", connection=connection)
                raise RuntimeError("forced rollback")
        self.assertEqual([row["event_type"] for row in self.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id='invoke-rollback'")], ["STARTED"])
        self.assertEqual(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id='invoke-rollback'"), [])

    def test_bounds_detachment_safe_failure_and_unavailable_registry(self) -> None:
        calls: list[Mapping[str, object]] = []
        oversized = {"input": "x" * 200}
        with self.assertRaisesRegex(ConfigurationError, "input_bytes"):
            self.runner.run(profile=self.profile, intent=intent(self.profile, oversized, invocation_id="invoke-input", key="key-input"), request=oversized, actor="operator", reason="test", implementation=lambda request: calls.append(request))
        self.assertEqual(self.db.query("SELECT * FROM assistant_invocation_intents WHERE invocation_id='invoke-input'"), [])
        malformed = {"non-json": object()}
        arbitrary = intent(self.profile, {"valid": True}, invocation_id="invoke-malformed", key="key-malformed")
        arbitrary["request_digest"] = "0" * 64
        with self.assertRaisesRegex(ConfigurationError, "canonical JSON"):
            self.runner.run(profile=self.profile, intent=arbitrary, request=malformed, actor="operator", reason="test", implementation=lambda request: calls.append(request))
        self.assertEqual(self.db.query("SELECT * FROM assistant_invocation_intents WHERE invocation_id='invoke-malformed'"), [])
        self.assertEqual(calls, [])
        request = {"output": True}
        result = self.runner.run(profile=self.profile, intent=intent(self.profile, request, invocation_id="invoke-output", key="key-output"), request=request, actor="operator", reason="test", implementation=lambda _: AssistantInvocationObservation("SUCCEEDED", {"secret": "x" * 200}))
        self.assertEqual((result.event_type, result.failure_class), ("FAILED", "MALFORMED_RESULT"))
        request = {"blocked": True}
        result = self.runner.run(profile=self.profile, intent=intent(self.profile, request, invocation_id="invoke-blocked", key="key-blocked"), request=request, actor="operator", reason="test", implementation=lambda _: AssistantInvocationObservation("BLOCKED", failure_class="PROVIDER_RATE_LIMIT"))
        self.assertEqual((result.event_type, result.failure_class), ("BLOCKED", "PROVIDER_RATE_LIMIT"))
        request = {"unknown": True}
        result = self.runner.run(profile=self.profile, intent=intent(self.profile, request, invocation_id="invoke-unknown", key="key-unknown"), request=request, actor="operator", reason="test", implementation=lambda _: AssistantInvocationObservation("UNKNOWN", failure_class="NETWORK_UNAVAILABLE"))
        self.assertEqual((result.event_type, result.failure_class), ("UNKNOWN", "NETWORK_UNAVAILABLE"))
        unavailable = AssistantInvocationRunner(self.ledger, registry=AdapterRegistry(()))
        request = {"unavailable": True}
        result = unavailable.run(profile=self.profile, intent=intent(self.profile, request, invocation_id="invoke-unavailable", key="key-unavailable"), request=request, actor="operator", reason="test", implementation=None)
        self.assertEqual((result.event_type, result.failure_class), ("BLOCKED", "UNAVAILABLE_RUNTIME"))
        descriptor_only = AssistantInvocationRunner(self.ledger, registry=AdapterRegistry((DeterministicFakeAssistant.descriptor,)))
        request = {"descriptor": True}
        result = descriptor_only.run(profile=self.profile, intent=intent(self.profile, request, invocation_id="invoke-descriptor", key="key-descriptor"), request=request, actor="operator", reason="test", implementation=lambda _: calls.append({"called": True}))
        self.assertEqual((result.event_type, result.failure_class, calls), ("BLOCKED", "UNAVAILABLE_RUNTIME", []))

    def test_pending_handle_is_unforgeable_and_binds_exact_started_snapshot(self) -> None:
        request = {"pending": True}
        pending = self.runner.run(profile=self.profile, intent=intent(self.profile, request, invocation_id="invoke-pending", key="key-pending"), request=request, actor="operator", reason="test")
        self.assertIsInstance(pending, PendingAssistantInvocation)
        forged = PendingAssistantInvocation(pending.invocation_id, pending.event_type, pending.output, pending.output_digest, pending.predecessor_event_id, pending.predecessor_event_digest)
        for candidate in (forged, replace(pending, output_digest="0" * 64), replace(pending, predecessor_event_id="event-forged"), replace(pending, output={"fabricated": True})):
            with self.assertRaisesRegex(ConfigurationError, "pending observation"):
                self.runner.finalize_success(candidate, actor="operator", reason="validated")
        self.assertEqual([row["event_type"] for row in self.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id='invoke-pending'")], ["STARTED"])
        self.runner.finalize_success(pending, actor="operator", reason="validated")

    def test_retry_before_finalization_returns_finalizable_owned_handle_once(self) -> None:
        calls: list[int] = []
        request = {"retry": True}; body = intent(self.profile, request, invocation_id="invoke-retry", key="key-retry")
        def implementation(_request):
            calls.append(1)
            return AssistantInvocationObservation("SUCCEEDED", {"stable": True})
        first = self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="test", implementation=implementation)
        retry = self.runner.run(profile=self.profile, intent=body, request=request, actor="operator", reason="retry", implementation=implementation)
        self.assertTrue(retry.replayed)
        self.assertEqual(calls, [1])
        terminal = self.runner.finalize_success(retry, actor="operator", reason="validated")
        self.assertEqual(terminal.event_type, "SUCCEEDED")
        self.assertEqual([row["event_type"] for row in self.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id='invoke-retry' ORDER BY sequence_id")], ["STARTED", "SUCCEEDED"])
        self.assertEqual(len(self.db.query("SELECT * FROM adapter_usage_observations WHERE invocation_id='invoke-retry'")), 1)

    def test_authority_delta_is_limited_to_adapter_evidence_tables(self) -> None:
        with self.db.transaction(immediate=False) as connection:
            before = {row["name"]: connection.execute(f"SELECT count(*) FROM {row['name']}").fetchone()[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        request = {"delta": True}
        pending = self.runner.run(profile=self.profile, intent=intent(self.profile, request, invocation_id="invoke-delta", key="key-delta"), request=request, actor="operator", reason="test")
        self.runner.finalize_success(pending, actor="operator", reason="validated")
        with self.db.transaction(immediate=False) as connection:
            after = {row["name"]: connection.execute(f"SELECT count(*) FROM {row['name']}").fetchone()[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        changed = {name for name in before if before[name] != after[name]}
        self.assertEqual(changed, {"assistant_adapter_profiles", "assistant_invocation_intents", "assistant_invocation_events", "adapter_usage_observations", "sqlite_sequence"})
