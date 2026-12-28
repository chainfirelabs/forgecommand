"""Focused pure regressions for frozen assistant control values."""
from __future__ import annotations

import json
import unittest

from forgecommand.assistant_cancellation import CANCELLATION_POLICY_DIGEST
from forgecommand.assistant_control import (
    AssistantCancelObservation, AssistantCancelRequest,
    AssistantTelemetryObservation, AssistantTelemetryRequest,
)
from forgecommand.environment_contracts import canonical_json_bytes
from forgecommand.errors import ConfigurationError


DIGEST = "a" * 64


def cancel_request(**changes: object) -> dict[str, object]:
    value: dict[str, object] = {
        "schema_version": "1.0", "cancellation_id": "cancel-one", "invocation_id": "invoke-one",
        "invocation_digest": DIGEST, "session_id": "session-one", "instance_id": "instance-one",
        "process_binding_id": "binding-one", "process_binding_digest": DIGEST, "pid": 42,
        "boot_id": "123e4567-e89b-12d3-a456-426614174000", "process_start_ticks": "123",
        "process_group_id": 42, "request_kind": "OPERATOR", "cancel_requested_event_id": "event-one",
        "cancel_requested_event_digest": DIGEST, "cancellation_policy_digest": CANCELLATION_POLICY_DIGEST,
        "remaining_ms": 1,
    }
    value.update(changes)
    return value


class AssistantControlTests(unittest.TestCase):
    def test_all_value_objects_round_trip_exactly_and_are_frozen(self) -> None:
        values = (
            (AssistantCancelRequest, cancel_request()),
            (AssistantCancelObservation, {"outcome": "STOP_PROVEN", "signal_stage": "TERM", "stop_proven": True, "exit_code": -1, "failure_class": "CANCELLATION"}),
            (AssistantTelemetryRequest, {"invocation_id": "invoke-one", "invocation_digest": DIGEST, "session_id": "session-one", "instance_id": "instance-one", "process_binding_id": "binding-one", "process_binding_digest": DIGEST}),
            (AssistantTelemetryObservation, {"outcome": "NOT_REPORTED", "input_tokens": None, "output_tokens": None, "cached_tokens": None, "latency_ms": None, "cost_minor": None, "currency": None, "memory_bytes": None, "utilization": None, "reason": "NOT_REPORTED_BY_ADAPTER"}),
        )
        for cls, body in values:
            item = cls.from_object(body)
            rendered = canonical_json_bytes(item.to_object())
            self.assertEqual(set(json.loads(rendered)), set(body))
            self.assertEqual(cls.from_object(json.loads(rendered)), item)
            with self.assertRaises(AttributeError):
                setattr(item, next(iter(body)), None)

    def test_every_value_object_rejects_missing_and_freeform_fields(self) -> None:
        values = (
            (AssistantCancelRequest, cancel_request()),
            (AssistantCancelObservation, {"outcome": "RESULT_WON", "signal_stage": "NONE", "stop_proven": True, "exit_code": None, "failure_class": None}),
            (AssistantTelemetryRequest, {"invocation_id": "invoke-one", "invocation_digest": DIGEST, "session_id": "session-one", "instance_id": "instance-one", "process_binding_id": "binding-one", "process_binding_digest": DIGEST}),
            (AssistantTelemetryObservation, {"outcome": "NOT_REPORTED", "input_tokens": None, "output_tokens": None, "cached_tokens": None, "latency_ms": None, "cost_minor": None, "currency": None, "memory_bytes": None, "utilization": None, "reason": "NOT_REPORTED_BY_ADAPTER"}),
        )
        for cls, body in values:
            missing = dict(body); missing.pop(next(iter(body)))
            with self.assertRaises(ConfigurationError):
                cls.from_object(missing)
            extra = dict(body); extra["freeform"] = "rejected"
            with self.assertRaises(ConfigurationError):
                cls.from_object(extra)
        for change in ({"invocation_id": "bad id"}, {"invocation_digest": "A" * 64}, {"process_binding_digest": "short"}):
            body = {"invocation_id": "invoke-one", "invocation_digest": DIGEST, "session_id": "session-one", "instance_id": "instance-one", "process_binding_id": "binding-one", "process_binding_digest": DIGEST}
            body.update(change)
            with self.assertRaises(ConfigurationError):
                AssistantTelemetryRequest.from_object(body)

    def test_cancel_request_exact_bounds_direct_validation_and_canonical_round_trip(self) -> None:
        for remaining in (1, 7000):
            item = AssistantCancelRequest.from_object(cancel_request(remaining_ms=remaining))
            self.assertEqual(AssistantCancelRequest.from_object(item.to_object()), item)
            canonical_json_bytes(item.to_object())
            with self.assertRaises(AttributeError):
                item.pid = 1  # type: ignore[misc]
        for invalid in (0, 7001, True):
            with self.assertRaises(ConfigurationError):
                AssistantCancelRequest.from_object(cancel_request(remaining_ms=invalid))
        for kind in ("OPERATOR", "TIMEOUT", "STDOUT_LIMIT", "STDERR_LIMIT", "CONTROLLER_ABORT"):
            self.assertEqual(AssistantCancelRequest.from_object(cancel_request(request_kind=kind)).request_kind, kind)
        for change in ({"process_present": 1}, {"pid": True}, {"process_group_id": 41}, {"boot_id": "123E4567-e89b-12d3-a456-426614174000"}, {"process_start_ticks": "01x"}, {"cancellation_policy_digest": DIGEST}):
            with self.assertRaises(ConfigurationError):
                AssistantCancelRequest.from_object(cancel_request(**change))
        with self.assertRaises(ConfigurationError):
            AssistantCancelRequest(**cancel_request(pid=0))  # type: ignore[arg-type]

    def test_cancel_observation_shapes_and_request_failure_binding(self) -> None:
        stop = AssistantCancelObservation.from_object({"outcome": "STOP_PROVEN", "signal_stage": "TERM", "stop_proven": True, "exit_code": -1, "failure_class": "CANCELLATION"})
        self.assertEqual(AssistantCancelObservation.from_object(stop.to_object()), stop)
        canonical_json_bytes(stop.to_object())
        stop.validate_for(AssistantCancelRequest.from_object(cancel_request()))
        AssistantCancelObservation.from_object({"outcome": "STOP_PROVEN", "signal_stage": "NONE", "stop_proven": True, "exit_code": None, "failure_class": "CANCELLATION"})
        AssistantCancelObservation.from_object({"outcome": "RESULT_WON", "signal_stage": "NONE", "stop_proven": True, "exit_code": None, "failure_class": None})
        AssistantCancelObservation.from_object({"outcome": "UNKNOWN", "signal_stage": "KILL", "stop_proven": False, "exit_code": None, "failure_class": "UNKNOWN_FAILURE"})
        with self.assertRaises(ConfigurationError):
            AssistantCancelObservation.from_object({"outcome": ["STOP_PROVEN"], "signal_stage": "NONE", "stop_proven": True, "exit_code": None, "failure_class": "CANCELLATION"})
        with self.assertRaises(ConfigurationError):
            AssistantCancelObservation.from_object({"outcome": "UNKNOWN", "signal_stage": "TERM", "stop_proven": 1, "exit_code": None, "failure_class": "UNKNOWN_FAILURE"})
        with self.assertRaises(ConfigurationError):
            AssistantCancelObservation.from_object({"outcome": "UNKNOWN", "signal_stage": "TERM", "stop_proven": True, "exit_code": 2_147_483_648, "failure_class": "UNKNOWN_FAILURE"})
        for kind, failure in (("TIMEOUT", "TIMEOUT"), ("STDOUT_LIMIT", "MALFORMED_RESULT"), ("STDERR_LIMIT", "MALFORMED_RESULT"), ("CONTROLLER_ABORT", "INTERNAL_CONTROLLER_FAILURE")):
            observation = AssistantCancelObservation("STOP_PROVEN", "TERM", True, None, failure)
            observation.validate_for(AssistantCancelRequest.from_object(cancel_request(request_kind=kind)))
        with self.assertRaises(ConfigurationError):
            stop.validate_for(AssistantCancelRequest.from_object(cancel_request(request_kind="TIMEOUT")))

    def test_telemetry_is_exact_null_representation(self) -> None:
        request = AssistantTelemetryRequest.from_object({"invocation_id": "invoke-one", "invocation_digest": DIGEST, "session_id": "session-one", "instance_id": "instance-one", "process_binding_id": "binding-one", "process_binding_digest": DIGEST})
        self.assertEqual(AssistantTelemetryRequest.from_object(request.to_object()), request)
        observation = {"outcome": "NOT_REPORTED", "input_tokens": None, "output_tokens": None, "cached_tokens": None, "latency_ms": None, "cost_minor": None, "currency": None, "memory_bytes": None, "utilization": None, "reason": "NOT_REPORTED_BY_ADAPTER"}
        parsed = AssistantTelemetryObservation.from_object(observation)
        self.assertEqual(AssistantTelemetryObservation.from_object(parsed.to_object()), parsed)
        self.assertEqual(parsed.to_object(), observation)
        for change in ({"input_tokens": 0}, {"currency": "USD"}, {"reason": "anything"}, {"source": "ADAPTER"}):
            invalid = dict(observation); invalid.update(change)
            with self.assertRaises(ConfigurationError):
                AssistantTelemetryObservation.from_object(invalid)
