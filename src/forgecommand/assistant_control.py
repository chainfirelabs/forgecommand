"""Pure immutable values at the assistant cancellation boundary.

This module performs no ledger/process I/O, transport, or controller work.  It
validates only the bounded scalar shapes later steps replay against
controller-owned evidence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from .assistant_cancellation import CANCELLATION_POLICY_DIGEST
from .errors import ConfigurationError
from .failures import FailureClass


_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_BOOT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TICKS = re.compile(r"^[0-9]{1,32}$")
_REQUEST_KINDS = frozenset({"OPERATOR", "TIMEOUT", "STDOUT_LIMIT", "STDERR_LIMIT", "CONTROLLER_ABORT"})
_SIGNAL_STAGES = frozenset({"NONE", "TERM", "KILL"})
_STOP_FAILURES = frozenset({FailureClass.CANCELLATION.value, FailureClass.TIMEOUT.value, FailureClass.MALFORMED_RESULT.value, FailureClass.INTERNAL_CONTROLLER_FAILURE.value})
_FAILURE_FOR_KIND = {
    "OPERATOR": FailureClass.CANCELLATION.value,
    "TIMEOUT": FailureClass.TIMEOUT.value,
    "STDOUT_LIMIT": FailureClass.MALFORMED_RESULT.value,
    "STDERR_LIMIT": FailureClass.MALFORMED_RESULT.value,
    "CONTROLLER_ABORT": FailureClass.INTERNAL_CONTROLLER_FAILURE.value,
}


def _exact(value: Any, fields: frozenset[str], label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConfigurationError(f"{label} must be an object")
    missing, extra = fields - set(value), set(value) - fields
    if missing or extra:
        raise ConfigurationError(f"{label} fields are invalid")
    return value


def _id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ConfigurationError(f"{label} must be a stable identifier")
    return value


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ConfigurationError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _integer(value: Any, label: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ConfigurationError(f"{label} is outside the supported bound")
    return value


@dataclass(frozen=True)
class AssistantCancelRequest:
    schema_version: str
    cancellation_id: str
    invocation_id: str
    invocation_digest: str
    session_id: str
    instance_id: str
    process_binding_id: str
    process_binding_digest: str
    pid: int
    boot_id: str
    process_start_ticks: str
    process_group_id: int
    request_kind: str
    cancel_requested_event_id: str
    cancel_requested_event_digest: str
    cancellation_policy_digest: str
    remaining_ms: int

    def __post_init__(self) -> None:
        if self.schema_version != "1.0":
            raise ConfigurationError("AssistantCancelRequest schema_version is invalid")
        for name in ("cancellation_id", "invocation_id", "session_id", "instance_id", "process_binding_id", "cancel_requested_event_id"):
            _id(getattr(self, name), f"AssistantCancelRequest.{name}")
        for name in ("invocation_digest", "process_binding_digest", "cancel_requested_event_digest", "cancellation_policy_digest"):
            _digest(getattr(self, name), f"AssistantCancelRequest.{name}")
        self_pid = _integer(self.pid, "AssistantCancelRequest.pid", 1, 2_147_483_647)
        if not isinstance(self.boot_id, str) or not _BOOT_ID.fullmatch(self.boot_id):
            raise ConfigurationError("AssistantCancelRequest.boot_id is invalid")
        if not isinstance(self.process_start_ticks, str) or not _TICKS.fullmatch(self.process_start_ticks):
            raise ConfigurationError("AssistantCancelRequest.process_start_ticks is invalid")
        if _integer(self.process_group_id, "AssistantCancelRequest.process_group_id", 1, 2_147_483_647) != self_pid:
            raise ConfigurationError("AssistantCancelRequest.process_group_id must equal pid")
        if not isinstance(self.request_kind, str) or self.request_kind not in _REQUEST_KINDS:
            raise ConfigurationError("AssistantCancelRequest.request_kind is invalid")
        if self.cancellation_policy_digest != CANCELLATION_POLICY_DIGEST:
            raise ConfigurationError("AssistantCancelRequest.cancellation_policy_digest is invalid")
        _integer(self.remaining_ms, "AssistantCancelRequest.remaining_ms", 1, 7000)

    @classmethod
    def from_object(cls, value: Any) -> "AssistantCancelRequest":
        fields = frozenset(cls.__dataclass_fields__)
        return cls(**_exact(value, fields, "AssistantCancelRequest"))

    def to_object(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


@dataclass(frozen=True)
class AssistantCancelObservation:
    outcome: str
    signal_stage: str
    stop_proven: bool
    exit_code: int | None
    failure_class: str | None

    def __post_init__(self) -> None:
        if (not isinstance(self.outcome, str) or self.outcome not in {"STOP_PROVEN", "RESULT_WON", "UNKNOWN"}
                or not isinstance(self.signal_stage, str) or self.signal_stage not in _SIGNAL_STAGES
                or type(self.stop_proven) is not bool):
            raise ConfigurationError("AssistantCancelObservation shape is invalid")
        if self.exit_code is not None:
            _integer(self.exit_code, "AssistantCancelObservation.exit_code", -2_147_483_648, 2_147_483_647)
        if self.failure_class is not None and (not isinstance(self.failure_class, str) or self.failure_class not in _STOP_FAILURES | {FailureClass.UNKNOWN_FAILURE.value}):
            raise ConfigurationError("AssistantCancelObservation.failure_class is invalid")
        if self.outcome == "STOP_PROVEN":
            valid = self.stop_proven and self.failure_class in _STOP_FAILURES
        elif self.outcome == "RESULT_WON":
            valid = self.stop_proven and self.signal_stage == "NONE" and self.failure_class is None
        else:
            valid = self.failure_class == FailureClass.UNKNOWN_FAILURE.value
        if not valid:
            raise ConfigurationError("AssistantCancelObservation shape is invalid")

    @classmethod
    def from_object(cls, value: Any) -> "AssistantCancelObservation":
        return cls(**_exact(value, frozenset(cls.__dataclass_fields__), "AssistantCancelObservation"))

    def to_object(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}

    def validate_for(self, request: AssistantCancelRequest) -> None:
        if not isinstance(request, AssistantCancelRequest):
            raise ConfigurationError("AssistantCancelObservation request is invalid")
        if self.outcome == "STOP_PROVEN" and self.failure_class != _FAILURE_FOR_KIND[request.request_kind]:
            raise ConfigurationError("AssistantCancelObservation failure_class does not match request")


@dataclass(frozen=True)
class AssistantTelemetryRequest:
    invocation_id: str
    invocation_digest: str
    session_id: str
    instance_id: str
    process_binding_id: str
    process_binding_digest: str

    def __post_init__(self) -> None:
        for name in ("invocation_id", "session_id", "instance_id", "process_binding_id"):
            _id(getattr(self, name), f"AssistantTelemetryRequest.{name}")
        for name in ("invocation_digest", "process_binding_digest"):
            _digest(getattr(self, name), f"AssistantTelemetryRequest.{name}")

    @classmethod
    def from_object(cls, value: Any) -> "AssistantTelemetryRequest":
        return cls(**_exact(value, frozenset(cls.__dataclass_fields__), "AssistantTelemetryRequest"))

    def to_object(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


@dataclass(frozen=True)
class AssistantTelemetryObservation:
    outcome: str
    input_tokens: None
    output_tokens: None
    cached_tokens: None
    latency_ms: None
    cost_minor: None
    currency: None
    memory_bytes: None
    utilization: None
    reason: str

    def __post_init__(self) -> None:
        if self.outcome != "NOT_REPORTED" or self.reason != "NOT_REPORTED_BY_ADAPTER" or any(getattr(self, name) is not None for name in ("input_tokens", "output_tokens", "cached_tokens", "latency_ms", "cost_minor", "currency", "memory_bytes", "utilization")):
            raise ConfigurationError("AssistantTelemetryObservation must be exact null telemetry")

    @classmethod
    def from_object(cls, value: Any) -> "AssistantTelemetryObservation":
        return cls(**_exact(value, frozenset(cls.__dataclass_fields__), "AssistantTelemetryObservation"))

    def to_object(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}
