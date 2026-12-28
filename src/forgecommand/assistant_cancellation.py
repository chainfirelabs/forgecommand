"""Durable, append-only assistant process/cancellation evidence (schema 28).

This module deliberately has no subprocess, signal, Controller, Fleet, or task
authority.  It validates and records only the immutable data later consumed by
the bounded process supervisor.
"""
from __future__ import annotations

import json
import re
import hashlib
from contextlib import nullcontext
from typing import Any, Mapping

from .adapter_contracts import AssistantAdapterProfile
from .adapter_ledger import AdapterEvidenceLedger, _aware, _digest, _id, _payload, _text
from .database import Database, utc_now
from .environment_contracts import canonical_json_bytes, payload_sha256
from .errors import ConfigurationError

_BOOT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TICKS = re.compile(r"^[0-9]{1,32}$")
_BINDING_FIELDS = {
    "schema_version", "process_binding_id", "invocation_id", "invocation_digest",
    "adapter_id", "adapter_digest", "started_event_id", "started_event_digest",
    "session_id", "instance_id", "pid", "boot_id", "process_start_ticks",
    "process_group_id", "executable_path", "executable_digest",
    "configuration_digest", "environment_names_digest", "limits_digest",
    "cancellation_policy_digest", "spawned_at",
}
_EVENT_FIELDS = {
    "schema_version", "event_id", "cancellation_id", "invocation_id",
    "invocation_digest", "process_present", "process_binding_id",
    "process_binding_digest", "event_type", "request_kind",
    "predecessor_event_id", "predecessor_event_digest", "pid", "boot_id",
    "process_start_ticks", "process_group_id", "cancellation_policy_digest",
    "signal_stage", "stop_proven", "exit_code", "assistant_terminal_event_id",
    "assistant_terminal_event_digest", "failure_class", "recorded_at",
}
_REQUESTS = {"OPERATOR", "TIMEOUT", "STDOUT_LIMIT", "STDERR_LIMIT", "CONTROLLER_ABORT"}
_TERMINALS = {"STOP_PROVEN", "RESULT_WON", "UNKNOWN"}
_FAILURE_MAP = {
    "OPERATOR": ("CANCELED", "CANCELLATION"),
    "TIMEOUT": ("FAILED", "TIMEOUT"),
    "STDOUT_LIMIT": ("FAILED", "MALFORMED_RESULT"),
    "STDERR_LIMIT": ("FAILED", "MALFORMED_RESULT"),
    "CONTROLLER_ABORT": ("FAILED", "INTERNAL_CONTROLLER_FAILURE"),
}
_CANCELLATION_POLICY = {
    "cleanup_reserve_ms": 7000,
    "drain_chunk_bytes": 8192,
    "kill_grace_ms": 3000,
    "stderr_bytes": 65536,
    "stdout_bytes": 65536,
    "term_grace_ms": 3000,
}
_ENVIRONMENT_NAMES = [
    "CODEX_HOME", "HOME", "HTTPS_PROXY", "HTTP_PROXY", "LANG", "LC_ALL",
    "NO_PROXY", "PATH", "SSL_CERT_DIR", "SSL_CERT_FILE",
]
CANCELLATION_POLICY_DIGEST = payload_sha256(_CANCELLATION_POLICY)
ENVIRONMENT_NAMES_DIGEST = hashlib.sha256(canonical_json_bytes(_ENVIRONMENT_NAMES)).hexdigest()


def _integer(value: Any, label: str, *, low: int | None = None, high: int | None = None, nullable: bool = False) -> int | None:
    if value is None and nullable:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or (low is not None and value < low) or (high is not None and value > high):
        raise ConfigurationError(f"assistant cancellation {label} is invalid")
    return value


def _nullable_id(value: Any, label: str) -> str | None:
    return None if value is None else _id(value, label)


def _nullable_text(value: Any, label: str) -> str | None:
    return None if value is None else _text(value, label)


def _assert_canonical(row: Mapping[str, Any], body: Mapping[str, Any], fields: set[str], label: str) -> None:
    try:
        rendered = canonical_json_bytes(dict(body)).decode("utf-8")
    except Exception as exc:
        raise ConfigurationError(f"schema-28 {label} canonical replay failed") from exc
    if (set(body) != fields or row["payload_json"] != rendered or row["payload_sha256"] != payload_sha256(dict(body))
            or any(row[name] != body[name] for name in fields if name != "schema_version")):
        raise ConfigurationError(f"schema-28 {label} canonical replay failed")


class AssistantCancellationLedger:
    """Append/replay API for the two schema-28 cancellation ledgers."""
    def __init__(self, database: Database):
        self.db = database

    @staticmethod
    def validate_binding(body: Mapping[str, Any]) -> dict[str, Any]:
        p = _payload(dict(body), _BINDING_FIELDS)
        if p["schema_version"] != "1.0":
            raise ConfigurationError("assistant process binding schema version is invalid")
        for name in ("process_binding_id", "invocation_id", "adapter_id", "started_event_id", "session_id", "instance_id"):
            _id(p[name], name)
        for name in ("invocation_digest", "adapter_digest", "started_event_digest", "executable_digest", "configuration_digest", "environment_names_digest", "limits_digest", "cancellation_policy_digest"):
            _digest(p[name], name)
        _integer(p["pid"], "pid", low=1, high=2_147_483_647)
        if not isinstance(p["boot_id"], str) or not _BOOT.fullmatch(p["boot_id"]):
            raise ConfigurationError("assistant process binding boot_id is invalid")
        if not isinstance(p["process_start_ticks"], str) or not _TICKS.fullmatch(p["process_start_ticks"]):
            raise ConfigurationError("assistant process binding process_start_ticks is invalid")
        if _integer(p["process_group_id"], "process_group_id", low=1, high=2_147_483_647) != p["pid"]:
            raise ConfigurationError("assistant process binding process_group_id is invalid")
        if not isinstance(p["executable_path"], str) or not p["executable_path"].startswith("/") or "\x00" in p["executable_path"] or len(p["executable_path"].encode()) > 4096:
            raise ConfigurationError("assistant process binding executable_path is invalid")
        _aware(p["spawned_at"], "spawned_at")
        return p

    @staticmethod
    def validate_event(body: Mapping[str, Any]) -> dict[str, Any]:
        p = _payload(dict(body), _EVENT_FIELDS)
        if p["schema_version"] != "1.0":
            raise ConfigurationError("assistant cancellation event schema version is invalid")
        for name in ("event_id", "cancellation_id", "invocation_id"):
            _id(p[name], name)
        for name in ("invocation_digest", "cancellation_policy_digest"):
            _digest(p[name], name)
        if p["cancellation_policy_digest"] != CANCELLATION_POLICY_DIGEST:
            raise ConfigurationError("assistant cancellation policy digest is invalid")
        for name in ("process_binding_id", "predecessor_event_id", "assistant_terminal_event_id"):
            _nullable_id(p[name], name)
        for name in ("process_binding_digest", "predecessor_event_digest", "assistant_terminal_event_digest"):
            _digest(p[name], name, nullable=True)
        if p["event_type"] not in {"CANCEL_REQUESTED", *_TERMINALS} or p["request_kind"] not in _REQUESTS:
            raise ConfigurationError("assistant cancellation event type is invalid")
        if p["process_present"] not in {0, 1}:
            raise ConfigurationError("assistant cancellation process presence is invalid")
        if (p["predecessor_event_id"] is None) != (p["predecessor_event_digest"] is None) or (p["assistant_terminal_event_id"] is None) != (p["assistant_terminal_event_digest"] is None):
            raise ConfigurationError("assistant cancellation paired identity is invalid")
        present = p["process_present"] == 1
        tuple_fields = ("process_binding_id", "process_binding_digest", "pid", "boot_id", "process_start_ticks", "process_group_id")
        if present:
            if any(p[name] is None for name in tuple_fields):
                raise ConfigurationError("assistant cancellation process tuple is incomplete")
            _integer(p["pid"], "pid", low=1, high=2_147_483_647)
            if not isinstance(p["boot_id"], str) or not _BOOT.fullmatch(p["boot_id"]):
                raise ConfigurationError("assistant cancellation boot_id is invalid")
            if not isinstance(p["process_start_ticks"], str) or not _TICKS.fullmatch(p["process_start_ticks"]):
                raise ConfigurationError("assistant cancellation process_start_ticks is invalid")
            if _integer(p["process_group_id"], "process_group_id", low=1, high=2_147_483_647) != p["pid"]:
                raise ConfigurationError("assistant cancellation process_group_id is invalid")
        elif any(p[name] is not None for name in tuple_fields):
            raise ConfigurationError("assistant cancellation absent process has a tuple")
        if p["signal_stage"] not in {None, "NONE", "TERM", "KILL"} or p["stop_proven"] not in {None, 0, 1}:
            raise ConfigurationError("assistant cancellation signal observation is invalid")
        _integer(p["exit_code"], "exit_code", nullable=True)
        _nullable_text(p["failure_class"], "failure_class")
        _aware(p["recorded_at"], "recorded_at")
        return p

    @staticmethod
    def _append(connection: Any, table: str, identity: str, value: str, body: Mapping[str, Any], columns: Mapping[str, Any]) -> str:
        digest = payload_sha256(dict(body)); rendered = canonical_json_bytes(dict(body)).decode("utf-8")
        old = connection.execute(f"SELECT * FROM {table} WHERE {identity}=?", (value,)).fetchone()
        if old is not None:
            # Audit metadata records the first successful append.  A repeated
            # immutable payload is a read-only replay even when a caller has a
            # different clock, actor, or explanatory reason.
            if old["payload_sha256"] != digest or old["payload_json"] != rendered:
                raise ConfigurationError("assistant cancellation immutable replay conflict")
            return digest
        if connection.execute(f"SELECT 1 FROM {table} WHERE payload_sha256=?", (digest,)).fetchone() is not None:
            raise ConfigurationError("assistant cancellation digest collision")
        names = [identity, "payload_sha256", "payload_json", *columns]
        connection.execute(f"INSERT INTO {table}({','.join(names)}) VALUES({','.join('?' for _ in names)})", (value, digest, rendered, *columns.values()))
        return digest

    @staticmethod
    def _replay_if_exact(connection: Any, table: str, identity: str, value: str, body: Mapping[str, Any]) -> str | None:
        digest = payload_sha256(dict(body))
        rendered = canonical_json_bytes(dict(body)).decode("utf-8")
        old = connection.execute(f"SELECT payload_sha256,payload_json FROM {table} WHERE {identity}=?", (value,)).fetchone()
        if old is None:
            return None
        if old["payload_sha256"] != digest or old["payload_json"] != rendered:
            raise ConfigurationError("assistant cancellation immutable replay conflict")
        return digest

    def append_process_binding(self, body: Mapping[str, Any], *, actor: str, reason: str, connection: Any | None = None) -> str:
        p = self.validate_binding(body)
        columns = {name: p[name] for name in _BINDING_FIELDS if name not in {"schema_version", "process_binding_id"}}
        columns.update(recorded_at=utc_now(), recorded_by=_id(actor, "actor"), reason=_text(reason, "reason"))
        with (nullcontext(connection) if connection is not None else self.db.transaction()) as current:
            replayed = self._replay_if_exact(current, "assistant_process_bindings", "process_binding_id", p["process_binding_id"], p)
            if replayed is not None:
                return replayed
            self._validate_binding_against_ledger(current, p)
            return self._append(current, "assistant_process_bindings", "process_binding_id", p["process_binding_id"], p, columns)

    @staticmethod
    def _validate_binding_against_ledger(connection: Any, p: Mapping[str, Any], *, allow_existing_cancellation: bool = False, allow_finalized_invocation: bool = False) -> None:
        intent = connection.execute("SELECT adapter_id,adapter_digest,session_id,instance_id,effective_limits_digest,harness_digest,configuration_digest FROM assistant_invocation_intents WHERE invocation_id=? AND payload_sha256=?", (p["invocation_id"], p["invocation_digest"])).fetchone()
        profile = connection.execute("SELECT payload_json,payload_sha256 FROM assistant_adapter_profiles WHERE adapter_id=? AND payload_sha256=?", (p["adapter_id"], p["adapter_digest"])).fetchone()
        started = connection.execute("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? AND event_id=? AND payload_sha256=?", (p["invocation_id"], p["started_event_id"], p["started_event_digest"])).fetchone()
        started_count = connection.execute("SELECT count(*) FROM assistant_invocation_events WHERE invocation_id=? AND event_type='STARTED'", (p["invocation_id"],)).fetchone()[0]
        terminal = connection.execute("SELECT 1 FROM assistant_invocation_events WHERE invocation_id=? AND event_type<>'STARTED'", (p["invocation_id"],)).fetchone()
        cancelled = connection.execute("SELECT 1 FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (p["invocation_id"],)).fetchone()
        if intent is None or profile is None or started is None or started["event_type"] != "STARTED" or started_count != 1 or (terminal is not None and not allow_finalized_invocation) or (cancelled is not None and not allow_existing_cancellation) or (intent["adapter_id"], intent["adapter_digest"], intent["session_id"], intent["instance_id"]) != (p["adapter_id"], p["adapter_digest"], p["session_id"], p["instance_id"]):
            raise ConfigurationError("assistant process binding durable identity is unavailable")
        try:
            profile_object = AssistantAdapterProfile.from_object({"schema_version": "1.0", "object_id": p["adapter_id"], "payload": json.loads(profile["payload_json"]), "payload_sha256": profile["payload_sha256"]})
        except Exception as exc:
            raise ConfigurationError("assistant process binding profile cannot replay") from exc
        profile_payload = profile_object.envelope.payload
        if (not profile_payload["capabilities"]["cancellation"]
                or p["executable_path"] != profile_payload["executable"]
                or p["executable_digest"] != profile_payload["harness_digest"]
                or p["configuration_digest"] != profile_payload["configuration_digest"]
                or p["limits_digest"] != payload_sha256({"limits": profile_object.to_object()["payload"]["limits"]})
                or p["executable_digest"] != intent["harness_digest"]
                or p["configuration_digest"] != intent["configuration_digest"]
                or p["limits_digest"] != intent["effective_limits_digest"]
                or p["environment_names_digest"] != ENVIRONMENT_NAMES_DIGEST
                or p["cancellation_policy_digest"] != CANCELLATION_POLICY_DIGEST):
            raise ConfigurationError("assistant process binding profile projection is invalid")

    def append_cancellation_event(self, body: Mapping[str, Any], *, actor: str, reason: str, connection: Any | None = None) -> str:
        p = self.validate_event(body)
        columns = {name: p[name] for name in _EVENT_FIELDS if name not in {"schema_version", "event_id"}}
        columns.update(recorded_by=_id(actor, "actor"), reason=_text(reason, "reason"))
        with (nullcontext(connection) if connection is not None else self.db.transaction()) as current:
            replayed = self._replay_if_exact(current, "assistant_cancellation_events", "event_id", p["event_id"], p)
            if replayed is not None:
                return replayed
            self._validate_event_against_ledger(current, p)
            return self._append(current, "assistant_cancellation_events", "event_id", p["event_id"], p, columns)

    @classmethod
    def _validate_event_against_ledger(cls, connection: Any, p: Mapping[str, Any], *, allow_finalized_invocation: bool = False) -> None:
        intent = connection.execute("SELECT 1 FROM assistant_invocation_intents WHERE invocation_id=? AND payload_sha256=?", (p["invocation_id"], p["invocation_digest"])).fetchone()
        if intent is None:
            raise ConfigurationError("assistant cancellation invocation identity is unavailable")
        binding = None
        if p["process_present"]:
            binding = connection.execute("SELECT * FROM assistant_process_bindings WHERE process_binding_id=? AND payload_sha256=?", (p["process_binding_id"], p["process_binding_digest"])).fetchone()
            if binding is None or any(binding[name] != p[name] for name in ("invocation_id", "pid", "boot_id", "process_start_ticks", "process_group_id", "cancellation_policy_digest")):
                raise ConfigurationError("assistant cancellation process binding projection is invalid")
        elif connection.execute("SELECT 1 FROM assistant_process_bindings WHERE invocation_id=?", (p["invocation_id"],)).fetchone() is not None:
            raise ConfigurationError("assistant cancellation absent process contradicts a durable binding")
        if p["event_type"] == "CANCEL_REQUESTED":
            if any(p[name] is not None for name in ("predecessor_event_id", "predecessor_event_digest", "signal_stage", "stop_proven", "exit_code", "assistant_terminal_event_id", "assistant_terminal_event_digest", "failure_class")):
                raise ConfigurationError("assistant cancellation root shape is invalid")
            if not p["process_present"] and p["request_kind"] not in {"OPERATOR", "CONTROLLER_ABORT"}:
                raise ConfigurationError("assistant cancellation pre-spawn request kind is invalid")
            started = connection.execute("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (p["invocation_id"],)).fetchall()
            if (not started or started[0]["event_type"] != "STARTED"
                    or len(started) > 2
                    or (len(started) == 2 and not allow_finalized_invocation)):
                raise ConfigurationError("assistant cancellation root requires the sole STARTED event")
            existing = connection.execute("SELECT event_id,payload_sha256 FROM assistant_cancellation_events WHERE invocation_id=?", (p["invocation_id"],)).fetchone()
            if existing is not None and tuple(existing) != (p["event_id"], payload_sha256(dict(p))):
                raise ConfigurationError("assistant cancellation root already exists")
            return
        root = connection.execute("SELECT * FROM assistant_cancellation_events WHERE cancellation_id=? AND event_type='CANCEL_REQUESTED'", (p["cancellation_id"],)).fetchone()
        if root is None or (p["predecessor_event_id"], p["predecessor_event_digest"]) != (root["event_id"], root["payload_sha256"]):
            raise ConfigurationError("assistant cancellation predecessor is invalid")
        exact = ("invocation_id", "invocation_digest", "process_present", "process_binding_id", "process_binding_digest", "pid", "boot_id", "process_start_ticks", "process_group_id", "request_kind", "cancellation_policy_digest")
        if any(p[name] != root[name] for name in exact):
            raise ConfigurationError("assistant cancellation terminal identity is inconsistent")
        terminal = connection.execute("SELECT event_type,failure_class FROM assistant_invocation_events WHERE invocation_id=? AND event_id=? AND payload_sha256=?", (p["invocation_id"], p["assistant_terminal_event_id"], p["assistant_terminal_event_digest"])).fetchone()
        # The FK remains deferred for atomic controller commits, but semantic
        # validation is terminal-first: never append cancellation evidence
        # against a terminal that is not already proven in this transaction.
        if terminal is None:
            raise ConfigurationError("assistant cancellation terminal evidence is unavailable")
        if p["event_type"] == "STOP_PROVEN":
            expected_type, expected_failure = _FAILURE_MAP[p["request_kind"]]
            if p["stop_proven"] != 1 or p["signal_stage"] not in {"NONE", "TERM", "KILL"} or terminal["event_type"] != expected_type or terminal["failure_class"] != expected_failure or p["failure_class"] != expected_failure:
                raise ConfigurationError("assistant cancellation stop evidence is invalid")
        elif p["event_type"] == "RESULT_WON":
            if p["stop_proven"] != 1 or p["signal_stage"] != "NONE" or p["failure_class"] is not None or terminal["event_type"] not in {"SUCCEEDED", "CLARIFICATION", "FAILED", "BLOCKED"}:
                raise ConfigurationError("assistant cancellation result-won evidence is invalid")
        else:
            if p["stop_proven"] not in {0, 1} or p["signal_stage"] not in {"NONE", "TERM", "KILL"} or p["failure_class"] != "UNKNOWN_FAILURE" or terminal["event_type"] != "UNKNOWN" or terminal["failure_class"] != "UNKNOWN_FAILURE":
                raise ConfigurationError("assistant cancellation unknown evidence is invalid")

    def replay(self) -> dict[str, int]:
        with self.db.transaction(immediate=False) as connection:
            Database._verify_assistant_cancellation_replay(connection)
            return {"assistant_process_bindings": int(connection.execute("SELECT count(*) FROM assistant_process_bindings").fetchone()[0]), "assistant_cancellation_events": int(connection.execute("SELECT count(*) FROM assistant_cancellation_events").fetchone()[0])}
