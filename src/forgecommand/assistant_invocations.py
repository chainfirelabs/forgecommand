"""Controller-owned durable assistant invocation foundation."""
from __future__ import annotations

import hashlib
import json
import threading
import uuid
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Callable, Mapping

from .adapter_contracts import AdapterRegistry, AssistantAdapterProfile
from .adapter_ledger import AdapterEvidenceLedger
from .database import utc_now
from .environment_contracts import canonical_json_bytes, payload_sha256
from .errors import ConfigurationError
from .failures import FailureClass

# A request carries controller-bounded evidence (a reviewer's diff preview is up to 12,000 bytes), so its strings may exceed the 4,096-character
# contract bound; the profile's input_bytes (and the contract byte bound) still limit the whole request.  Outputs keep the contract bounds.
REQUEST_MAX_TEXT = 16_384
REQUEST_MAX_ITEMS = 1_024
_TERMINAL = frozenset({"SUCCEEDED", "CLARIFICATION", "FAILED", "BLOCKED", "CANCELED", "UNKNOWN"})
_SAFE_FAILURES = frozenset(item.value for item in FailureClass)
_IDENTITY = frozenset({"invocation_id", "adapter_id", "adapter_digest", "invocation_kind", "role", "repository_id", "base_sha", "candidate_sha", "evidence_digest", "provider", "model", "build", "harness_digest", "configuration_digest", "credential_profile_id", "effective_limits_digest", "session_id", "instance_id", "request_digest", "response_schema_digest", "fallback_chain_digest", "fallback_from_invocation_id", "offline_policy", "idempotency_key"})
_LOCKS: dict[tuple[str, str], threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()
_PENDING: dict[tuple[str, str], Any] = {}
_PENDING_BY_OBJECT: dict[tuple[str, int], Any] = {}


def _invocation_lock(database_path: object, key: str) -> threading.RLock:
    with _LOCKS_GUARD:
        return _LOCKS.setdefault((str(database_path), key), threading.RLock())


def _freeze_json(value: Any) -> Any:
    if isinstance(value, dict): return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, list): return tuple(_freeze_json(item) for item in value)
    return value


def _plain_json(value: Any) -> Any:
    """Detach frozen canonical containers before a strict adapter boundary."""
    if isinstance(value, Mapping): return {key: _plain_json(item) for key, item in value.items()}
    if isinstance(value, tuple): return [_plain_json(item) for item in value]
    return value


@dataclass(frozen=True)
class AssistantInvocationObservation:
    outcome: str
    output: Mapping[str, Any] | None = None
    failure_class: str | None = None


@dataclass(frozen=True)
class PendingAssistantInvocation:
    """Detached, canonical success/clarification observation awaiting authority."""
    invocation_id: str
    event_type: str
    output: Mapping[str, Any]
    output_digest: str
    predecessor_event_id: str
    predecessor_event_digest: str
    replayed: bool = False


@dataclass(frozen=True)
class _OwnedPending:
    """Private process-local proof that a pending handle came from this runner."""
    token: object
    pending: PendingAssistantInvocation
    output: Mapping[str, Any]
    output_digest: str
    predecessor_event_id: str
    predecessor_event_digest: str
    lifecycle_owned: bool = False


@dataclass(frozen=True)
class AssistantInvocationResult:
    invocation_id: str
    event_type: str
    output_digest: str | None
    failure_class: str | None
    failure_digest: str | None
    replayed: bool


class AssistantInvocationRunner:
    """Persist-before-call runner; it owns no Controller/Fleet/task/routing state."""
    def __init__(self, ledger: AdapterEvidenceLedger, registry: AdapterRegistry | None = None, *, implementation: Callable[[Mapping[str, Any]], object] | object | None = None, clock: Callable[[], str] = utc_now, id_factory: Callable[[], str] | None = None, lifecycle: Any | None = None, profile_registry: AdapterRegistry | None = None) -> None:
        self.ledger, self.registry, self._implementation = ledger, registry, implementation
        # Kind rules for incoming profiles; None means the compiled-in built-ins.
        self.profile_registry = profile_registry
        self._clock, self._id_factory, self._lock = clock, (id_factory or (lambda: uuid.uuid4().hex)), threading.RLock()
        self._pending_owner = object()
        self._lifecycle = lifecycle
        if lifecycle is not None:
            # Importing here avoids a supervisor/invocation import cycle while
            # retaining a closed, exact implementation identity check.
            from .assistant_lifecycle import AssistantLifecycleController
            if not isinstance(lifecycle, AssistantLifecycleController):
                raise ConfigurationError("assistant lifecycle controller is invalid")
            if implementation is not lifecycle.supervisor:
                raise ConfigurationError("assistant lifecycle implementation is mismatched")
            lifecycle.attach_runner(ledger)

    def run(self, *, profile: AssistantAdapterProfile, intent: Mapping[str, Any], request: Mapping[str, Any], actor: str, reason: str, implementation: Callable[[Mapping[str, Any]], object] | object | None = None) -> PendingAssistantInvocation | AssistantInvocationResult:
        profile = AssistantAdapterProfile.from_object(profile.to_object(), self.profile_registry)
        supplied = dict(intent)
        snapshot, request_digest = self._canonical_request(profile, supplied, request)
        self._validate_intent(profile, supplied, request_digest)
        selected, unavailable = self._resolve(profile, implementation)
        if self._lifecycle is not None:
            if unavailable or selected is not self._lifecycle.supervisor or profile.to_object() != self._lifecycle.supervisor.profile.to_object():
                raise ConfigurationError("assistant lifecycle implementation is mismatched")
            return self._run_lifecycle(profile, supplied, snapshot, selected, actor, reason)
        with self._lock, _invocation_lock(self.ledger.db.path, str(supplied["idempotency_key"])):
            body, started, existing = self._durable_start(profile, supplied, actor=actor, reason=reason)
            if existing:
                self._assert_exact_identity(body, supplied)
                return self._replay_or_recover(body, actor=actor, reason=reason)
            if unavailable:
                return self._terminal(body["invocation_id"], started, "BLOCKED", None, "UNAVAILABLE_RUNTIME", actor, reason)
            try:
                event_type, output, failure = self._map_observation(self._observe(selected, snapshot))
                if event_type in {"SUCCEEDED", "CLARIFICATION"}:
                    canonical = self._canonical_output(profile, output)
                    if canonical is None:
                        return self._terminal(body["invocation_id"], started, "FAILED", None, "MALFORMED_RESULT", actor, reason)
                    output_bytes, detached = canonical
                    pending = PendingAssistantInvocation(body["invocation_id"], event_type, detached, hashlib.sha256(output_bytes).hexdigest(), started["event_id"], started["payload_sha256"])
                    token = object()
                    owned = _OwnedPending(token, pending, detached, pending.output_digest, pending.predecessor_event_id, pending.predecessor_event_digest)
                    with _LOCKS_GUARD:
                        _PENDING[(str(self.ledger.db.path), body["idempotency_key"])] = owned
                        _PENDING_BY_OBJECT[(str(self.ledger.db.path), id(pending))] = (token, owned)
                    return pending
            except Exception as exc:
                event_type, failure = self._map_exception(exc)
            return self._terminal(body["invocation_id"], started, event_type, None, failure, actor, reason)

    invoke = run

    def cancel(self, command: Any, *, actor: str, reason: str) -> Any:
        """Cancel is available only on the explicit lifecycle injection path."""
        if self._lifecycle is None:
            raise ConfigurationError("assistant lifecycle controller is unavailable")
        from .assistant_lifecycle import AssistantCancellationCommand
        item = command if isinstance(command, AssistantCancellationCommand) else AssistantCancellationCommand.from_object(command)
        return self._lifecycle.cancel(item, actor=actor, reason=reason)

    def telemetry(self, request: Any) -> Any:
        """Read the supervisor's exact null telemetry through owned evidence."""
        if self._lifecycle is None:
            raise ConfigurationError("assistant lifecycle controller is unavailable")
        from .assistant_control import AssistantTelemetryRequest
        item = request if isinstance(request, AssistantTelemetryRequest) else AssistantTelemetryRequest.from_object(request)
        return self._lifecycle.runner_telemetry(item, capability=self._lifecycle._runner_capability)

    def _run_lifecycle(self, profile: AssistantAdapterProfile, supplied: dict[str, Any], snapshot: Mapping[str, Any], selected: object, actor: str, reason: str) -> PendingAssistantInvocation | AssistantInvocationResult:
        """Lifecycle path: commit start, then never hold a DB lock over I/O."""
        lifecycle = self._lifecycle
        with _invocation_lock(self.ledger.db.path, str(supplied["invocation_id"])):
            body, started, existing = self._durable_start(profile, supplied, actor=actor, reason=reason)
            if existing:
                self._assert_exact_identity(body, supplied)
                if lifecycle.is_active(body["invocation_id"]):
                    raise ConfigurationError("assistant invocation is already in progress")
                # Preserve ordinary terminal and process-local pending replay
                # first.  A sole durable STARTED with no local owner is a
                # restart case, not permission for the generic UNKNOWN
                # shortcut: its exact sealed lifecycle owns the historical
                # binding, cancellation root, identity reads and capacity.
                with self.ledger.db.transaction(immediate=False) as connection:
                    rows = connection.execute(
                        "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id",
                        (body["invocation_id"],),
                    ).fetchall()
                if len(rows) == 2 and rows[-1]["event_type"] != "STARTED":
                    return self._replay_or_recover(body, actor=actor, reason=reason)
                with _LOCKS_GUARD:
                    local = _PENDING.get((str(self.ledger.db.path), str(body["idempotency_key"])))
                if isinstance(local, _OwnedPending):
                    return self._replay_or_recover(body, actor=actor, reason=reason)
                if len(rows) != 1 or rows[0]["event_type"] != "STARTED":
                    raise ConfigurationError("assistant invocation durable event chain is invalid")
                try:
                    lifecycle._reconcile_one(body["invocation_id"], actor=actor, reason=reason, remaining_ms=7000)
                except TimeoutError as exc:
                    raise ConfigurationError("assistant invocation restart reconciliation is incomplete") from exc
                # Reconciliation can legitimately consume its entire bounded
                # deadline before it has read the protected process identity.
                # In that case the durable STARTED authority must remain
                # intact: generic recovery would incorrectly append UNKNOWN
                # without the lifecycle's cancellation/identity evidence.
                with self.ledger.db.transaction(immediate=False) as connection:
                    reconciled_rows = connection.execute(
                        "SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id",
                        (body["invocation_id"],),
                    ).fetchall()
                if len(reconciled_rows) == 2 and reconciled_rows[-1]["event_type"] != "STARTED":
                    return self._replay_or_recover(body, actor=actor, reason=reason)
                if len(reconciled_rows) == 1 and reconciled_rows[0]["event_type"] == "STARTED":
                    raise ConfigurationError("assistant invocation restart reconciliation is incomplete")
                raise ConfigurationError("assistant invocation durable event chain is invalid")
            # The durable STARTED row and its in-memory launch authority become
            # visible under one invocation lock; cancellation cannot observe a
            # start with no phase record and then race a child into existence.
            context = lifecycle.new_context(body, started, actor=actor, reason=reason,
                                            capability=lifecycle._runner_capability)
            lifecycle._install_context(context, lifecycle._runner_capability)
        # The supervisor has its own strict typed-request boundary and expects
        # plain JSON containers.  The runner keeps its frozen snapshot for
        # generic callables, but crosses this adapter boundary with a detached
        # canonical plain object only.
        supervisor_request = _plain_json(snapshot)
        try:
            value = self._observe(selected, supervisor_request)
        finally:
            lifecycle.clear_context()
        # A pre-lease cancellation can commit while the supervisor is waiting
        # to acquire its lease.  Its durable terminal always wins; do not map
        # the supervisor's subsequent denied-launch observation into a fork.
        rows = self.ledger.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (body["invocation_id"],))
        if len(rows) == 2 and rows[-1]["event_type"] != "STARTED":
            replay = self._replay_or_recover(body, actor=actor, reason=reason)
            if isinstance(replay, AssistantInvocationResult): return replay
        event_type, output, failure = self._map_observation(value)
        if event_type in {"SUCCEEDED", "CLARIFICATION"}:
            lifecycle._record(context).complete_local = True
        if lifecycle.missing_cancel_observation(body["invocation_id"]):
            raise ConfigurationError("assistant cancellation observation is unavailable")
        durable = lifecycle.terminal_from_observation(body["invocation_id"], actor=actor, reason=reason)
        if isinstance(durable, AssistantInvocationResult):
            return durable
        if durable is None and event_type == "UNKNOWN":
            # A possibly-live unbound child is never treated as an ordinary
            # provider failure and permanently protects this controller.
            lifecycle._quarantined = True
        if event_type in {"SUCCEEDED", "CLARIFICATION"}:
            canonical = self._canonical_output(profile, output)
            if canonical is not None:
                output_bytes, detached = canonical
                pending = PendingAssistantInvocation(body["invocation_id"], event_type, detached, hashlib.sha256(output_bytes).hexdigest(), started["event_id"], started["payload_sha256"])
                token = self._pending_owner; owned = _OwnedPending(token, pending, detached, pending.output_digest, pending.predecessor_event_id, pending.predecessor_event_digest, True)
                with _LOCKS_GUARD:
                    _PENDING[(str(self.ledger.db.path), body["idempotency_key"])] = owned
                    _PENDING_BY_OBJECT[(str(self.ledger.db.path), id(pending))] = (token, owned)
                return pending
            event_type, failure = "FAILED", "MALFORMED_RESULT"
        return self._terminal(body["invocation_id"], started, event_type, None, failure, actor, reason)

    def finalize_success(self, pending: PendingAssistantInvocation, *, actor: str, reason: str, connection: Any | None = None) -> AssistantInvocationResult:
        return self._finalize(pending, "SUCCEEDED", actor=actor, reason=reason, connection=connection)

    def finalize_clarification(self, pending: PendingAssistantInvocation, *, actor: str, reason: str, connection: Any | None = None) -> AssistantInvocationResult:
        return self._finalize(pending, "CLARIFICATION", actor=actor, reason=reason, connection=connection)

    def finalize_failure(self, pending: PendingAssistantInvocation, *, failure_class: str, actor: str, reason: str, connection: Any | None = None) -> AssistantInvocationResult:
        if connection is None:
            with self.ledger.db.transaction() as owned_connection:
                if self._lifecycle is not None:
                    self._validate_pending_owner(pending, pending.event_type)
                    replay = self._lifecycle.pending_arbitration(pending.invocation_id, connection=owned_connection)
                    if replay is not None: return replay
                record = self._owned_pending(pending, pending.event_type, owned_connection)
                result = self._terminal(record.pending.invocation_id, {"event_id": record.predecessor_event_id, "payload_sha256": record.predecessor_event_digest}, "FAILED", None, failure_class, actor, reason, connection=owned_connection)
                if self._lifecycle is not None: self._lifecycle.finalize_result_won(result.invocation_id, actor=actor, reason=reason, connection=owned_connection)
                return result
        if self._lifecycle is not None:
            self._validate_pending_owner(pending, pending.event_type)
            replay = self._lifecycle.pending_arbitration(pending.invocation_id, connection=connection)
            if replay is not None: return replay
        record = self._owned_pending(pending, pending.event_type, connection)
        result = self._terminal(record.pending.invocation_id, {"event_id": record.predecessor_event_id, "payload_sha256": record.predecessor_event_digest}, "FAILED", None, failure_class, actor, reason, connection=connection)
        if self._lifecycle is not None: self._lifecycle.finalize_result_won(result.invocation_id, actor=actor, reason=reason, connection=connection)
        return result

    def _finalize(self, pending: PendingAssistantInvocation, expected: str, *, actor: str, reason: str, connection: Any | None) -> AssistantInvocationResult:
        if connection is None:
            with self.ledger.db.transaction() as owned_connection:
                if self._lifecycle is not None:
                    self._validate_pending_owner(pending, expected)
                    replay = self._lifecycle.pending_arbitration(pending.invocation_id, connection=owned_connection)
                    if replay is not None: return replay
                record = self._owned_pending(pending, expected, owned_connection)
                result = self._terminal(record.pending.invocation_id, {"event_id": record.predecessor_event_id, "payload_sha256": record.predecessor_event_digest}, expected, record.output, None, actor, reason, connection=owned_connection, output_digest=record.output_digest)
                if self._lifecycle is not None: self._lifecycle.finalize_result_won(result.invocation_id, actor=actor, reason=reason, connection=owned_connection)
                return result
        if self._lifecycle is not None:
            self._validate_pending_owner(pending, expected)
            replay = self._lifecycle.pending_arbitration(pending.invocation_id, connection=connection)
            if replay is not None: return replay
        record = self._owned_pending(pending, expected, connection)
        result = self._terminal(record.pending.invocation_id, {"event_id": record.predecessor_event_id, "payload_sha256": record.predecessor_event_digest}, expected, record.output, None, actor, reason, connection=connection, output_digest=record.output_digest)
        if self._lifecycle is not None: self._lifecycle.finalize_result_won(result.invocation_id, actor=actor, reason=reason, connection=connection)
        return result

    def _validate_pending_owner(self, pending: object, expected: str) -> _OwnedPending:
        if not isinstance(pending, PendingAssistantInvocation):
            raise ConfigurationError("assistant invocation pending observation is not owned")
        with _LOCKS_GUARD:
            owned = _PENDING_BY_OBJECT.get((str(self.ledger.db.path), id(pending)))
        if not isinstance(owned, tuple) or len(owned) != 2:
            raise ConfigurationError("assistant invocation pending observation is not owned")
        token, record = owned
        if not isinstance(record, _OwnedPending) or record.token is not token or record.pending is not pending:
            raise ConfigurationError("assistant invocation pending observation is not owned")
        if record.lifecycle_owned and token is not self._pending_owner:
            raise ConfigurationError("assistant invocation pending observation is not owned")
        if (pending.event_type != expected or pending.output is not record.output or pending.output_digest != record.output_digest
                or pending.predecessor_event_id != record.predecessor_event_id
                or pending.predecessor_event_digest != record.predecessor_event_digest):
            raise ConfigurationError("assistant invocation pending observation was modified")
        return record

    def _owned_pending(self, pending: object, expected: str, connection: Any) -> _OwnedPending:
        record = self._validate_pending_owner(pending, expected)
        rows = connection.execute("SELECT event_id,payload_sha256,event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (pending.invocation_id,)).fetchall()
        if len(rows) != 1 or tuple(rows[0]) != (record.predecessor_event_id, record.predecessor_event_digest, "STARTED"):
            raise ConfigurationError("assistant invocation pending predecessor is not durable")
        return record

    def _durable_start(self, profile: AssistantAdapterProfile, supplied: Mapping[str, Any], *, actor: str, reason: str) -> tuple[dict[str, Any], dict[str, Any], bool]:
        with self.ledger.db.transaction() as connection:
            old = connection.execute("SELECT payload_json FROM assistant_invocation_intents WHERE idempotency_key=? OR invocation_id=?", (supplied["idempotency_key"], supplied["invocation_id"])).fetchone()
            if old is not None:
                return json.loads(old["payload_json"]), {}, True
            self.ledger._validate_assistant_binding(connection, profile)
            saved = connection.execute("SELECT payload_json FROM assistant_adapter_profiles WHERE adapter_id=? AND payload_sha256=?", (profile.envelope.object_id, profile.digest)).fetchone()
            if saved is None:
                self.ledger.append_assistant_profile(profile, actor=actor, reason=reason, connection=connection)
            elif saved["payload_json"] != canonical_json_bytes(profile.to_object()["payload"]).decode("utf-8"):
                raise ConfigurationError("assistant invocation durable profile is not canonical")
            body = dict(supplied, recorded_at=self._clock(), actor=actor, reason=reason)
            self.ledger.append_invocation_intent(body, actor=actor, reason=reason, connection=connection)
            started = self._event(body["invocation_id"], "STARTED", None, None, None, None)
            started["payload_sha256"] = self.ledger.append_invocation_event(started, actor=actor, reason=reason, connection=connection)
            return body, started, False

    def _resolve(self, profile: AssistantAdapterProfile, override: object | None) -> tuple[object | None, bool]:
        selected = override or self._implementation
        if self.registry is not None:
            try:
                compiled = self.registry.compiled_assistant_implementation(profile)
            except ConfigurationError:
                return None, True
            if not callable(getattr(compiled, "complete", None)) and not callable(compiled):
                return None, True
            if selected is None:
                selected = compiled
        if selected is None or (not callable(getattr(selected, "complete", None)) and not callable(selected)):
            return None, True
        return selected, False

    def _canonical_request(self, profile: AssistantAdapterProfile, intent: Mapping[str, Any], request: Mapping[str, Any]) -> tuple[Mapping[str, Any], str]:
        if not isinstance(request, Mapping):
            raise ConfigurationError("assistant invocation request must be a canonical object")
        try:
            rendered = canonical_json_bytes(dict(request), max_text=REQUEST_MAX_TEXT, max_items=REQUEST_MAX_ITEMS); detached = _freeze_json(json.loads(rendered))
        except (ConfigurationError, TypeError, ValueError):
            raise ConfigurationError("assistant invocation request must be canonical JSON") from None
        digest = hashlib.sha256(rendered).hexdigest()
        if len(rendered) > profile.envelope.payload["limits"]["input_bytes"]:
            raise ConfigurationError("assistant invocation request exceeds profile input_bytes")
        if intent.get("request_digest") != digest:
            raise ConfigurationError("assistant invocation request digest is mismatched")
        return detached, digest

    @staticmethod
    def _canonical_output(profile: AssistantAdapterProfile, output: Mapping[str, Any] | None) -> tuple[bytes, Mapping[str, Any]] | None:
        if not isinstance(output, Mapping): return None
        try:
            rendered = canonical_json_bytes(dict(output)); detached = _freeze_json(json.loads(rendered))
        except (ConfigurationError, TypeError, ValueError):
            return None
        return None if len(rendered) > profile.envelope.payload["limits"]["output_bytes"] else (rendered, detached)

    def _validate_intent(self, profile: AssistantAdapterProfile, intent: dict[str, Any], request_digest: str) -> None:
        if set(intent) != _IDENTITY: raise ConfigurationError("assistant invocation identity is incomplete")
        if intent["request_digest"] != request_digest: raise ConfigurationError("assistant invocation request digest is mismatched")
        p = profile.envelope.payload
        if (intent["adapter_id"], intent["adapter_digest"]) != (profile.envelope.object_id, profile.digest) or any(intent[key] != p[key] for key in ("provider", "model", "build", "harness_digest", "configuration_digest", "credential_profile_id")): raise ConfigurationError("assistant invocation profile identity is mismatched")
        if intent["effective_limits_digest"] != payload_sha256({"limits": dict(profile.to_object()["payload"]["limits"])}): raise ConfigurationError("assistant invocation effective limits are mismatched")

    @staticmethod
    def _assert_exact_identity(existing: Mapping[str, Any], requested: Mapping[str, Any]) -> None:
        if any(existing.get(key) != requested.get(key) for key in _IDENTITY): raise ConfigurationError("assistant invocation conflicts with immutable identity")

    def _replay_or_recover(self, intent: Mapping[str, Any], *, actor: str, reason: str) -> PendingAssistantInvocation | AssistantInvocationResult:
        invocation_id = str(intent["invocation_id"])
        with self.ledger.db.transaction(immediate=False) as connection:
            rows = connection.execute("SELECT event_id,payload_sha256,event_type,output_digest,failure_class,failure_digest FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (invocation_id,)).fetchall()
        if len(rows) == 2 and rows[-1]["event_type"] in _TERMINAL:
            row = rows[-1]; return AssistantInvocationResult(invocation_id, row["event_type"], row["output_digest"], row["failure_class"], row["failure_digest"], True)
        if len(rows) != 1 or rows[0]["event_type"] != "STARTED": raise ConfigurationError("assistant invocation durable event chain is invalid")
        with _LOCKS_GUARD:
            record = _PENDING.get((str(self.ledger.db.path), str(intent["idempotency_key"])))
        if isinstance(record, _OwnedPending):
            # A retry before controller finalization must receive a handle the
            # finalizer recognizes.  Register a replay-marked alias against
            # the same private token and observed snapshot; never synthesize
            # one from caller-provided fields.
            replay = replace(record.pending, replayed=True)
            replay_record = _OwnedPending(record.token, replay, record.output, record.output_digest,
                                          record.predecessor_event_id, record.predecessor_event_digest,
                                          record.lifecycle_owned)
            with _LOCKS_GUARD:
                _PENDING_BY_OBJECT[(str(self.ledger.db.path), id(replay))] = (record.token, replay_record)
            return replay
        result = self._terminal(invocation_id, dict(rows[0]), "UNKNOWN", None, "UNKNOWN_FAILURE", actor, reason)
        return AssistantInvocationResult(result.invocation_id, result.event_type, result.output_digest, result.failure_class, result.failure_digest, True)

    def _terminal(self, invocation_id: str, predecessor: Mapping[str, Any], event_type: str, output: Mapping[str, Any] | None, failure: str | None, actor: str, reason: str, *, connection: Any | None = None, output_digest: str | None = None) -> AssistantInvocationResult:
        if event_type in {"SUCCEEDED", "CLARIFICATION"}:
            if output_digest is None: raise ConfigurationError("assistant invocation terminal output digest is unavailable")
            failure_class = failure_digest = None
        else:
            failure_class = failure if failure in _SAFE_FAILURES else "UNKNOWN_FAILURE"; output_digest = None
            failure_digest = hashlib.sha256(canonical_json_bytes({"failure_class": failure_class})).hexdigest()
        event = self._event(invocation_id, event_type, predecessor["event_id"], predecessor["payload_sha256"], output_digest, failure_class, failure_digest)
        if connection is None:
            with self.ledger.db.transaction() as owned: self._append_terminal_and_usage(event, invocation_id, actor, reason, owned)
        else: self._append_terminal_and_usage(event, invocation_id, actor, reason, connection)
        return AssistantInvocationResult(invocation_id, event_type, output_digest, failure_class, failure_digest, False)

    def _append_terminal_and_usage(self, event: dict[str, Any], invocation_id: str, actor: str, reason: str, connection: Any) -> None:
        self.ledger.append_invocation_event(event, actor=actor, reason=reason, connection=connection)
        usage = {"observation_id": self._new_id("usage"), "invocation_id": invocation_id, "runner_id": None, "source": "CONTROLLER_OBSERVED", "observed_at": self._clock(), "input_tokens": None, "output_tokens": None, "cached_tokens": None, "latency_ms": None, "cost_minor": None, "currency": None, "memory_bytes": None, "utilization": None, "reason": "NOT_REPORTED_BY_ADAPTER"}
        self.ledger.append_usage(usage, actor=actor, connection=connection)

    def _event(self, invocation_id: str, event_type: str, predecessor_id: str | None, predecessor_digest: str | None, output_digest: str | None, failure_class: str | None, failure_digest: str | None = None) -> dict[str, Any]:
        return {"event_id": self._new_id("event"), "invocation_id": invocation_id, "event_type": event_type, "predecessor_event_id": predecessor_id, "predecessor_event_digest": predecessor_digest, "output_digest": output_digest, "failure_class": failure_class, "failure_digest": failure_digest, "recorded_at": self._clock()}

    def _new_id(self, prefix: str) -> str:
        value = str(self._id_factory()); return value if value.startswith(prefix + "-") else f"{prefix}-{value}"

    @staticmethod
    def _observe(implementation: object, request: Mapping[str, Any]) -> object:
        complete = getattr(implementation, "complete", None)
        return complete(request) if callable(complete) else implementation(request)  # type: ignore[operator]

    @staticmethod
    def _map_observation(value: object) -> tuple[str, Mapping[str, Any] | None, str | None]:
        if isinstance(value, AssistantInvocationObservation): outcome, output, failure = value.outcome, value.output, value.failure_class
        elif isinstance(value, Mapping): outcome, output, failure = value.get("outcome"), value.get("output"), value.get("failure_class")
        else: outcome, output, failure = getattr(value, "outcome", None), getattr(value, "output", None), getattr(value, "failure_class", None)
        if outcome in {"SUCCEEDED", "COMPLETED"}: return "SUCCEEDED", output if isinstance(output, Mapping) else None, None
        if outcome == "CLARIFICATION": return "CLARIFICATION", output if isinstance(output, Mapping) else None, None
        if outcome == "CANCELED": return "CANCELED", None, "CANCELLATION"
        if outcome in {"BLOCKED", "UNKNOWN"}: return str(outcome), None, str(failure or "UNKNOWN_FAILURE")
        if outcome in {"FAILED", "MALFORMED", "MISSING", "NO_CHANGE"}: return "FAILED", None, str(failure or "MALFORMED_RESULT")
        return "UNKNOWN", None, "UNKNOWN_FAILURE"

    @staticmethod
    def _map_exception(exc: BaseException) -> tuple[str, str]:
        candidate = getattr(exc, "failure_class", None); value = candidate.value if isinstance(candidate, FailureClass) else str(candidate or "UNKNOWN_FAILURE")
        return ("CANCELED", value) if value == "CANCELLATION" else ("FAILED", value if value in _SAFE_FAILURES else "UNKNOWN_FAILURE")
