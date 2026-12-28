"""Controller-owned lifecycle authority for the isolated Codex supervisor.

This module deliberately has no routing or provider construction.  A caller
must explicitly seal one controller/supervisor pair through ``create``.
"""
from __future__ import annotations

import re
import hashlib
import os
import signal
import sqlite3
import threading
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .assistant_cancellation import CANCELLATION_POLICY_DIGEST, ENVIRONMENT_NAMES_DIGEST, AssistantCancellationLedger
from .assistant_absence_clearance import ABSENCE_CLEARANCE_POLICY_DIGEST, AssistantAbsenceClearanceLedger
from .assistant_terminal_absence_clearance import (
    TERMINAL_ABSENCE_CLEARANCE_POLICY_DIGEST,
    AssistantTerminalAbsenceClearanceLedger,
)
from .adapter_ledger import AdapterEvidenceLedger
from .assistant_control import AssistantCancelObservation, AssistantCancelRequest, AssistantTelemetryRequest
from .assistant_process_supervisor import (
    BoundProcessProof, CodexEnvironmentReviewProcessSupervisor, CodexEnvironmentReviewV2ProcessSupervisor,
    CodexPlannerProcessSupervisor, LaunchPermit, SpawnEvidence, ToolPlannerProcessSupervisor,
)
from .database import utc_now
from .errors import ConfigurationError
from .environment_contracts import canonical_json_bytes, payload_sha256

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


def _exact(value: Any, names: tuple[str, ...], label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != set(names):
        raise ConfigurationError(f"{label} fields are invalid")
    return dict(value)


@dataclass(frozen=True)
class AssistantCancellationCommand:
    schema_version: str
    cancellation_id: str
    cancel_requested_event_id: str
    invocation_id: str
    invocation_digest: str
    session_id: str
    instance_id: str
    request_kind: str
    remaining_ms: int

    def __post_init__(self) -> None:
        if self.schema_version != "1.0" or self.request_kind not in {"OPERATOR", "TIMEOUT"}:
            raise ConfigurationError("assistant cancellation command is invalid")
        for name in ("cancellation_id", "cancel_requested_event_id", "invocation_id", "session_id", "instance_id"):
            if not isinstance(getattr(self, name), str) or not _ID.fullmatch(getattr(self, name)):
                raise ConfigurationError("assistant cancellation command is invalid")
        if not isinstance(self.invocation_digest, str) or not _DIGEST.fullmatch(self.invocation_digest):
            raise ConfigurationError("assistant cancellation command is invalid")
        if isinstance(self.remaining_ms, bool) or not isinstance(self.remaining_ms, int) or not 1 <= self.remaining_ms <= 7000:
            raise ConfigurationError("assistant cancellation command is invalid")

    @classmethod
    def from_object(cls, value: Any) -> "AssistantCancellationCommand":
        return cls(**_exact(value, tuple(cls.__dataclass_fields__), "AssistantCancellationCommand"))

    def to_object(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


@dataclass(frozen=True)
class AssistantLifecycleCancelResult:
    invocation_id: str
    cancellation_id: str
    state: str
    result: Any | None
    replayed: bool

    def __post_init__(self) -> None:
        if not isinstance(self.invocation_id, str) or not _ID.fullmatch(self.invocation_id) or not isinstance(self.cancellation_id, str) or not _ID.fullmatch(self.cancellation_id):
            raise ConfigurationError("assistant lifecycle cancel result is invalid")
        if self.state not in {"TERMINAL", "RESULT_PENDING", "IN_PROGRESS"} or type(self.replayed) is not bool:
            raise ConfigurationError("assistant lifecycle cancel result is invalid")
        if (self.state == "TERMINAL") != (self.result is not None):
            raise ConfigurationError("assistant lifecycle cancel result is invalid")


@dataclass(frozen=True)
class RestartProcessIdentity:
    pid: int; boot_id: str; process_start_ticks: str; process_group_id: int
    executable_path: str; executable_digest: str


@dataclass(frozen=True)
class RestartIdentityRead:
    state: str
    identity: RestartProcessIdentity | None = None
    def __post_init__(self) -> None:
        if self.state not in {"MATCH", "ABSENT", "MISMATCH", "UNREADABLE"} or ((self.state == "MATCH") != isinstance(self.identity, RestartProcessIdentity)):
            raise ConfigurationError("assistant restart identity read is invalid")


def read_restart_process_identity(expected: RestartProcessIdentity) -> RestartIdentityRead:
    """Read the minimal Linux restart identity without adopting or signaling.

    A missing PID directory is the sole ABSENT proof.  Every partial procfs
    observation remains unreadable so restart recovery cannot mistake a PID
    race for permission to signal a different process.
    """
    try:
        pid = expected.pid
        proc = f"/proc/{pid}"
        try:
            os.stat(proc)
        except FileNotFoundError:
            return RestartIdentityRead("ABSENT")
        def sample() -> RestartProcessIdentity | None:
            # Authenticate the complete identity twice.  PID reuse or a
            # procfs race between stat, exe, start ticks, group lookup, or
            # hashing is uncertainty, never authorization to signal.
            os.stat(proc)
            exe = os.path.realpath(f"{proc}/exe")
            if exe.endswith(" (deleted)"):
                return None
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as source:
                boot = source.read().strip()
            with open(f"{proc}/stat", encoding="ascii") as source:
                _head, tail = source.read().rsplit(") ", 1)
            ticks = tail.split()[19]
            pgid = os.getpgid(pid)
            digest = hashlib.sha256()
            with open(f"{proc}/exe", "rb") as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
            return RestartProcessIdentity(pid, boot, ticks, pgid, exe, digest.hexdigest())

        first = sample()
        if first is None:
            return RestartIdentityRead("MISMATCH")
        second = sample()
        if second is None:
            return RestartIdentityRead("MISMATCH")
        if first != second:
            return RestartIdentityRead("UNREADABLE")
        if second.process_group_id != pid:
            return RestartIdentityRead("MISMATCH")
        return RestartIdentityRead("MATCH", second) if second == expected else RestartIdentityRead("MISMATCH")
    except (OSError, ValueError, IndexError, UnicodeError):
        return RestartIdentityRead("UNREADABLE")


def reconcile_terminal_unknown_absence(
    database: Any,
    invocation_id: str,
    *,
    clearance_id: str,
    actor: str,
    reason: str,
    identity_reader: Callable[[RestartProcessIdentity], RestartIdentityRead] = read_restart_process_identity,
) -> bool:
    """Append a durable clearance for one already-terminal UNKNOWN.

    This path never adopts, signals, launches, or relabels the invocation.  It
    reads the exact schema-28 binding and appends schema-29 evidence only when
    the injected production identity reader returns a fresh ABSENT proof.
    """
    if not isinstance(invocation_id, str) or not _ID.fullmatch(invocation_id):
        raise ConfigurationError("assistant absence reconciliation invocation is invalid")
    if not isinstance(clearance_id, str) or not _ID.fullmatch(clearance_id):
        raise ConfigurationError("assistant absence reconciliation clearance is invalid")
    ledger = AssistantAbsenceClearanceLedger(database)
    with database.transaction() as connection:
        existing = connection.execute(
            "SELECT clearance_id FROM assistant_absence_clearances WHERE invocation_id=?",
            (invocation_id,),
        ).fetchone()
        if existing is not None:
            if existing["clearance_id"] != clearance_id:
                raise ConfigurationError("assistant absence reconciliation identity conflicts")
            return True
        rows = connection.execute("""SELECT i.payload_sha256 AS invocation_digest,
                b.*, c.cancellation_id, c.event_id AS cancellation_event_id,
                c.payload_sha256 AS cancellation_event_digest,
                c.assistant_terminal_event_id, c.assistant_terminal_event_digest
            FROM assistant_invocation_intents i
            JOIN assistant_process_bindings b ON b.invocation_id=i.invocation_id
            JOIN assistant_cancellation_events c ON c.invocation_id=i.invocation_id
            JOIN assistant_invocation_events t ON t.invocation_id=i.invocation_id
                AND t.event_id=c.assistant_terminal_event_id
                AND t.payload_sha256=c.assistant_terminal_event_digest
            WHERE i.invocation_id=? AND c.event_type='UNKNOWN' AND c.stop_proven=0
                AND t.event_type='UNKNOWN' AND t.failure_class='UNKNOWN_FAILURE'""",
            (invocation_id,),
        ).fetchall()
        if len(rows) != 1:
            raise ConfigurationError("assistant absence reconciliation authority is unavailable")
        row = rows[0]
        identity = RestartProcessIdentity(
            row["pid"], row["boot_id"], row["process_start_ticks"],
            row["process_group_id"], row["executable_path"], row["executable_digest"],
        )
        try:
            observed = identity_reader(identity)
        except Exception:
            return False
        if not isinstance(observed, RestartIdentityRead) or observed.state != "ABSENT":
            return False
        observed_at = utc_now()
        body = {
            "schema_version": "1.0", "clearance_id": clearance_id,
            "invocation_id": invocation_id, "invocation_digest": row["invocation_digest"],
            "process_binding_id": row["process_binding_id"],
            "process_binding_digest": row["payload_sha256"],
            "cancellation_id": row["cancellation_id"],
            "cancellation_event_id": row["cancellation_event_id"],
            "cancellation_event_digest": row["cancellation_event_digest"],
            "assistant_terminal_event_id": row["assistant_terminal_event_id"],
            "assistant_terminal_event_digest": row["assistant_terminal_event_digest"],
            "pid": row["pid"], "boot_id": row["boot_id"],
            "process_start_ticks": row["process_start_ticks"],
            "process_group_id": row["process_group_id"],
            "executable_path": row["executable_path"],
            "executable_digest": row["executable_digest"],
            "observation_state": "ABSENT",
            "observation_policy_digest": ABSENCE_CLEARANCE_POLICY_DIGEST,
            "observed_at": observed_at,
        }
        ledger.append(body, actor=actor, reason=reason, connection=connection)
        return True


def reconcile_terminal_process_absence(
    database: Any,
    invocation_id: str,
    *,
    clearance_id: str,
    actor: str,
    reason: str,
    identity_reader: Callable[[RestartProcessIdentity], RestartIdentityRead] = read_restart_process_identity,
) -> bool:
    """Append absence evidence for one already-terminal bound process.

    This never changes the terminal outcome and never adopts, signals, or
    launches a process. It exists so a failed qualification cannot retain the
    global native slot forever after a fresh exact identity read proves that
    its former child is absent.
    """
    if not isinstance(invocation_id, str) or not _ID.fullmatch(invocation_id):
        raise ConfigurationError("assistant terminal absence reconciliation invocation is invalid")
    if not isinstance(clearance_id, str) or not _ID.fullmatch(clearance_id):
        raise ConfigurationError("assistant terminal absence reconciliation clearance is invalid")
    ledger = AssistantTerminalAbsenceClearanceLedger(database)
    with database.transaction() as connection:
        existing = connection.execute(
            "SELECT clearance_id FROM assistant_terminal_absence_clearances WHERE invocation_id=?",
            (invocation_id,),
        ).fetchone()
        if existing is not None:
            if existing["clearance_id"] != clearance_id:
                raise ConfigurationError("assistant terminal absence reconciliation identity conflicts")
            return True
        rows = connection.execute("""SELECT i.payload_sha256 AS invocation_digest,
                b.*, t.event_id AS assistant_terminal_event_id,
                t.payload_sha256 AS assistant_terminal_event_digest
            FROM assistant_invocation_intents i
            JOIN assistant_process_bindings b ON b.invocation_id=i.invocation_id
            JOIN assistant_invocation_events t ON t.invocation_id=i.invocation_id
            WHERE i.invocation_id=? AND t.event_type IN ('SUCCEEDED','CLARIFICATION','FAILED','CANCELED')""",
            (invocation_id,),
        ).fetchall()
        if len(rows) != 1:
            raise ConfigurationError("assistant terminal absence reconciliation authority is unavailable")
        row = rows[0]
        identity = RestartProcessIdentity(
            row["pid"], row["boot_id"], row["process_start_ticks"],
            row["process_group_id"], row["executable_path"], row["executable_digest"],
        )
        try: observed = identity_reader(identity)
        except Exception: return False
        if not isinstance(observed, RestartIdentityRead) or observed.state != "ABSENT":
            return False
        body = {
            "schema_version": "1.0", "clearance_id": clearance_id,
            "invocation_id": invocation_id, "invocation_digest": row["invocation_digest"],
            "process_binding_id": row["process_binding_id"],
            "process_binding_digest": row["payload_sha256"],
            "assistant_terminal_event_id": row["assistant_terminal_event_id"],
            "assistant_terminal_event_digest": row["assistant_terminal_event_digest"],
            "pid": row["pid"], "boot_id": row["boot_id"],
            "process_start_ticks": row["process_start_ticks"],
            "process_group_id": row["process_group_id"],
            "executable_path": row["executable_path"],
            "executable_digest": row["executable_digest"],
            "observation_state": "ABSENT",
            "observation_policy_digest": TERMINAL_ABSENCE_CLEARANCE_POLICY_DIGEST,
            "observed_at": utc_now(),
        }
        ledger.append(body, actor=actor, reason=reason, connection=connection)
        return True


@dataclass(frozen=True)
class _Context:
    token: object
    invocation_id: str
    invocation_digest: str
    adapter_id: str
    adapter_digest: str
    started_event_id: str
    started_event_digest: str
    session_id: str
    instance_id: str
    request_digest: str
    configuration_digest: str
    limits_digest: str
    actor: str
    reason: str


@dataclass
class _LifecycleRecord:
    context: _Context
    lease_entered: bool = False
    proof: BoundProcessProof | None = None
    request: AssistantCancelRequest | None = None
    observation: AssistantCancelObservation | None = None
    complete_local: bool = False
    done: threading.Event = field(default_factory=threading.Event)


class _LaunchLease(AbstractContextManager):
    """The sole short critical section spanning spawn and durable binding."""
    def __init__(self, controller: "AssistantLifecycleController", record: _LifecycleRecord, permit: LaunchPermit, lock: threading.RLock):
        self._controller, self._record, self.permit, self._lock = controller, record, permit, lock

    def __enter__(self) -> "_LaunchLease":
        self._record.lease_entered = True
        return self

    def __exit__(self, *_: Any) -> bool:
        self._lock.release()
        return False

    def commit_binding(self, evidence: SpawnEvidence) -> BoundProcessProof:
        if not isinstance(evidence, SpawnEvidence):
            raise ConfigurationError("assistant lifecycle spawn evidence is invalid")
        permit = self.permit
        if any(getattr(evidence, name) != getattr(permit, name) for name in permit.__dataclass_fields__):
            raise ConfigurationError("assistant lifecycle spawn evidence is invalid")
        context = self._record.context
        body = {
            "schema_version": "1.0", "process_binding_id": permit.process_binding_id,
            "invocation_id": context.invocation_id, "invocation_digest": context.invocation_digest,
            "adapter_id": context.adapter_id, "adapter_digest": context.adapter_digest,
            "started_event_id": context.started_event_id, "started_event_digest": context.started_event_digest,
            "session_id": context.session_id, "instance_id": context.instance_id,
            "pid": evidence.pid, "boot_id": evidence.boot_id,
            "process_start_ticks": evidence.process_start_ticks, "process_group_id": evidence.process_group_id,
            "executable_path": permit.executable_path, "executable_digest": permit.executable_digest,
            "configuration_digest": context.configuration_digest,
            "environment_names_digest": ENVIRONMENT_NAMES_DIGEST, "limits_digest": context.limits_digest,
            "cancellation_policy_digest": CANCELLATION_POLICY_DIGEST,
            "spawned_at": self._controller._wall_clock(),
        }
        with self._controller.cancellation_ledger.db.transaction() as connection:
            self._controller._assert_started(connection, context)
            binding_digest = self._controller.cancellation_ledger.append_process_binding(
                body, actor=context.actor, reason=context.reason, connection=connection)
        proof = BoundProcessProof(**permit.to_object(), process_binding_digest=binding_digest,
                                  pid=evidence.pid, boot_id=evidence.boot_id,
                                  process_start_ticks=evidence.process_start_ticks,
                                  process_group_id=evidence.process_group_id)
        self._record.proof = proof
        return proof


class AssistantLifecycleController:
    """Sealed supervisor authority for one explicitly injected supervisor."""
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise ConfigurationError("AssistantLifecycleController must be created through create")

    @classmethod
    def create(cls, cancellation_ledger: AssistantCancellationLedger, supervisor_builder: Callable[[Any], CodexPlannerProcessSupervisor | CodexEnvironmentReviewProcessSupervisor], *, wall_clock: Callable[[], str], monotonic: Callable[[], float], id_factory: Callable[[], str], restart_identity_reader: Callable[[Any], Any], signal_sender: Callable[[int, int], None], waiter: Callable[[float], None]) -> "AssistantLifecycleController":
        if not isinstance(cancellation_ledger, AssistantCancellationLedger) or not callable(supervisor_builder) or not all(callable(value) for value in (wall_clock, monotonic, id_factory, restart_identity_reader, signal_sender, waiter)):
            raise ConfigurationError("assistant lifecycle builder is invalid")
        self = object.__new__(cls)
        self._state = "INITIALIZING"; self.cancellation_ledger = cancellation_ledger
        self._wall_clock, self._monotonic, self._id_factory = wall_clock, monotonic, id_factory
        self._restart_identity_reader, self._signal_sender, self._waiter = restart_identity_reader, signal_sender, waiter
        self._context = threading.local(); self._lock = threading.RLock(); self._records: dict[str, _LifecycleRecord] = {}
        self._root_budgets: dict[str, int] = {}
        self._restart_absent_clearances: set[str] = set()
        self._runner_ledger: Any | None = None; self._quarantined = False; self._context_token = object()
        self._runner_capability = object(); self._construction_nonce = object()
        try:
            supervisor = supervisor_builder(self)
            if (type(supervisor) not in {CodexPlannerProcessSupervisor, ToolPlannerProcessSupervisor, CodexEnvironmentReviewProcessSupervisor,
                                        CodexEnvironmentReviewV2ProcessSupervisor} or supervisor.authority is not self
                    or getattr(supervisor, "_authority_nonce", None) is not self._construction_nonce):
                raise ConfigurationError("assistant lifecycle supervisor is invalid")
            if getattr(cancellation_ledger, "db", None) is None or not hasattr(cancellation_ledger.db, "path"):
                raise ConfigurationError("assistant lifecycle ledger is invalid")
            payload = supervisor.profile.envelope.payload
            if (supervisor._configuration_digest != payload["configuration_digest"]
                    or supervisor.identity.executable_path != payload["executable"]
                    or supervisor.identity.executable_digest != payload["harness_digest"]
                    or supervisor._limits_digest != payload_sha256({"limits": dict(payload["limits"])})):
                raise ConfigurationError("assistant lifecycle supervisor projection is invalid")
            self._supervisor = supervisor
            self._state = "SEALED"
        except Exception:
            self._state = "FAILED"
            raise
        finally:
            # The construction proof is one-use.  A retained authority cannot
            # construct another eligible supervisor after sealing or failure.
            self._construction_nonce = None
        return self

    @property
    def supervisor(self) -> CodexPlannerProcessSupervisor | CodexEnvironmentReviewProcessSupervisor:
        if self._state != "SEALED" or self._supervisor.authority is not self:
            raise ConfigurationError("assistant lifecycle is not sealed")
        return self._supervisor

    def new_context(self, body: Mapping[str, Any], started: Mapping[str, Any], *, actor: str, reason: str, capability: object | None = None) -> _Context:
        """Only the attached runner can obtain the private authority context."""
        if self._runner_ledger is None or capability is not self._runner_capability:
            raise ConfigurationError("assistant lifecycle runner is unavailable")
        return _Context(self._context_token, body["invocation_id"], payload_sha256(dict(body)), body["adapter_id"], body["adapter_digest"], started["event_id"], started["payload_sha256"], body["session_id"], body["instance_id"], body["request_digest"], body["configuration_digest"], body["effective_limits_digest"], actor, reason)

    def _install_context(self, context: _Context, capability: object | None = None) -> None:
        if (self._state != "SEALED" or not isinstance(context, _Context)
                or context.token is not self._context_token or capability is not self._runner_capability):
            raise ConfigurationError("assistant lifecycle context is invalid")
        self._context.value = context
        with self._lock:
            old = self._records.get(context.invocation_id)
            if old is not None and old.context != context:
                raise ConfigurationError("assistant lifecycle context conflicts")
            self._records.setdefault(context.invocation_id, _LifecycleRecord(context))

    def clear_context(self) -> None:
        if hasattr(self._context, "value"): del self._context.value

    def _current(self) -> _Context:
        if self._state != "SEALED" or self._supervisor.authority is not self or not isinstance(getattr(self._context, "value", None), _Context):
            raise ConfigurationError("assistant lifecycle authority is unavailable")
        return self._context.value

    def attach_runner(self, ledger: Any) -> None:
        """Bind the evidence writer once; this never registers a production path."""
        self._require_runner_database(ledger)
        if self._runner_ledger not in (None, ledger):
            raise ConfigurationError("assistant lifecycle runner is mismatched")
        self._runner_ledger = ledger

    def _require_runner_database(self, ledger: Any) -> None:
        if (self._state != "SEALED" or getattr(ledger, "db", None) is None
                or str(ledger.db.path) != str(self.cancellation_ledger.db.path)):
            raise ConfigurationError("assistant lifecycle database is mismatched")

    def _record(self, context: _Context | None = None) -> _LifecycleRecord:
        item = context or self._current()
        with self._lock:
            record = self._records.get(item.invocation_id)
        if record is None or record.context != item:
            raise ConfigurationError("assistant lifecycle record is unavailable")
        return record

    def is_active(self, invocation_id: str) -> bool:
        with self._lock:
            record = self._records.get(invocation_id)
        return record is not None and not record.complete_local and not record.done.is_set()

    def missing_cancel_observation(self, invocation_id: str) -> bool:
        with self._lock:
            record = self._records.get(invocation_id)
        return record is not None and record.request is not None and record.observation is None

    def _assert_started(self, connection: Any, context: _Context) -> None:
        rows = connection.execute("SELECT event_id,payload_sha256,event_type FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (context.invocation_id,)).fetchall()
        if len(rows) != 1 or tuple(rows[0]) != (context.started_event_id, context.started_event_digest, "STARTED"):
            raise ConfigurationError("assistant lifecycle invocation is no longer launchable")

    @contextmanager
    def _deadline_transaction(self, deadline: float, *, immediate: bool = True) -> Any:
        """Open one SQLite transaction whose lock wait cannot outlive deadline."""
        milliseconds = int((deadline - self._monotonic()) * 1000)
        if milliseconds < 1:
            raise TimeoutError("assistant lifecycle deadline expired")
        # Database.connect has a frozen thirty-second connect timeout.  A
        # cancellation must instead bound the connect itself before BEGIN.
        connection = sqlite3.connect(str(self.cancellation_ledger.db.path), timeout=milliseconds / 1000, isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(f"PRAGMA busy_timeout = {milliseconds}")
            connection.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            if self._monotonic() >= deadline: raise TimeoutError("assistant lifecycle deadline expired")
            yield connection
            if self._monotonic() >= deadline: raise TimeoutError("assistant lifecycle deadline expired")
            connection.commit()
        except sqlite3.OperationalError as exc:
            connection.rollback()
            # This helper created the connection and its busy timeout from the
            # operation's current remainder.  Only SQLite's actual BUSY/LOCKED
            # result codes are deadline denials; unrelated SQL faults retain
            # their original error rather than being masked by their text.
            code = getattr(exc, "sqlite_errorcode", None)
            if isinstance(code, int) and (code & 0xff) in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                raise TimeoutError("assistant lifecycle deadline expired") from None
            raise
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def launch_lease(self, request_digest: str, configuration_digest: str, remaining_ms: int) -> _LaunchLease:
        context = self._current()
        if (request_digest != context.request_digest or configuration_digest != context.configuration_digest
                or isinstance(remaining_ms, bool) or not isinstance(remaining_ms, int) or not 1 <= remaining_ms <= 86_400_000):
            raise ConfigurationError("assistant lifecycle launch authority is invalid")
        from .assistant_invocations import _invocation_lock
        lock = _invocation_lock(self.cancellation_ledger.db.path, context.invocation_id)
        lock.acquire()
        try:
            with self.cancellation_ledger.db.transaction(immediate=False) as connection:
                self._assert_started(connection, context)
                if connection.execute("SELECT 1 FROM assistant_cancellation_events WHERE invocation_id=?", (context.invocation_id,)).fetchone() is not None:
                    raise ConfigurationError("assistant lifecycle cancellation already exists")
            self._assert_profile_capacity(context)
            p = self.supervisor.profile.envelope.payload
            permit = LaunchPermit(context.invocation_id, context.invocation_digest, context.adapter_id, context.adapter_digest,
                                  context.started_event_id, context.started_event_digest, context.session_id, context.instance_id,
                                  context.request_digest, context.configuration_digest, p["executable"], p["harness_digest"],
                                  ENVIRONMENT_NAMES_DIGEST, context.limits_digest, CANCELLATION_POLICY_DIGEST, str(self._id_factory()))
            return _LaunchLease(self, self._record(context), permit, lock)
        except Exception:
            lock.release()
            raise

    def assert_restart_ready(self) -> None:
        """Deny caching a restarted supervisor until its exact durable profile is safe to use."""
        if self._runner_ledger is None:
            raise ConfigurationError("assistant lifecycle runner is unavailable")
        self._assert_profile_capacity(None)

    def _assert_profile_capacity(self, context: _Context | None) -> None:
        if self._quarantined:
            raise ConfigurationError("assistant lifecycle capacity is quarantined")
        p = self.supervisor.profile.envelope.payload
        adapter_id = context.adapter_id if context is not None else self.supervisor.profile.envelope.object_id
        adapter_digest = context.adapter_digest if context is not None else self.supervisor.profile.digest
        configuration_digest = context.configuration_digest if context is not None else p["configuration_digest"]
        excluded = " AND s.invocation_id<>?" if context is not None else ""
        parameters: tuple[Any, ...] = (adapter_id, adapter_digest, configuration_digest)
        if context is not None:
            parameters = (context.invocation_id,) + parameters
        unresolved = self.cancellation_ledger.db.query("""SELECT s.invocation_id FROM assistant_invocation_events s
            JOIN assistant_invocation_intents i ON i.invocation_id=s.invocation_id
            WHERE s.event_type='STARTED'""" + excluded + """
            AND i.adapter_id=? AND i.adapter_digest=? AND i.configuration_digest=?
            AND NOT EXISTS(SELECT 1 FROM assistant_invocation_events t
                WHERE t.invocation_id=s.invocation_id AND t.event_type<>'STARTED')""", parameters)
        with self._lock:
            blocked = bool(unresolved) if context is None else any(
                not (self._records.get(row["invocation_id"]) and self._records[row["invocation_id"]].complete_local)
                for row in unresolved
            )
        if blocked:
            raise ConfigurationError("assistant lifecycle capacity is unavailable")
        protected_unknown = self.cancellation_ledger.db.query("""SELECT t.invocation_id FROM assistant_invocation_events t
            JOIN assistant_invocation_intents i ON i.invocation_id=t.invocation_id
            WHERE t.event_type='UNKNOWN' AND i.adapter_id=? AND i.adapter_digest=? AND i.configuration_digest=?
            AND (NOT EXISTS(SELECT 1 FROM assistant_process_bindings b WHERE b.invocation_id=t.invocation_id)
                 OR NOT EXISTS(SELECT 1 FROM assistant_cancellation_events c WHERE c.invocation_id=t.invocation_id AND c.event_type='UNKNOWN' AND c.stop_proven=1))""",
            (adapter_id, adapter_digest, configuration_digest))
        if any(row["invocation_id"] not in self._restart_absent_clearances for row in protected_unknown):
            raise ConfigurationError("assistant lifecycle capacity is quarantined")

    def authorize_cancel(self, request: AssistantCancelRequest) -> Any:
        if not isinstance(request, AssistantCancelRequest):
            raise ConfigurationError("assistant lifecycle cancel authority is invalid")
        with self._lock:
            record = self._records.get(request.invocation_id)
        if record is None or record.request != request or record.proof is None:
            raise ConfigurationError("assistant lifecycle cancel authority is invalid")
        with self.cancellation_ledger.db.transaction(immediate=False) as connection:
            root = connection.execute("SELECT * FROM assistant_cancellation_events WHERE event_id=? AND payload_sha256=? AND event_type='CANCEL_REQUESTED'", (request.cancel_requested_event_id, request.cancel_requested_event_digest)).fetchone()
            binding = connection.execute("SELECT * FROM assistant_process_bindings WHERE process_binding_id=? AND payload_sha256=?", (request.process_binding_id, request.process_binding_digest)).fetchone()
            if root is None or binding is None or any(root[name] != value for name, value in {
                "cancellation_id": request.cancellation_id, "invocation_id": request.invocation_id,
                "invocation_digest": request.invocation_digest, "request_kind": request.request_kind,
                "process_binding_id": request.process_binding_id, "process_binding_digest": request.process_binding_digest,
                "pid": request.pid, "boot_id": request.boot_id, "process_start_ticks": request.process_start_ticks,
                "process_group_id": request.process_group_id, "cancellation_policy_digest": request.cancellation_policy_digest,
            }.items()) or any(binding[name] != getattr(request, name) for name in ("invocation_id", "pid", "boot_id", "process_start_ticks", "process_group_id")):
                raise ConfigurationError("assistant lifecycle cancel authority is invalid")
        return request.to_object()

    def request_cancel(self, bound_process_proof: BoundProcessProof, request_kind: str, remaining_ms: int) -> AssistantCancelRequest:
        context = self._current(); record = self._record(context)
        if (not isinstance(bound_process_proof, BoundProcessProof) or record.proof != bound_process_proof
                or request_kind not in {"TIMEOUT", "STDOUT_LIMIT", "STDERR_LIMIT", "CONTROLLER_ABORT"}
                or isinstance(remaining_ms, bool) or not isinstance(remaining_ms, int) or not 1 <= remaining_ms <= 7000):
            raise ConfigurationError("assistant lifecycle cancellation root is invalid")
        retained = self._root_budgets.get(context.invocation_id)
        if retained is not None and remaining_ms > retained:
            raise ConfigurationError("assistant lifecycle cancellation root conflicts")
        deadline = self._monotonic() + remaining_ms / 1000
        from .assistant_invocations import _invocation_lock
        lock = _invocation_lock(self.cancellation_ledger.db.path, context.invocation_id)
        if not lock.acquire(timeout=max(0.0, deadline - self._monotonic())):
            raise ConfigurationError("assistant lifecycle cancellation deadline expired")
        try:
            return self._append_root(record, request_kind, remaining_ms, deadline=deadline)
        except TimeoutError:
            raise ConfigurationError("assistant lifecycle cancellation deadline expired") from None
        finally:
            lock.release()

    def authorize_telemetry(self, request: Any) -> Any:
        context = self._current()
        if not isinstance(request, AssistantTelemetryRequest) or (request.invocation_id, request.invocation_digest, request.session_id, request.instance_id) != (context.invocation_id, context.invocation_digest, context.session_id, context.instance_id):
            raise ConfigurationError("assistant lifecycle telemetry authority is invalid")
        return request.to_object()

    def runner_telemetry(self, request: AssistantTelemetryRequest, *, capability: object | None = None) -> Any:
        """Read exact null telemetry through a runner-owned historical proof.

        This is intentionally narrower than a lifecycle context constructor:
        it can only temporarily restore an already owned, bound record and it
        performs no durable mutation, process operation, or recovery adoption.
        """
        if capability is not self._runner_capability or not isinstance(request, AssistantTelemetryRequest):
            raise ConfigurationError("assistant lifecycle telemetry runner is invalid")
        ledger = self._runner_ledger
        self._require_runner_database(ledger)
        with self._lock:
            record = self._records.get(request.invocation_id)
            if record is None or record.proof is None:
                raise ConfigurationError("assistant lifecycle telemetry record is unavailable")
            context, proof = record.context, record.proof
            if (request.invocation_id, request.invocation_digest, request.session_id, request.instance_id,
                    request.process_binding_id, request.process_binding_digest) != (
                    context.invocation_id, context.invocation_digest, context.session_id, context.instance_id,
                    proof.process_binding_id, proof.process_binding_digest):
                raise ConfigurationError("assistant lifecycle telemetry proof mismatches")
        # Read historical rows before installing authority and never under a
        # writer transaction.  A restart record without this local owner is
        # deliberately ineligible for telemetry.
        # Projection columns are not authority.  In particular, a damaged
        # canonical intent/STARTED payload can otherwise retain matching
        # projected columns and make a telemetry request look valid.  Replay
        # both append-only ledgers before restoring the runner context; replay
        # uses a read transaction and performs no lifecycle operation.
        AdapterEvidenceLedger(ledger.db).replay()
        AssistantCancellationLedger(ledger.db).replay()
        rows = ledger.db.query(
            "SELECT payload_sha256,session_id,instance_id,adapter_id,adapter_digest FROM assistant_invocation_intents WHERE invocation_id=?",
            (context.invocation_id,),
        )
        bindings = ledger.db.query(
            "SELECT process_binding_id,payload_sha256 FROM assistant_process_bindings WHERE invocation_id=?",
            (context.invocation_id,),
        )
        if (len(rows) != 1 or len(bindings) != 1
                or tuple(rows[0]) != (context.invocation_digest, context.session_id, context.instance_id, context.adapter_id, context.adapter_digest)
                or tuple(bindings[0]) != (proof.process_binding_id, proof.process_binding_digest)):
            raise ConfigurationError("assistant lifecycle telemetry history mismatches")
        previous = getattr(self._context, "value", None)
        self._install_context(context, self._runner_capability)
        try:
            return self.supervisor.telemetry(request)
        finally:
            if previous is None:
                self.clear_context()
            else:
                self._context.value = previous

    def record_cancel_observation(self, request: AssistantCancelRequest, observation: AssistantCancelObservation) -> None:
        if not isinstance(request, AssistantCancelRequest) or not isinstance(observation, AssistantCancelObservation):
            raise ConfigurationError("assistant cancellation observation is unavailable")
        observation.validate_for(request)
        with self._lock:
            record = self._records.get(request.invocation_id)
            if record is None:
                raise ConfigurationError("assistant cancellation observation is unavailable")
            if record.request != request or (record.observation is not None and record.observation != observation):
                raise ConfigurationError("assistant cancellation observation is unavailable")
            record.observation = observation
            record.done.set()

    def _append_root(self, record: _LifecycleRecord, request_kind: str, remaining_ms: int, *, cancellation_id: str | None = None, event_id: str | None = None, deadline: float | None = None) -> AssistantCancelRequest:
        context, proof = record.context, record.proof
        manager = self._deadline_transaction(deadline) if deadline is not None else self.cancellation_ledger.db.transaction()
        with manager as connection:
            old = connection.execute("SELECT * FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (context.invocation_id,)).fetchone()
            if old is None:
                if proof is None:
                    raise ConfigurationError("assistant lifecycle process binding is unavailable")
                root_id, cancel_id = event_id or str(self._id_factory()), cancellation_id or str(self._id_factory())
                body = {"schema_version":"1.0", "event_id":root_id, "cancellation_id":cancel_id, "invocation_id":context.invocation_id, "invocation_digest":context.invocation_digest, "process_present":1, "process_binding_id":proof.process_binding_id, "process_binding_digest":proof.process_binding_digest, "event_type":"CANCEL_REQUESTED", "request_kind":request_kind, "predecessor_event_id":None, "predecessor_event_digest":None, "pid":proof.pid, "boot_id":proof.boot_id, "process_start_ticks":proof.process_start_ticks, "process_group_id":proof.process_group_id, "cancellation_policy_digest":CANCELLATION_POLICY_DIGEST, "signal_stage":None, "stop_proven":None, "exit_code":None, "assistant_terminal_event_id":None, "assistant_terminal_event_digest":None, "failure_class":None, "recorded_at":self._wall_clock()}
                digest = self.cancellation_ledger.append_cancellation_event(body, actor=context.actor, reason=context.reason, connection=connection)
                old = body
            else:
                if old["request_kind"] != request_kind or (cancellation_id is not None and old["cancellation_id"] != cancellation_id) or (event_id is not None and old["event_id"] != event_id):
                    raise ConfigurationError("assistant lifecycle cancellation root conflicts")
                digest = old["payload_sha256"]
        request = AssistantCancelRequest("1.0", old["cancellation_id"], context.invocation_id, context.invocation_digest, context.session_id, context.instance_id, old["process_binding_id"], old["process_binding_digest"], old["pid"], old["boot_id"], old["process_start_ticks"], old["process_group_id"], request_kind, old["event_id"], digest, CANCELLATION_POLICY_DIGEST, remaining_ms)
        record.request = request
        self._root_budgets.setdefault(context.invocation_id, remaining_ms)
        return request

    def terminal_from_observation(self, invocation_id: str, *, actor: str, reason: str, deadline: float | None = None) -> Any | None:
        """Atomically persist a completed losing cancellation observation.

        RESULT_WON deliberately stays pending: only the caller's existing
        finalizer may decide whether the validated response is accepted.
        """
        with self._lock:
            record = self._records.get(invocation_id)
        if record is None or record.request is None or record.observation is None:
            return None
        if record.observation.outcome == "RESULT_WON":
            return "RESULT_PENDING"
        if self._runner_ledger is None:
            raise ConfigurationError("assistant lifecycle runner is unavailable")
        from .assistant_invocations import AssistantInvocationResult
        request, observation, context = record.request, record.observation, record.context
        if observation.outcome == "STOP_PROVEN":
            event_type, failure = {"OPERATOR": ("CANCELED", "CANCELLATION"), "TIMEOUT": ("FAILED", "TIMEOUT"), "STDOUT_LIMIT": ("FAILED", "MALFORMED_RESULT"), "STDERR_LIMIT": ("FAILED", "MALFORMED_RESULT"), "CONTROLLER_ABORT": ("FAILED", "INTERNAL_CONTROLLER_FAILURE")}[request.request_kind]
        else:
            event_type, failure = "UNKNOWN", "UNKNOWN_FAILURE"
        manager = self._deadline_transaction(deadline) if deadline is not None else self.cancellation_ledger.db.transaction()
        with manager as connection:
            rows = connection.execute("SELECT event_id,payload_sha256,event_type,output_digest,failure_class,failure_digest FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (invocation_id,)).fetchall()
            if len(rows) == 2 and rows[-1]["event_type"] != "STARTED":
                row = rows[-1]
                return AssistantInvocationResult(invocation_id, row["event_type"], row["output_digest"], row["failure_class"], row["failure_digest"], True)
            if len(rows) != 1 or tuple(rows[0])[:2] != (context.started_event_id, context.started_event_digest):
                raise ConfigurationError("assistant lifecycle terminal chain is invalid")
            failure_digest = hashlib.sha256(canonical_json_bytes({"failure_class": failure})).hexdigest()
            terminal = {"event_id":str(self._id_factory()), "invocation_id":invocation_id, "event_type":event_type, "predecessor_event_id":context.started_event_id, "predecessor_event_digest":context.started_event_digest, "output_digest":None, "failure_class":failure, "failure_digest":failure_digest, "recorded_at":self._wall_clock()}
            self._runner_ledger.append_invocation_event(terminal, actor=actor, reason=reason, connection=connection)
            usage = {"observation_id":str(self._id_factory()), "invocation_id":invocation_id, "runner_id":None, "source":"CONTROLLER_OBSERVED", "observed_at":self._wall_clock(), "input_tokens":None, "output_tokens":None, "cached_tokens":None, "latency_ms":None, "cost_minor":None, "currency":None, "memory_bytes":None, "utilization":None, "reason":"NOT_REPORTED_BY_ADAPTER"}
            self._runner_ledger.append_usage(usage, actor=actor, connection=connection)
            cancel = {"schema_version":"1.0", "event_id":str(self._id_factory()), "cancellation_id":request.cancellation_id, "invocation_id":invocation_id, "invocation_digest":context.invocation_digest, "process_present":1, "process_binding_id":request.process_binding_id, "process_binding_digest":request.process_binding_digest, "event_type":observation.outcome, "request_kind":request.request_kind, "predecessor_event_id":request.cancel_requested_event_id, "predecessor_event_digest":request.cancel_requested_event_digest, "pid":request.pid, "boot_id":request.boot_id, "process_start_ticks":request.process_start_ticks, "process_group_id":request.process_group_id, "cancellation_policy_digest":CANCELLATION_POLICY_DIGEST, "signal_stage":observation.signal_stage, "stop_proven":int(observation.stop_proven), "exit_code":observation.exit_code, "assistant_terminal_event_id":terminal["event_id"], "assistant_terminal_event_digest":payload_sha256(terminal), "failure_class":failure, "recorded_at":self._wall_clock()}
            self.cancellation_ledger.append_cancellation_event(cancel, actor=actor, reason=reason, connection=connection)
        return AssistantInvocationResult(invocation_id, event_type, None, failure, failure_digest, False)

    def cancel(self, command: AssistantCancellationCommand, *, actor: str, reason: str) -> AssistantLifecycleCancelResult:
        """Controller cancellation preserves the one durable root and its budget.

        ``OPERATOR`` remains the user cancellation path. ``TIMEOUT`` is the
        controller-owned deadline path; accepting it here lets the qualified
        controller driver exercise the same durable root and supervisor stop
        protocol without changing the production profile's deadline.
        """
        if not isinstance(command, AssistantCancellationCommand):
            command = AssistantCancellationCommand.from_object(command)
        from .assistant_invocations import AssistantInvocationResult, _invocation_lock
        deadline = self._monotonic() + command.remaining_ms / 1000
        lock = _invocation_lock(self.cancellation_ledger.db.path, command.invocation_id)
        if not lock.acquire(timeout=max(0.0, deadline - self._monotonic())):
            return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
        try:
            if self._monotonic() >= deadline:
                return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
            intent = self.cancellation_ledger.db.query("SELECT payload_json,payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?", (command.invocation_id,))
            if len(intent) != 1 or intent[0]["payload_sha256"] != command.invocation_digest:
                raise ConfigurationError("assistant lifecycle cancellation identity is unavailable")
            import json
            body = json.loads(intent[0]["payload_json"])
            if (body.get("session_id"), body.get("instance_id")) != (command.session_id, command.instance_id):
                raise ConfigurationError("assistant lifecycle cancellation identity is unavailable")
            root = self.cancellation_ledger.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (command.invocation_id,))
            if root:
                item = root[0]
                if (item["cancellation_id"], item["event_id"], item["request_kind"], item["invocation_digest"]) != (command.cancellation_id, command.cancel_requested_event_id, command.request_kind, command.invocation_digest):
                    raise ConfigurationError("assistant lifecycle cancellation root conflicts")
                retained = self._root_budgets.get(command.invocation_id)
                if retained is not None and command.remaining_ms > retained:
                    raise ConfigurationError("assistant lifecycle cancellation root conflicts")
            events = self.cancellation_ledger.db.query("SELECT event_id,payload_sha256,event_type,output_digest,failure_class,failure_digest FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (command.invocation_id,))
            if len(events) == 2 and events[-1]["event_type"] != "STARTED":
                if root:
                    linked = self.cancellation_ledger.db.query("SELECT assistant_terminal_event_id,assistant_terminal_event_digest FROM assistant_cancellation_events WHERE invocation_id=? AND event_type<>'CANCEL_REQUESTED'", (command.invocation_id,))
                    usage = self.cancellation_ledger.db.query("SELECT 1 FROM adapter_usage_observations WHERE invocation_id=?", (command.invocation_id,))
                    if (len(linked) != 1 or len(usage) != 1
                            or (linked[0]["assistant_terminal_event_id"], linked[0]["assistant_terminal_event_digest"]) != (events[-1]["event_id"], events[-1]["payload_sha256"])):
                        raise ConfigurationError("assistant lifecycle cancellation terminal is incomplete")
                row = events[-1]; result = AssistantInvocationResult(command.invocation_id,row["event_type"],row["output_digest"],row["failure_class"],row["failure_digest"],True)
                return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "TERMINAL", result, True)
            with self._lock: record = self._records.get(command.invocation_id)
            if record is None:
                # No local handle may be adopted.  Reconcile exactly this
                # durable invocation under the caller's already-started
                # deadline; never scan or mutate peer rows.
                remaining = int((deadline - self._monotonic()) * 1000)
                if remaining < 1:
                    return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
                try:
                    self._reconcile_one(command.invocation_id, actor=actor, reason=reason,
                                        remaining_ms=remaining, command=command, deadline=deadline)
                except TimeoutError:
                    return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
                rows = self.cancellation_ledger.db.query("SELECT event_type,output_digest,failure_class,failure_digest FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (command.invocation_id,))
                if len(rows) == 2 and rows[-1]["event_type"] != "STARTED":
                    result = AssistantInvocationResult(command.invocation_id, rows[-1]["event_type"], rows[-1]["output_digest"], rows[-1]["failure_class"], rows[-1]["failure_digest"], True)
                    return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "TERMINAL", result, True)
                return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
            if record.request is not None:
                retained = self._root_budgets.get(command.invocation_id, record.request.remaining_ms)
                if (record.request.cancellation_id != command.cancellation_id or record.request.cancel_requested_event_id != command.cancel_requested_event_id or command.remaining_ms > retained):
                    raise ConfigurationError("assistant lifecycle cancellation root conflicts")
                if record.observation is None:
                    return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, True)
            elif record.proof is None and record.lease_entered:
                return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
            elif record.proof is None:
                try:
                    return self._pre_spawn_cancel(record, command, actor, reason, deadline=deadline)
                except TimeoutError:
                    return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
            else:
                remaining = int((deadline - self._monotonic()) * 1000)
                if remaining < 1:
                    return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
                try:
                    request = self._append_root(record, command.request_kind, min(command.remaining_ms, remaining), cancellation_id=command.cancellation_id, event_id=command.cancel_requested_event_id, deadline=deadline)
                except TimeoutError:
                    return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
                record.request = request
                self._root_budgets[command.invocation_id] = command.remaining_ms
        finally:
            lock.release()
        if self._monotonic() >= deadline:
            return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
        if record.observation is None:
            observation = self.supervisor.cancel(record.request)
            # The supervisor callback is authoritative; this fallback merely
            # leaves recovery protected if a non-conforming fake did not call.
            if record.observation is None:
                return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
        try:
            outcome = self.terminal_from_observation(command.invocation_id, actor=actor, reason=reason, deadline=deadline)
        except TimeoutError:
            return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)
        if outcome == "RESULT_PENDING":
            return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "RESULT_PENDING", None, False)
        if isinstance(outcome, AssistantInvocationResult):
            return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "TERMINAL", outcome, outcome.replayed)
        return AssistantLifecycleCancelResult(command.invocation_id, command.cancellation_id, "IN_PROGRESS", None, False)

    def _pre_spawn_cancel(self, record: _LifecycleRecord, command: AssistantCancellationCommand, actor: str, reason: str, *, deadline: float | None = None) -> AssistantLifecycleCancelResult:
        from .assistant_invocations import AssistantInvocationResult
        if self._runner_ledger is None: raise ConfigurationError("assistant lifecycle runner is unavailable")
        c = record.context
        manager = self._deadline_transaction(deadline) if deadline is not None else self.cancellation_ledger.db.transaction()
        with manager as connection:
            root = {"schema_version":"1.0", "event_id":command.cancel_requested_event_id, "cancellation_id":command.cancellation_id, "invocation_id":c.invocation_id, "invocation_digest":c.invocation_digest, "process_present":0, "process_binding_id":None, "process_binding_digest":None, "event_type":"CANCEL_REQUESTED", "request_kind":command.request_kind, "predecessor_event_id":None, "predecessor_event_digest":None, "pid":None, "boot_id":None, "process_start_ticks":None, "process_group_id":None, "cancellation_policy_digest":CANCELLATION_POLICY_DIGEST, "signal_stage":None, "stop_proven":None, "exit_code":None, "assistant_terminal_event_id":None, "assistant_terminal_event_digest":None, "failure_class":None, "recorded_at":self._wall_clock()}
            root_digest = self.cancellation_ledger.append_cancellation_event(root, actor=actor, reason=reason, connection=connection)
            failure = "CANCELLATION" if command.request_kind == "OPERATOR" else "TIMEOUT"; failure_digest = hashlib.sha256(canonical_json_bytes({"failure_class":failure})).hexdigest()
            terminal={"event_id":str(self._id_factory()),"invocation_id":c.invocation_id,"event_type":"CANCELED" if command.request_kind == "OPERATOR" else "FAILED","predecessor_event_id":c.started_event_id,"predecessor_event_digest":c.started_event_digest,"output_digest":None,"failure_class":failure,"failure_digest":failure_digest,"recorded_at":self._wall_clock()}; self._runner_ledger.append_invocation_event(terminal,actor=actor,reason=reason,connection=connection)
            usage={"observation_id":str(self._id_factory()),"invocation_id":c.invocation_id,"runner_id":None,"source":"CONTROLLER_OBSERVED","observed_at":self._wall_clock(),"input_tokens":None,"output_tokens":None,"cached_tokens":None,"latency_ms":None,"cost_minor":None,"currency":None,"memory_bytes":None,"utilization":None,"reason":"NOT_REPORTED_BY_ADAPTER"}; self._runner_ledger.append_usage(usage,actor=actor,connection=connection)
            done=dict(root); done.update({"event_id":str(self._id_factory()),"event_type":"STOP_PROVEN","predecessor_event_id":command.cancel_requested_event_id,"predecessor_event_digest":root_digest,"signal_stage":"NONE","stop_proven":1,"assistant_terminal_event_id":terminal["event_id"],"assistant_terminal_event_digest":payload_sha256(terminal),"failure_class":failure}); self.cancellation_ledger.append_cancellation_event(done,actor=actor,reason=reason,connection=connection)
        self._root_budgets.setdefault(c.invocation_id, command.remaining_ms)
        result=AssistantInvocationResult(c.invocation_id,"CANCELED" if command.request_kind == "OPERATOR" else "FAILED",None,failure,failure_digest,False)
        return AssistantLifecycleCancelResult(c.invocation_id, command.cancellation_id,"TERMINAL",result,False)

    def reconcile(self, *, actor: str, reason: str, remaining_ms: int = 7000, _only_invocation_id: str | None = None, _root_command: AssistantCancellationCommand | None = None, _deadline: float | None = None) -> tuple[Any, ...]:
        """Fail closed after restart; reconciliation never launches or adopts."""
        if isinstance(remaining_ms, bool) or not isinstance(remaining_ms, int) or not 1 <= remaining_ms <= 7000:
            raise ConfigurationError("assistant lifecycle reconciliation budget is invalid")
        deadline = _deadline if _deadline is not None else self._monotonic() + remaining_ms / 1000
        if self._runner_ledger is None: raise ConfigurationError("assistant lifecycle runner is unavailable")
        from .assistant_invocations import AssistantInvocationResult, _invocation_lock
        p = self.supervisor.profile.envelope.payload
        filter_sql = " AND i.invocation_id=?" if _only_invocation_id is not None else ""
        filter_params: tuple[Any, ...] = (_only_invocation_id,) if _only_invocation_id is not None else ()
        rows = self.cancellation_ledger.db.query("""SELECT i.invocation_id,i.payload_sha256,i.session_id,i.instance_id,e.event_id,e.payload_sha256 AS event_digest
            FROM assistant_invocation_intents i JOIN assistant_invocation_events e ON e.invocation_id=i.invocation_id
            WHERE i.adapter_id=? AND i.adapter_digest=? AND i.configuration_digest=? AND e.event_type='STARTED'
            AND NOT EXISTS(SELECT 1 FROM assistant_invocation_events t WHERE t.invocation_id=i.invocation_id AND t.event_type<>'STARTED')""" + filter_sql, (self.supervisor.profile.envelope.object_id, self.supervisor.profile.digest, p["configuration_digest"]) + filter_params)
        results: list[Any] = []
        deadline_exhausted = False
        for row in rows:
            if self._monotonic() >= deadline:
                deadline_exhausted = True
                break
            with _invocation_lock(self.cancellation_ledger.db.path, row["invocation_id"]):
                binding = self.cancellation_ledger.db.query("SELECT * FROM assistant_process_bindings WHERE invocation_id=?", (row["invocation_id"],))
                root = None; root_digest = None
                if binding:
                    b = binding[0]
                    # Root authority is durable before *any* identity read or
                    # negative-PGID signal.  Reuse the sole immutable root.
                    with self._deadline_transaction(deadline) as connection:
                        old = connection.execute("SELECT payload_json,payload_sha256 FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (row["invocation_id"],)).fetchone()
                        if old is not None:
                            import json
                            root, root_digest = json.loads(old["payload_json"]), old["payload_sha256"]
                            if _root_command is not None and (root["cancellation_id"], root["event_id"], root["request_kind"], root["invocation_digest"]) != (_root_command.cancellation_id, _root_command.cancel_requested_event_id, _root_command.request_kind, _root_command.invocation_digest):
                                raise ConfigurationError("assistant lifecycle cancellation root conflicts")
                        else:
                            now = self._wall_clock()
                            root={"schema_version":"1.0","event_id":_root_command.cancel_requested_event_id if _root_command is not None else str(self._id_factory()),"cancellation_id":_root_command.cancellation_id if _root_command is not None else str(self._id_factory()),"invocation_id":row["invocation_id"],"invocation_digest":row["payload_sha256"],"process_present":1,"process_binding_id":b["process_binding_id"],"process_binding_digest":b["payload_sha256"],"event_type":"CANCEL_REQUESTED","request_kind":_root_command.request_kind if _root_command is not None else "CONTROLLER_ABORT","predecessor_event_id":None,"predecessor_event_digest":None,"pid":b["pid"],"boot_id":b["boot_id"],"process_start_ticks":b["process_start_ticks"],"process_group_id":b["process_group_id"],"cancellation_policy_digest":CANCELLATION_POLICY_DIGEST,"signal_stage":None,"stop_proven":None,"exit_code":None,"assistant_terminal_event_id":None,"assistant_terminal_event_digest":None,"failure_class":None,"recorded_at":now}
                            root_digest=self.cancellation_ledger.append_cancellation_event(root,actor=actor,reason=reason,connection=connection)
                            if _root_command is not None:
                                self._root_budgets.setdefault(row["invocation_id"], _root_command.remaining_ms)
                state = "UNREADABLE"
                if binding:
                    b = binding[0]
                    try:
                        read = self._restart_identity_reader(RestartProcessIdentity(b["pid"], b["boot_id"], b["process_start_ticks"], b["process_group_id"], b["executable_path"], b["executable_digest"]))
                        state = read.state if isinstance(read, RestartIdentityRead) and (read.state != "MATCH" or read.identity == RestartProcessIdentity(b["pid"], b["boot_id"], b["process_start_ticks"], b["process_group_id"], b["executable_path"], b["executable_digest"])) else "UNREADABLE"
                    except Exception:
                        state = "UNREADABLE"
                stage = "NONE"
                if binding and state == "MATCH":
                    identity = RestartProcessIdentity(b["pid"], b["boot_id"], b["process_start_ticks"], b["process_group_id"], b["executable_path"], b["executable_digest"])
                    try:
                        self._signal_sender(-identity.process_group_id, signal.SIGTERM); stage = "TERM"
                    except ProcessLookupError:
                        state = "ABSENT"
                    except Exception:
                        state = "UNREADABLE"
                    if state == "MATCH":
                        self._waiter(max(0.0, min(3.0, deadline - self._monotonic())))
                        try:
                            read = self._restart_identity_reader(identity); state = read.state if isinstance(read, RestartIdentityRead) and (read.state != "MATCH" or read.identity == identity) else "UNREADABLE"
                        except Exception: state = "UNREADABLE"
                    if state == "MATCH":
                        try:
                            self._signal_sender(-identity.process_group_id, signal.SIGKILL); stage = "KILL"
                        except ProcessLookupError:
                            state = "ABSENT"
                        except Exception:
                            state = "UNREADABLE"
                    if state == "MATCH":
                        self._waiter(max(0.0, min(3.0, deadline - self._monotonic())))
                        try:
                            read = self._restart_identity_reader(identity); state = read.state if isinstance(read, RestartIdentityRead) and (read.state != "MATCH" or read.identity == identity) else "UNREADABLE"
                        except Exception: state = "UNREADABLE"
                    # Leave a sliver for the deadline-covered terminal
                    # transaction rather than consuming the whole 7s stop
                    # window in passive cleanup.
                    self._waiter(max(0.0, min(1.0, deadline - self._monotonic() - 0.001)))
                # A restart never adopts a handle or result.  Even an exact
                # match is UNKNOWN here; only later explicit cleanup may use
                # fresh identity evidence and the injected signal primitive.
                with self._deadline_transaction(deadline) as connection:
                    now = self._wall_clock(); failure = "UNKNOWN_FAILURE"; digest = hashlib.sha256(canonical_json_bytes({"failure_class":failure})).hexdigest()
                    terminal={"event_id":str(self._id_factory()),"invocation_id":row["invocation_id"],"event_type":"UNKNOWN","predecessor_event_id":row["event_id"],"predecessor_event_digest":row["event_digest"],"output_digest":None,"failure_class":failure,"failure_digest":digest,"recorded_at":now}
                    self._runner_ledger.append_invocation_event(terminal,actor=actor,reason=reason,connection=connection)
                    usage={"observation_id":str(self._id_factory()),"invocation_id":row["invocation_id"],"runner_id":None,"source":"CONTROLLER_OBSERVED","observed_at":now,"input_tokens":None,"output_tokens":None,"cached_tokens":None,"latency_ms":None,"cost_minor":None,"currency":None,"memory_bytes":None,"utilization":None,"reason":"NOT_REPORTED_BY_ADAPTER"}; self._runner_ledger.append_usage(usage,actor=actor,connection=connection)
                    if root is not None:
                        done=dict(root); done.update({"event_id":str(self._id_factory()),"event_type":"UNKNOWN","predecessor_event_id":root["event_id"],"predecessor_event_digest":root_digest,"signal_stage":stage,"stop_proven":int(state == "ABSENT"),"assistant_terminal_event_id":terminal["event_id"],"assistant_terminal_event_digest":payload_sha256(terminal),"failure_class":failure}); self.cancellation_ledger.append_cancellation_event(done,actor=actor,reason=reason,connection=connection)
                # A durably absent bound process is clear capacity; an
                # unbound or not-proven-absent UNKNOWN remains protected.
                # An unbound UNKNOWN is permanently quarantined.  A bound
                # UNKNOWN is instead governed by its durable stop proof and
                # this process's exact fresh-ABSENT clearance above.
                if not binding:
                    self._quarantined = True
            results.append(AssistantInvocationResult(row["invocation_id"],"UNKNOWN",None,failure,digest,False))
        # A bounded restart pass must never let a caller treat an unexamined
        # same-profile STARTED row as clear capacity.  The durable row remains
        # intact for a later reconciliation; timeout merely denies this use.
        if deadline_exhausted:
            unresolved = self.cancellation_ledger.db.query("""SELECT 1 FROM assistant_invocation_intents i JOIN assistant_invocation_events e ON e.invocation_id=i.invocation_id
                WHERE i.adapter_id=? AND i.adapter_digest=? AND i.configuration_digest=? AND e.event_type='STARTED'
                AND NOT EXISTS(SELECT 1 FROM assistant_invocation_events t WHERE t.invocation_id=i.invocation_id AND t.event_type<>'STARTED')""" + filter_sql + " LIMIT 1",
                (self.supervisor.profile.envelope.object_id, self.supervisor.profile.digest, p["configuration_digest"]) + filter_params)
            if unresolved:
                raise TimeoutError("assistant lifecycle reconciliation deadline exhausted")
        # Completed stop-unproven UNKNOWN chains never receive a second event
        # or signal.  A fresh exact ABSENT read can only clear this process's
        # capacity latch for that exact durable binding.
        completed = self.cancellation_ledger.db.query("""SELECT t.invocation_id,b.pid,b.boot_id,b.process_start_ticks,b.process_group_id,b.executable_path,b.executable_digest
            FROM assistant_invocation_events t JOIN assistant_process_bindings b ON b.invocation_id=t.invocation_id
            JOIN assistant_invocation_intents i ON i.invocation_id=t.invocation_id
            WHERE t.event_type='UNKNOWN' AND i.adapter_id=? AND i.adapter_digest=? AND i.configuration_digest=?
            AND NOT EXISTS(SELECT 1 FROM assistant_cancellation_events c WHERE c.invocation_id=t.invocation_id AND c.event_type='UNKNOWN' AND c.stop_proven=1)""" + filter_sql,
            (self.supervisor.profile.envelope.object_id, self.supervisor.profile.digest, p["configuration_digest"]) + filter_params)
        for row in completed:
            if self._monotonic() >= deadline: break
            identity = RestartProcessIdentity(row["pid"], row["boot_id"], row["process_start_ticks"], row["process_group_id"], row["executable_path"], row["executable_digest"])
            try:
                read = self._restart_identity_reader(identity)
            except Exception:
                continue
            if isinstance(read, RestartIdentityRead) and read.state == "ABSENT":
                self._restart_absent_clearances.add(row["invocation_id"])
        return tuple(results)

    def _reconcile_one(self, invocation_id: str, *, actor: str, reason: str, remaining_ms: int, command: AssistantCancellationCommand | None = None, deadline: float | None = None) -> tuple[Any, ...]:
        """Narrow restart helper used by public cancel when no local handle exists."""
        return self.reconcile(actor=actor, reason=reason, remaining_ms=remaining_ms,
                              _only_invocation_id=invocation_id, _root_command=command,
                              _deadline=deadline)

    def finalize_result_won(self, invocation_id: str, *, actor: str, reason: str, connection: Any) -> None:
        """Attach RESULT_WON only after caller-owned terminal acceptance."""
        with self._lock: record = self._records.get(invocation_id)
        if record is None or record.request is None or record.observation is None:
            return
        if record.observation.outcome != "RESULT_WON":
            raise ConfigurationError("assistant invocation cancellation is in progress")
        request, c = record.request, record.context
        terminal = connection.execute("SELECT event_id,payload_sha256,event_type FROM assistant_invocation_events WHERE invocation_id=? AND event_type<>'STARTED'", (invocation_id,)).fetchone()
        if terminal is None:
            raise ConfigurationError("assistant lifecycle result terminal is unavailable")
        body={"schema_version":"1.0","event_id":str(self._id_factory()),"cancellation_id":request.cancellation_id,"invocation_id":c.invocation_id,"invocation_digest":c.invocation_digest,"process_present":1,"process_binding_id":request.process_binding_id,"process_binding_digest":request.process_binding_digest,"event_type":"RESULT_WON","request_kind":request.request_kind,"predecessor_event_id":request.cancel_requested_event_id,"predecessor_event_digest":request.cancel_requested_event_digest,"pid":request.pid,"boot_id":request.boot_id,"process_start_ticks":request.process_start_ticks,"process_group_id":request.process_group_id,"cancellation_policy_digest":CANCELLATION_POLICY_DIGEST,"signal_stage":"NONE","stop_proven":1,"exit_code":record.observation.exit_code,"assistant_terminal_event_id":terminal["event_id"],"assistant_terminal_event_digest":terminal["payload_sha256"],"failure_class":None,"recorded_at":self._wall_clock()}
        self.cancellation_ledger.append_cancellation_event(body, actor=actor, reason=reason, connection=connection)

    def pending_arbitration(self, invocation_id: str, *, connection: Any) -> Any | None:
        """Return a durable losing terminal or deny a still-active root.

        This runs inside the caller's transaction, so a RESULT_WON finalizer
        can append its terminal, usage and cancellation terminal atomically.
        """
        from .assistant_invocations import AssistantInvocationResult
        rows = connection.execute("SELECT event_id,payload_sha256,event_type,output_digest,failure_class,failure_digest FROM assistant_invocation_events WHERE invocation_id=? ORDER BY sequence_id", (invocation_id,)).fetchall()
        if len(rows) == 2 and rows[-1]["event_type"] != "STARTED":
            row = rows[-1]
            return AssistantInvocationResult(invocation_id, row["event_type"], row["output_digest"], row["failure_class"], row["failure_digest"], True)
        root = connection.execute("SELECT event_id,payload_sha256 FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (invocation_id,)).fetchone()
        if root is None:
            return None
        with self._lock:
            record = self._records.get(invocation_id)
        if record is None or record.request is None or record.observation is None:
            raise ConfigurationError("assistant invocation cancellation is in progress")
        if record.observation.outcome == "RESULT_WON":
            return None
        # A captured stop/unknown must be durable before a caller can treat it
        # as a losing result; otherwise recovery remains protected.
        raise ConfigurationError("assistant invocation cancellation is in progress")
