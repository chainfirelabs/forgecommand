"""The tool gateway's authority hook (FC-20.4b2b2a and FC-20.4b2b2b, contract FC-20.4b rules 4, 5 and 6).

``ToolGatewayAuthority`` is the ``authority`` that ``SQLiteAdmission`` calls as ``authority(connection, AdmitRequest)`` inside the admit's ``BEGIN IMMEDIATE`` on ``connection``.  It answers
``Allowed(cloud, tools)`` (go ahead) or a refusal reason code.  It is built from the attempt's frozen identity (task, attempt, project, the frozen connections and the contexts the packet was
frozen with) and two injected callables, and it holds no database: every read goes through the ``connection`` it is handed.

It is an ordered list of clauses; the first refusal wins, and a clause that cannot read what it needs refuses (fail closed).  The clauses:

1. ``identity``       the request names the frozen task and attempt (``identity_mismatch``);
2. ``settings``       the stored settings are readable (``settings_unreadable``);
3. ``emergency_stop`` the ``emergency_stop`` switch in ``controller_metadata`` is off (``emergency_stop``); a row that is neither ``true`` nor ``false``, or a table that cannot be read,
   refuses (``emergency_stop_unreadable``); no row is the switch never having been turned (off), exactly as ``lifecycle_ops`` reads it;
4. ``task_hold``      the task is not held (``task_held``; ``task_hold_unreadable`` when the ledger cannot be read);
5. ``attempt_live``   the frozen attempt is still the task's live running attempt: ``attempts.status`` is LEASED or RUNNING, its ``attempt_number`` equals ``tasks.current_attempt``, and
   ``tasks.state`` is LEASED or RUNNING (``attempt_stopped``; ``attempt_unreadable`` when it cannot be read).  A cancel, interrupt, hold-interrupt, lease loss, retry or a new attempt changes
   one of those columns in the controller's own transaction, so the next request is refused.  Note that ``task_holds.is_held`` is false for a task row that does not exist, so a
   missing task is refused here, by ``attempt_live``, and not by ``task_hold``;
6. ``session``        the supervisor's session is alive and inside its deadline (``session_ended``).  That state is in the supervisor's memory (``mediator.session_alive``), so it is the
   injected ``session_alive`` callable; a callable that raises, or answers anything but ``True``, refuses.  It is not wired here (FC-20.4b2b3 does that);
7. ``entry``          the connection is still in ``mcp.connections`` and enabled, and its address digest, kind and key-name digest are the frozen ones (``connection_missing``,
   ``connection_disabled``, ``connection_changed``).  A connection that was not frozen is ``connection_missing``;
8. ``assignment``     ``mcp:<id>`` is still effective for the task's frozen contexts, resolved again from the current settings by ``skill_loading.allowed_subjects``, the very function
   ``freeze`` uses (``connection_not_assigned``);
9. ``tool``           the callable set is the connection's current ``declared_tools`` that are also in ``read_only_tools``.  A ``tools/call`` must name a tool in it
   (``tool_not_marked``); for ``tools/list`` the set is the verdict's ``tools`` (the gateway intersects it with what the server lists);
10. ``cloud``         a call is local only when ``is_local(connection_id)`` (the upstream session's pinned classification) and ``sink_is_local()`` (the model endpoint that
   receives the result) both answer exactly ``True`` (RC-C0).  Anything else from either one (False, an error, any other value) is a cloud call, which needs
   ``CloudAccess.decision`` for the task's own project with its ``task_id`` to allow it (``cloud_refused``).  Both are asked again on every call.  The verdict is then
   ``Allowed(cloud, tools)``.

Why the reads are safe under the lock: every read is a statement on the admit's own connection, which holds ``BEGIN IMMEDIATE``.  SQLite lets no other connection write meanwhile (a
writer waits for its busy timeout), so what is read is what the committed database holds at the time of the ``STARTED`` insert and commit; nothing can commit between a check and the row.
Nothing here writes or opens a transaction (that would deadlock under the lock): the only ``SettingsStore`` call is ``current`` and the only ``CloudAccess`` call is ``decision``, which are
``SELECT`` statements; both are given a ``_BoundReader``, a database that has only ``query`` and runs it on the admit's connection (a ``decision`` would otherwise open its own).

Where it lives: in the controller package, not in ``runtime/``, because it resolves authority from durable state (rule 4), which runtime modules must never do (FC-20.3); the
runtime gateway is handed it as its ``authority`` and never imports it.

The record is evidence, not authority; this hook only narrows.  The module uses the repository's own readers (``SettingsStore.current``, ``task_holds.is_held``).
"""
from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import skill_assignments, task_holds
from .cloud_access import CloudAccess
from .settings_store import SettingsRecord, SettingsStore
from .errors import ValidationFailure
from .skill_loading import allowed_subjects, callable_tools, key_digest, target_digest
from .runtime.tool_gateway_record import AdmitRequest, Allowed

# Reason codes (stable, at most 64 characters, lowercase).
REASON_IDENTITY_MISMATCH = "identity_mismatch"
REASON_SETTINGS_UNREADABLE = "settings_unreadable"
REASON_EMERGENCY_STOP = "emergency_stop"
REASON_EMERGENCY_STOP_UNREADABLE = "emergency_stop_unreadable"
REASON_TASK_HELD = "task_held"
REASON_TASK_HOLD_UNREADABLE = "task_hold_unreadable"
REASON_ATTEMPT_STOPPED = "attempt_stopped"
REASON_ATTEMPT_UNREADABLE = "attempt_unreadable"
REASON_SESSION_ENDED = "session_ended"
REASON_CONNECTION_MISSING = "connection_missing"
REASON_CONNECTION_DISABLED = "connection_disabled"
REASON_CONNECTION_CHANGED = "connection_changed"
REASON_CONNECTION_NOT_ASSIGNED = "connection_not_assigned"
REASON_TOOL_NOT_MARKED = "tool_not_marked"
REASON_CLOUD_REFUSED = "cloud_refused"

# The columns that say an attempt is live: attempts.status and tasks.state while a step runs (dispatch sets LEASED, then RUNNING).
LIVE_STATES = frozenset({"LEASED", "RUNNING"})

# (the admit's connection, the request) -> None to pass, or the refusal reason code.  A clause only reads.
Clause = Callable[[sqlite3.Connection, AdmitRequest], "str | Allowed | None"]


class _BoundReader:
    """The one thing ``SettingsStore`` and ``CloudAccess.decision`` ask of a database here: ``query(...)``, run on the admit's own connection.  It has no ``transaction``, ``connect`` or
    ``audit`` (a write cannot be reached), never opens a connection, and refuses a different connection."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def query(self, sql: str, parameters: tuple[Any, ...] = (), *, connection: sqlite3.Connection | None = None) -> list[sqlite3.Row]:
        if connection is not None and connection is not self._connection:
            raise RuntimeError("the authority reads only through the admit connection")
        cursor = self._connection.cursor()
        cursor.row_factory = sqlite3.Row         # (set on the cursor, so the shared connection is not changed)
        try:
            return cursor.execute(sql, parameters).fetchall()
        finally:
            cursor.close()


_DIGEST = re.compile(r"[0-9a-f]{64}")
_UNREADABLE = "the task packet's list of tool connections cannot be read"


@dataclass(frozen=True)
class FrozenConnection:
    """What the packet froze about one tool-server connection: the digest of its address, its kind and the digest of its key's name (``None`` for no key).  Digests only (rule 10)."""

    url_digest: str
    kind: str
    key_digest: str | None

    @classmethod
    def from_packet(cls, entry: Any) -> "FrozenConnection":
        """Read one ``capabilities.connections`` entry back (``ValidationFailure`` for one that is malformed: the packet is the controller's own record, so anything odd fails closed)."""
        if not isinstance(entry, Mapping):
            raise ValidationFailure(_UNREADABLE)
        digest, kind, key, tools = entry.get("url_digest"), entry.get("kind"), entry.get("key_digest"), entry.get("tools")
        if (not isinstance(digest, str) or not _DIGEST.fullmatch(digest) or not isinstance(kind, str) or not kind
                or not (key is None or (isinstance(key, str) and _DIGEST.fullmatch(key)))
                or not isinstance(tools, list) or not tools or not all(isinstance(item, str) and item for item in tools)):
            raise ValidationFailure(_UNREADABLE)
        return cls(digest, kind, key)


def frozen_from_capabilities(capabilities: Any) -> dict[str, FrozenConnection]:
    """``{connection id: FrozenConnection}`` for each connection of a packet's ``capabilities`` block that has callable tools (an entry with none of the four gateway fields is not callable and
    is left out; one with only some of them, a repeated id, or a block that cannot be read raises ``ValidationFailure``)."""
    if capabilities is None:
        return {}
    entries = capabilities.get("connections") if isinstance(capabilities, Mapping) else None
    if not isinstance(entries, list):
        raise ValidationFailure(_UNREADABLE)
    frozen: dict[str, FrozenConnection] = {}
    for entry in entries:
        if not isinstance(entry, Mapping) or not isinstance(entry.get("id"), str) or not entry["id"]:
            raise ValidationFailure(_UNREADABLE)
        if not any(field in entry for field in ("url_digest", "kind", "key_digest", "tools")):
            continue
        if entry["id"] in frozen:
            raise ValidationFailure(_UNREADABLE)
        frozen[entry["id"]] = FrozenConnection.from_packet(entry)
    return frozen


def frozen_contexts(capabilities: Any) -> tuple[list[dict[str, Any]], bool]:
    """``(contexts, account_unknown)`` as ``freeze`` recorded them, for a block that has callable connections; ``ValidationFailure`` when they are missing or malformed."""
    contexts = capabilities.get("contexts") if isinstance(capabilities, Mapping) else None
    unknown = capabilities.get("account_unknown") if isinstance(capabilities, Mapping) else None
    if not isinstance(contexts, list) or not contexts or not isinstance(unknown, bool):
        raise ValidationFailure(_UNREADABLE)
    for context in contexts:
        if (not isinstance(context, Mapping) or not isinstance(context.get("project"), str) or not isinstance(context.get("role"), str)
                or not all(context.get(key) is None or isinstance(context.get(key), str) for key in ("account", "agent"))):
            raise ValidationFailure(_UNREADABLE)
    return [dict(context) for context in contexts], unknown


class ToolGatewayAuthority:
    """The ``authority`` of one attempt.  See the module text."""

    def __init__(self, *, task_id: str, attempt_id: str, project: str, frozen: Mapping[str, FrozenConnection], contexts: Sequence[Mapping[str, Any]], account_unknown: bool,
                 session_alive: Callable[[], bool], is_local: Callable[[str], bool], sink_is_local: Callable[[], bool], extra_clauses: Sequence[Clause] = ()) -> None:
        self.task_id = task_id
        self.attempt_id = attempt_id
        self.project = project
        self.frozen = dict(frozen)
        self.contexts = [dict(context) for context in contexts]
        self.account_unknown = account_unknown
        self.session_alive = session_alive
        self.is_local = is_local
        self.sink_is_local = sink_is_local
        # The first six are the first half; ``_connection`` is the second (entry, assignment, tool, cloud, in that order, and it answers ``Allowed``); extras run last and only read.
        self.clauses: tuple[Clause, ...] = (
            self._identity, self._settings_readable, self._emergency_stop_off, self._task_not_held, self._attempt_live, self._session_alive, self._connection, *extra_clauses)

    def __call__(self, connection: sqlite3.Connection, request: AdmitRequest) -> "str | Allowed":
        verdict: Allowed | None = None
        for clause in self.clauses:
            answer = clause(connection, request)
            if isinstance(answer, Allowed):
                verdict = answer
            elif answer is not None:
                return answer
        return verdict if verdict is not None else Allowed()

    # ------------------------------------------------------------------ clauses
    def _identity(self, connection: sqlite3.Connection, request: AdmitRequest) -> str | None:       # noqa: ARG002 - the clause shape
        return None if (request.task_id, request.attempt_id) == (self.task_id, self.attempt_id) else REASON_IDENTITY_MISMATCH

    def _settings_readable(self, connection: sqlite3.Connection, request: AdmitRequest) -> str | None:       # noqa: ARG002
        return None if SettingsStore(_BoundReader(connection)).current().readable is True else REASON_SETTINGS_UNREADABLE

    def _emergency_stop_off(self, connection: sqlite3.Connection, request: AdmitRequest) -> str | None:       # noqa: ARG002
        try:
            row = connection.execute("SELECT value FROM controller_metadata WHERE key='emergency_stop'").fetchone()
        except sqlite3.Error:
            return REASON_EMERGENCY_STOP_UNREADABLE
        if row is None:
            return None
        value = row[0]
        if value == "true":
            return REASON_EMERGENCY_STOP
        return None if value == "false" else REASON_EMERGENCY_STOP_UNREADABLE

    def _task_not_held(self, connection: sqlite3.Connection, request: AdmitRequest) -> str | None:       # noqa: ARG002
        try:
            return REASON_TASK_HELD if task_holds.is_held(connection, self.task_id) else None
        except Exception:      # noqa: BLE001 - a ledger that cannot be read refuses
            return REASON_TASK_HOLD_UNREADABLE

    def _attempt_live(self, connection: sqlite3.Connection, request: AdmitRequest) -> str | None:       # noqa: ARG002
        try:
            row = connection.execute(
                "SELECT a.status, a.attempt_number, t.current_attempt, t.state FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE a.attempt_id=? AND a.task_id=?",
                (self.attempt_id, self.task_id)).fetchone()
        except sqlite3.Error:
            return REASON_ATTEMPT_UNREADABLE
        if row is None:
            return REASON_ATTEMPT_STOPPED            # no such attempt of this task: the task or the attempt is gone
        status, number, current, state = row[0], row[1], row[2], row[3]
        if status in LIVE_STATES and state in LIVE_STATES and number == current:
            return None
        return REASON_ATTEMPT_STOPPED

    def _session_alive(self, connection: sqlite3.Connection, request: AdmitRequest) -> str | None:       # noqa: ARG002
        try:
            return None if self.session_alive() is True else REASON_SESSION_ENDED
        except Exception:      # noqa: BLE001 - a session that cannot be asked about is not alive
            return REASON_SESSION_ENDED

    # ------------------------------------------------------------------ the connection clauses (FC-20.4b2b2b)
    def _connection(self, connection: sqlite3.Connection, request: AdmitRequest) -> "str | Allowed":
        """Entry, assignment, tool and cloud, in that order, from one reading of the settings on the admit's connection.  The first refusal wins; the yes is ``Allowed(cloud, tools)``."""
        reader = _BoundReader(connection)
        record = SettingsStore(reader).current()
        refusal = self._entry(record, request)
        if refusal is not None:
            return refusal
        refusal = self._assigned(record, request)
        if refusal is not None:
            return refusal
        tools = self._callable_tools(record, request.connection_id)
        refusal = self._tool_marked(tools, request)
        if refusal is not None:
            return refusal
        return self._cloud(reader, request, tools)

    def _entry(self, record: SettingsRecord, request: AdmitRequest) -> str | None:
        """The connection is still registered, enabled and the one that was frozen (address digest, kind, key name)."""
        frozen = self.frozen.get(request.connection_id)
        if frozen is None:
            return REASON_CONNECTION_MISSING
        entry = _find(record, request.connection_id)
        if entry is None:
            return REASON_CONNECTION_MISSING
        if entry.get("status") != "enabled":
            return REASON_CONNECTION_DISABLED
        key_name = entry.get("auth_key")
        same = (target_digest(entry) == frozen.url_digest and entry.get("kind") == frozen.kind
                and key_digest(key_name if isinstance(key_name, str) else None) == frozen.key_digest)
        return None if same else REASON_CONNECTION_CHANGED

    def _assigned(self, record: SettingsRecord, request: AdmitRequest) -> str | None:
        """``mcp:<id>`` is still effective for the contexts the packet froze, resolved again now by the function ``freeze`` uses."""
        allowed = allowed_subjects(record, self.contexts, self.account_unknown)
        return None if skill_assignments.subject_of("mcp", request.connection_id) in allowed else REASON_CONNECTION_NOT_ASSIGNED

    @staticmethod
    def _callable_tools(record: SettingsRecord, connection_id: str) -> frozenset[str]:
        """The connection's tools that a person accepted AND an administrator marked read-only, as they are now."""
        entry = _find(record, connection_id) or {}
        return callable_tools(entry)

    @staticmethod
    def _tool_marked(tools: frozenset[str], request: AdmitRequest) -> str | None:
        if request.method == "tools/list":
            return None
        return None if request.method == "tools/call" and request.tool in tools else REASON_TOOL_NOT_MARKED

    def _cloud(self, reader: _BoundReader, request: AdmitRequest, tools: frozenset[str]) -> "str | Allowed":
        """Local only when the upstream session pinned the target as local and the sink is local too.  Anything else, an error included, is cloud, which follows the task's own
        project's decision, with its ``task_id``.  Both answers are read on each call and never kept."""
        try:
            local = self.is_local(request.connection_id) is True and self.sink_is_local() is True
        except Exception:      # noqa: BLE001 - a classification that cannot be asked for is not local
            local = False
        if local:
            return Allowed(cloud=False, tools=tools)
        decision = CloudAccess(reader, settings=SettingsStore(reader)).decision(self.project, task_id=request.task_id)
        return Allowed(cloud=True, tools=tools) if decision.allowed is True else REASON_CLOUD_REFUSED


def _find(record: SettingsRecord, connection_id: str) -> Mapping[str, Any] | None:
    return next((entry for entry in record.mcp_connections if entry.get("id") == connection_id), None)
