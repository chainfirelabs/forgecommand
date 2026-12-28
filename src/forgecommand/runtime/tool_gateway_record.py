"""The tool gateway's record and per-attempt counts (FC-20.4b2b1, contract FC-20.4b rules 4, 8 and 9).

``SQLiteAdmission`` is the durable ``Admission`` (see ``tool_gateway``) for **one attempt**: a task, an attempt, a runner and the frozen set of connection ids that attempt may use.  It
is built with a connection factory, so it holds no global database.  ``factory()`` must return a new SQLite connection that is in autocommit mode (``isolation_level=None``, as
``Database.connect`` gives); every operation opens one, uses it and closes it, so nothing is held between requests and a restart changes nothing: the counts are read from the rows.

``admit`` is one ``BEGIN IMMEDIATE`` transaction:

1. the injected ``authority`` hook re-reads authority from durable state (rule 4: b2b2 fills it in).  It returns None, ``Allowed(...)`` or a refusal reason code.  A missing hook refuses
   (fail closed), and so does a hook that raises;
2. this attempt's rows are counted (rule 8): at most 500 ``STARTED`` rows, 16 MiB of argument size summed over them, and 100 ``REFUSED`` rows; once 100 refusals are stored every request is
   refused and no further row is written, so the record is bounded too;
3. a ``STARTED`` row is inserted, and the transaction commits.  Only then does ``admit`` return ``Admitted``, so the gateway sends nothing before the row is durable.

Any refusal inserts a ``REFUSED`` row with its reason code (until the 100 are stored).  Any exception, locked or read-only database or failed write returns ``Refused``: nothing is sent.
``Admitted.ended`` inserts the ``ENDED`` row; if that write fails it is logged and the call carries on, and the ``STARTED`` row alone reads as "outcome unknown".  Nothing here retries.

Only the SHA-256 and the size of the arguments and of the result are stored, never their values.  The record is evidence, not authority: no count or outcome here is acceptance evidence.

The module uses the standard library only.
"""
from __future__ import annotations

import logging
import sqlite3
import uuid
from collections.abc import Callable, Collection
from typing import Any
from contextlib import closing
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .tool_gateway import Admitted, Refused

LOGGER = logging.getLogger(__name__)

MAX_STARTED = 500
MAX_ARGUMENT_BYTES_TOTAL = 16 * 1024 * 1024
MAX_REFUSED = 100

STARTED = "STARTED"
ENDED = "ENDED"
REFUSED = "REFUSED"
OUTCOME_UNKNOWN = "outcome_unknown"

# Reason codes this module gives (the authority hook gives its own).
REASON_UNKNOWN_CONNECTION = "unknown_connection"
REASON_NO_AUTHORITY = "no_authority"
REASON_AUTHORITY_ERROR = "authority_error"
REASON_BAD_AUTHORITY = "bad_authority"
REASON_CALL_LIMIT = "call_limit"
REASON_BYTES_LIMIT = "bytes_limit"
REASON_REFUSAL_LIMIT = "refusal_limit"
REASON_RECORD_FAILED = "record_failed"

_METHOD_LIMIT = 64
_TOOL_LIMIT = 128


@dataclass(frozen=True)
class AdmitRequest:
    """What the authority hook is asked about: one request on one connection of this attempt."""

    task_id: str
    attempt_id: str
    runner_id: str
    connection_id: str
    method: str
    tool: str | None
    args_sha256: str | None
    args_size: int


@dataclass(frozen=True)
class Allowed:
    """The authority hook's yes: whether the call goes to a cloud target (rule 5) and, for ``tools/list``, the accepted-and-marked names."""

    cloud: bool = False
    tools: frozenset[str] = field(default_factory=frozenset)


# (the open transaction's connection, the request) -> None (allowed, local, no tools listed) | Allowed | a refusal reason code.  It runs inside the admit transaction and must only read.
Authority = Callable[[sqlite3.Connection, AdmitRequest], "None | str | Allowed"]
ConnectionFactory = Callable[[], sqlite3.Connection]


@dataclass(frozen=True)
class CallRecord:
    """One request of an attempt as the record reads it: a call or list that was sent (outcome ``outcome_unknown`` when it has no ``ENDED`` row), or a refusal."""

    kind: str                       # STARTED (sent) or REFUSED
    call_id: str
    connection_id: str
    method: str
    tool: str | None
    cloud: bool
    args_sha256: str | None
    args_size: int
    result_sha256: str | None
    result_size: int
    outcome: str                    # the outcome code, the refusal's reason code, or "outcome_unknown"
    started_at: str
    ended_at: str | None


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _plain(text: str, limit: int) -> str:
    """Agent-chosen names are bounded and printable before they are kept."""
    return "".join(ch if ch.isprintable() else "?" for ch in text[:limit])


_INSERT = ("INSERT INTO tool_gateway_calls(kind,call_id,task_id,attempt_id,runner_id,connection_id,method,tool,cloud,args_sha256,args_size,result_sha256,result_size,code,created_at) "
           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")


class _Ended:
    """The ``Admitted`` a ``SQLiteAdmission`` returns: the tools to list, and the one way to record how the call ended."""

    def __init__(self, admission: "SQLiteAdmission", call_id: str, connection_id: str, method: str, tool: str | None, cloud: bool, args_sha256: str | None, args_size: int,
                 tools: frozenset[str]) -> None:
        self._admission = admission
        self._row = (call_id, connection_id, method, tool, 1 if cloud else 0, args_sha256, args_size)
        self.allowed_tools: frozenset[str] = tools

    def ended(self, outcome_code: str, result_sha256: str | None, result_size: int) -> None:
        """Insert the ``ENDED`` row.  A failed write is logged and not raised: the ``STARTED`` row stays, and reads as an unknown outcome."""
        admission = self._admission
        call_id, connection_id, method, tool, cloud, args_sha256, args_size = self._row
        try:
            with closing(admission.connection_factory()) as connection:
                connection.execute(_INSERT, (ENDED, call_id, admission.task_id, admission.attempt_id, admission.runner_id, connection_id, method, tool, cloud, args_sha256, args_size,
                                             result_sha256, max(0, int(result_size)), str(outcome_code)[:64], admission.clock()))
                connection.commit()
        except Exception as exc:       # noqa: BLE001 - the call already ran; the missing row is the evidence that its outcome is unknown
            LOGGER.warning("The tool gateway record could not write the end of a call (%s); the call reads as outcome unknown.", type(exc).__name__)


class SQLiteAdmission:
    """The durable ``Admission`` of one attempt.  See the module text."""

    def __init__(self, connection_factory: ConnectionFactory, *, task_id: str, attempt_id: str, runner_id: str, connections: Collection[str],
                 authority: Authority | None = None, clock: Callable[[], str] = _now) -> None:
        self.connection_factory = connection_factory
        self.task_id = task_id
        self.attempt_id = attempt_id
        self.runner_id = runner_id
        self.connections: frozenset[str] = frozenset(connections)
        self.authority = authority
        self.clock = clock

    # ------------------------------------------------------------------ Admission
    def admit(self, connection_id: str, method: str, tool: str | None, args_sha256: str | None, args_size: int) -> Admitted | Refused:
        call_id = uuid.uuid4().hex
        method, tool = _plain(str(method), _METHOD_LIMIT), (None if tool is None else _plain(str(tool), _TOOL_LIMIT))
        request = AdmitRequest(self.task_id, self.attempt_id, self.runner_id, connection_id, method, tool, args_sha256, args_size)
        try:
            with closing(self.connection_factory()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    allowed = self._decide(connection, request)
                    if isinstance(allowed, str):
                        self._insert_refusal(connection, call_id, request, allowed)
                        connection.commit()
                        return Refused(allowed)
                    connection.execute(_INSERT, (STARTED, call_id, self.task_id, self.attempt_id, self.runner_id, connection_id, method, tool, 1 if allowed.cloud else 0,
                                                 args_sha256, args_size, None, 0, None, self.clock()))
                    connection.commit()
                except BaseException:
                    if connection.in_transaction:
                        connection.rollback()
                    raise
        except Exception as exc:       # noqa: BLE001 - anything that goes wrong refuses: nothing is sent
            LOGGER.warning("The tool gateway record refused a request because it could not be recorded (%s).", type(exc).__name__)
            return Refused(REASON_RECORD_FAILED)
        return _Ended(self, call_id, connection_id, method, tool, allowed.cloud, args_sha256, args_size, allowed.tools)

    def refuse(self, connection_id: str, method: str, tool: str | None, reason_code: str) -> None:
        """Record one of the gateway's own refusals (until the attempt's 100 are stored).  A failed write is logged."""
        request = AdmitRequest(self.task_id, self.attempt_id, self.runner_id, connection_id, _plain(str(method), _METHOD_LIMIT),
                               None if tool is None else _plain(str(tool), _TOOL_LIMIT), None, 0)
        try:
            with closing(self.connection_factory()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    self._insert_refusal(connection, uuid.uuid4().hex, request, str(reason_code))
                    connection.commit()
                except BaseException:
                    if connection.in_transaction:
                        connection.rollback()
                    raise
        except Exception as exc:       # noqa: BLE001 - a refusal already sent nothing; only its row is lost
            LOGGER.warning("The tool gateway record could not write a refusal (%s).", type(exc).__name__)

    # ------------------------------------------------------------------ reading
    def calls(self) -> list[CallRecord]:
        """This attempt's requests in order, read from a fresh connection."""
        return read_attempt_calls(self.connection_factory, self.task_id, self.attempt_id)

    # ------------------------------------------------------------------ inside the transaction
    def _decide(self, connection: sqlite3.Connection, request: AdmitRequest) -> Allowed | str:
        """``Allowed`` to go ahead, or the refusal reason code.  Authority first, then the counts."""
        if request.connection_id not in self.connections:
            return REASON_UNKNOWN_CONNECTION
        if self.authority is None:
            return REASON_NO_AUTHORITY
        try:
            verdict = self.authority(connection, request)
        except Exception as exc:       # noqa: BLE001 - an authority that cannot answer refuses
            LOGGER.warning("The tool gateway authority check failed (%s); the request was refused.", type(exc).__name__)
            return REASON_AUTHORITY_ERROR
        if isinstance(verdict, str):
            return (verdict[:64] or REASON_BAD_AUTHORITY)
        if verdict is None:
            verdict = Allowed()
        if not isinstance(verdict, Allowed):
            return REASON_BAD_AUTHORITY
        started, sent, refused = _counts(connection, self.task_id, self.attempt_id)
        if refused >= MAX_REFUSED:
            return REASON_REFUSAL_LIMIT
        if started >= MAX_STARTED:
            return REASON_CALL_LIMIT
        if sent + max(0, request.args_size) > MAX_ARGUMENT_BYTES_TOTAL:
            return REASON_BYTES_LIMIT
        return verdict

    def _insert_refusal(self, connection: sqlite3.Connection, call_id: str, request: AdmitRequest, reason: str) -> None:
        """One REFUSED row, unless this attempt already has 100 (then nothing more is stored)."""
        if _counts(connection, self.task_id, self.attempt_id)[2] >= MAX_REFUSED:
            return
        connection.execute(_INSERT, (REFUSED, call_id, self.task_id, self.attempt_id, self.runner_id, request.connection_id, request.method, request.tool, 0, None, 0, None, 0,
                                     str(reason)[:64], self.clock()))


def _counts(connection: sqlite3.Connection, task_id: str, attempt_id: str) -> tuple[int, int, int]:
    """(STARTED rows, their summed argument size, REFUSED rows) of one attempt, from the table."""
    rows = {row[0]: (int(row[1]), int(row[2] or 0)) for row in connection.execute(
        "SELECT kind, COUNT(*), SUM(args_size) FROM tool_gateway_calls WHERE task_id=? AND attempt_id=? AND kind IN ('STARTED','REFUSED') GROUP BY kind", (task_id, attempt_id))}
    started = rows.get(STARTED, (0, 0))
    return started[0], started[1], rows.get(REFUSED, (0, 0))[0]


def read_attempt_calls(connection_factory: ConnectionFactory, task_id: str, attempt_id: str) -> list[CallRecord]:
    """The requests of one attempt in the order they were recorded.  A sent request with no ``ENDED`` row has the outcome ``outcome_unknown``; it is never retried."""
    with closing(connection_factory()) as connection:
        rows = connection.execute(
            "SELECT kind,call_id,connection_id,method,tool,cloud,args_sha256,args_size,result_sha256,result_size,code,created_at FROM tool_gateway_calls "
            "WHERE task_id=? AND attempt_id=? ORDER BY sequence_id", (task_id, attempt_id)).fetchall()
    ended = {row[1]: row for row in rows if row[0] == ENDED}
    found: list[CallRecord] = []
    for row in rows:
        if row[0] == ENDED:
            continue
        end = ended.get(row[1]) if row[0] == STARTED else None
        found.append(CallRecord(
            kind=row[0], call_id=row[1], connection_id=row[2], method=row[3], tool=row[4], cloud=bool(row[5]), args_sha256=row[6], args_size=int(row[7]),
            result_sha256=None if end is None else end[8], result_size=0 if end is None else int(end[9]),
            outcome=row[10] if row[0] == REFUSED else (OUTCOME_UNKNOWN if end is None else end[10]), started_at=row[11], ended_at=None if end is None else end[11]))
    return found


REFUSED_BUCKET = "refused"
_BUCKETS = ("SELECT t.connection_id, CASE t.kind WHEN 'ENDED' THEN t.code WHEN 'REFUSED' THEN '" + REFUSED_BUCKET + "' ELSE '" + OUTCOME_UNKNOWN + "' END AS bucket, COUNT(*) AS n "
            "FROM tool_gateway_calls t WHERE (t.kind<>'STARTED' OR NOT EXISTS (SELECT 1 FROM tool_gateway_calls e WHERE e.call_id=t.call_id AND e.kind='ENDED')){where} "
            "GROUP BY t.connection_id, bucket")


def outcome_counts(query: Callable[..., Any], *, task_id: str | None = None, attempt_id: str | None = None) -> dict[str, dict[str, int]]:
    """``{connection_id: {bucket: count}}`` from the ledger in ONE grouped read (``query(sql, parameters)`` returns rows, as ``Database.query`` does).  A bucket is an ENDED row's outcome code,
    ``refused`` (a REFUSED row) or ``outcome_unknown`` (a STARTED row with no ENDED row).  Counts only: no argument, hash or result is read.  With ``task_id`` and ``attempt_id`` only that attempt is counted;
    otherwise every attempt.  Raises whatever the read raises, so the caller decides what an unreadable ledger shows."""
    where, parameters = ("", ()) if attempt_id is None else (" AND t.task_id=? AND t.attempt_id=?", (str(task_id), str(attempt_id)))
    found: dict[str, dict[str, int]] = {}
    for row in query(_BUCKETS.format(where=where), parameters):
        found.setdefault(str(row[0]), {})[str(row[1])] = int(row[2])
    return found
