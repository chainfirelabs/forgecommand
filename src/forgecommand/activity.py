"""The live activity feed of every agent, local or on another machine (Stage 18a, D-037, D-036).

What a person sees while a step runs: what the agent said (in short, joined pieces), the commands it ran, the files it changed (names only) and the result of each required check
(exit code and a digest of the output only).  It is a bounded, redacted summary, never a transcript:

* five event kinds plus one truncation marker; an event is at most 2 KiB; one attempt keeps at most 5,000 events or 1 MiB of events, then a single truncation marker and nothing more;
* every string is redacted (``security.redact_text``) where the event is written and again where the controller stores it, because a worker's redaction is best effort;
* events carry no controller path, no raw terminal output and no model transcript; a command's output is represented by its sha256 and size;
* removed together with the attempt's records (the tables cascade).

``ActivitySink`` writes through anything that offers ``transaction()`` and the two tables, so the same code serves the controller's database (a local agent) and a worker's own ledger
(a remote agent, whose events are uploaded in numbered chunks).  Recording activity can never stop or slow an agent: a failure is counted and swallowed.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import UTC, datetime
from typing import Any, Iterable, Mapping

from .errors import ConductorError
from .security import redact_text

MAX_EVENT_BYTES = 2048
MAX_EVENTS = 5000
MAX_BYTES = 1024 * 1024
MAX_PAGE = 200
MAX_CHUNK_EVENTS = 64
MESSAGE_FLUSH_CHARS = 600
MESSAGE_FLUSH_SECONDS = 2.0
MESSAGE_FORCE_CHARS = 1400          # an event keeps at most this much text; beyond it text is written even without a safe place to cut
_CUT_TRIES = 24
EVENT_TYPES = ("message", "command_started", "command_finished", "file_changed", "check_result")
STORED_TYPES = (*EVENT_TYPES, "truncated")
SOURCES = ("local", "remote")
_FIELDS: dict[str, dict[str, type | tuple[type, ...]]] = {
    "message": {"text": str},
    "command_started": {"command_id": str, "command": str},
    "command_finished": {"command_id": str, "exit_code": (int, type(None)), "output_sha256": str, "output_bytes": int, "truncated": bool},
    "file_changed": {"path": str},
    "check_result": {"command": str, "exit_code": (int, type(None)), "output_sha256": str},
    "truncated": {"reason": str},
}
_TEXT_LIMIT = {"text": 1400, "command": 700, "path": 500, "command_id": 100, "output_sha256": 64, "reason": 100}
TRUNCATION_REASONS = {"events": "event limit", "bytes": "size limit"}


class ActivityError(ConductorError):
    """A plain refusal about an activity request; nothing was stored."""


class ActivityGap(ActivityError):
    """A chunk that starts beyond the next expected sequence number.  ``expected`` is the sequence number the controller wants next."""

    def __init__(self, expected: int) -> None:
        super().__init__(f"The activity chunk starts after a gap; the controller expects sequence {expected} next.")
        self.expected = expected


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def normalize_event(event_type: str, body: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """The event as it is kept: only its known fields, every string redacted and bounded, the whole at most 2 KiB.  Raises ``ActivityError`` for an unknown kind."""
    if event_type not in _FIELDS or not isinstance(body, Mapping):
        raise ActivityError("That is not an activity event this controller keeps.")
    kept: dict[str, Any] = {}
    for name, kinds in _FIELDS[event_type].items():
        allowed = kinds if isinstance(kinds, tuple) else (kinds,)
        value = body.get(name)
        if not isinstance(value, allowed) or (isinstance(value, bool) and bool not in allowed):
            kept[name] = None if type(None) in allowed else allowed[0]()
            continue
        if isinstance(value, str):
            cleaned = redact_text(value).replace("\x00", "")
            value = (cleaned.strip() if name == "text" else " ".join(cleaned.split()))[:_TEXT_LIMIT.get(name, 200)]
        kept[name] = value
    # The limits above keep a normal event far below 2 KiB; shrink the longest string until a pathological one (many multi-byte characters) fits.
    while len(json.dumps(kept, sort_keys=True, ensure_ascii=False).encode("utf-8")) > MAX_EVENT_BYTES:
        longest = max((name for name, value in kept.items() if isinstance(value, str)), key=lambda name: len(kept[name]), default=None)
        if longest is None or not kept[longest]:
            raise ActivityError("That activity event is too large to keep.")
        kept[longest] = kept[longest][: max(0, len(kept[longest]) // 2)]
    return event_type, kept


def _safe_cut(text: str) -> int:
    """A position in ``text`` (after a line end or a space) where splitting does not change what redaction does to the text; 0 when there is none.  The last line end is preferred."""
    limit = min(len(text) - 1, MESSAGE_FORCE_CHARS)
    if limit < 1:
        return 0
    whole = redact_text(text)
    newline = text.rfind("\n", 0, limit + 1)
    candidates = [newline + 1] if newline >= 0 else []
    index, tries = limit, 0
    while index > 0 and tries < _CUT_TRIES:
        if text[index - 1].isspace() and index not in candidates:
            candidates.append(index)
            tries += 1
        index -= 1
    for cut in candidates:
        if 0 < cut < len(text) and redact_text(text[:cut]) + redact_text(text[cut:]) == whole:
            return cut
    return 0


def _encode(body: Mapping[str, Any]) -> str:
    return json.dumps(dict(body), sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _stream(connection: sqlite3.Connection, attempt_id: str, source: str) -> sqlite3.Row:
    row = connection.execute("SELECT * FROM activity_streams WHERE attempt_id=?", (attempt_id,)).fetchone()
    if row is None:
        stamp = _now()
        connection.execute("INSERT INTO activity_streams(attempt_id,event_count,byte_count,last_seq,truncated,source,started_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                           (attempt_id, 0, 0, 0, 0, source, stamp, stamp))
        row = connection.execute("SELECT * FROM activity_streams WHERE attempt_id=?", (attempt_id,)).fetchone()
    return row


def _append(connection: sqlite3.Connection, attempt_id: str, source: str, events: Iterable[tuple[str, Mapping[str, Any]]], *, first_seq: int | None = None) -> dict[str, int]:
    """Store events at consecutive sequence numbers (``first_seq`` when given, else the next free one), applying the caps.  Returns the counts."""
    stream = _stream(connection, attempt_id, source)
    count, size, last, truncated = int(stream["event_count"]), int(stream["byte_count"]), int(stream["last_seq"]), bool(stream["truncated"])
    seq = last + 1 if first_seq is None else first_seq
    stored = dropped = 0
    stamp = _now()
    for event_type, body in events:
        event_type, kept = normalize_event(event_type, body)
        encoded = _encode(kept)
        weight = len(encoded.encode("utf-8"))
        if event_type == "truncated" and not truncated:
            # a worker reached the limit before the controller did: its marker is the one marker this attempt keeps
            connection.execute("INSERT INTO activity_events(attempt_id,seq,event_type,recorded_at,body_json) VALUES(?,?,?,?,?)", (attempt_id, seq, "truncated", stamp, encoded))
            count, size, truncated, stored = count + 1, size + weight, True, stored + 1
        elif event_type == "truncated":
            dropped += 1
        elif not truncated and (count >= MAX_EVENTS or size + weight > MAX_BYTES):
            reason = TRUNCATION_REASONS["events"] if count >= MAX_EVENTS else TRUNCATION_REASONS["bytes"]
            marker = _encode({"reason": reason})
            connection.execute("INSERT INTO activity_events(attempt_id,seq,event_type,recorded_at,body_json) VALUES(?,?,?,?,?)", (attempt_id, seq, "truncated", stamp, marker))
            count, size, truncated, stored = count + 1, size + len(marker), True, stored + 1
        elif truncated:
            dropped += 1
        else:
            connection.execute("INSERT INTO activity_events(attempt_id,seq,event_type,recorded_at,body_json) VALUES(?,?,?,?,?)", (attempt_id, seq, event_type, stamp, encoded))
            count, size, stored = count + 1, size + weight, stored + 1
        last = seq
        seq += 1
    connection.execute("UPDATE activity_streams SET event_count=?,byte_count=?,last_seq=?,truncated=?,updated_at=? WHERE attempt_id=?", (count, size, last, int(truncated), stamp, attempt_id))
    return {"stored": stored, "dropped": dropped, "last_seq": last}


class ActivitySink:
    """Records one attempt's activity into ``database`` (the controller's, or a worker's ledger).  Every method is safe to call from the agent's path: it never raises."""

    def __init__(self, database: Any, attempt_id: str, source: str = "local", *, clock: Any = time.monotonic) -> None:
        if source not in SOURCES:
            raise ActivityError("An activity source is local or remote.")
        self.database, self.attempt_id, self.source = database, attempt_id, source
        self.failures = 0
        self._lock = threading.Lock()
        self._clock = clock
        self._text: list[str] = []
        self._text_size = 0
        self._text_since = 0.0

    # ---- the five kinds
    def message(self, text: str) -> None:
        """Agent text arrives in small pieces; they are joined and written when enough has arrived, when something else happens, or on ``flush``."""
        if not isinstance(text, str) or not text:
            return
        pending: list[tuple[str, dict[str, Any]]] = []
        with self._lock:
            if not self._text:
                self._text_since = self._clock()
            self._text.append(text)
            self._text_size += len(text)
            if self._text_size >= MESSAGE_FLUSH_CHARS or self._clock() - self._text_since >= MESSAGE_FLUSH_SECONDS:
                pending = self._take_text(partial=True)
        self._write(pending)

    def command_started(self, command_id: str, command: str) -> None:
        self.record("command_started", {"command_id": command_id, "command": command})

    def command_finished(self, command_id: str, exit_code: int | None, output_sha256: str, output_bytes: int, truncated: bool = False) -> None:
        self.record("command_finished", {"command_id": command_id, "exit_code": exit_code, "output_sha256": output_sha256, "output_bytes": int(output_bytes), "truncated": bool(truncated)})

    def file_changed(self, path: str) -> None:
        self.record("file_changed", {"path": path})

    def check_result(self, command: str, exit_code: int | None, output_sha256: str) -> None:
        self.record("check_result", {"command": command, "exit_code": exit_code, "output_sha256": output_sha256})

    def record(self, event_type: str, body: Mapping[str, Any]) -> None:
        with self._lock:
            pending = self._take_text()
        pending.append((event_type, dict(body)))
        self._write(pending)

    def flush(self) -> None:
        with self._lock:
            pending = self._take_text()
        self._write(pending)

    # ---- internals
    def _take_text(self, *, partial: bool = False) -> list[tuple[str, dict[str, Any]]]:
        """The buffered text as a message.  A *partial* take (the buffer is only due because of its size or age) writes up to a point where redaction cannot be fooled by the split
        (a line end or a space such that redacting the two parts separately gives exactly what redacting the whole gives) and keeps the rest buffered, so a secret that arrives in
        pieces is never cut in the middle.  Only text beyond ``MESSAGE_FORCE_CHARS`` is written without such a point."""
        if not self._text:
            return []
        text = "".join(self._text)
        if partial:
            cut = _safe_cut(text)
            if cut == 0 and len(text) > MESSAGE_FORCE_CHARS:
                cut = MESSAGE_FORCE_CHARS
            if cut == 0:
                self._text_since = self._clock()
                return []
            text, kept = text[:cut], text[cut:]
            self._text, self._text_size, self._text_since = ([kept] if kept else []), len(kept), self._clock()
            return [("message", {"text": text})] if text.strip() else []
        self._text, self._text_size = [], 0
        return [("message", {"text": text})]

    def _write(self, events: list[tuple[str, dict[str, Any]]]) -> None:
        if not events:
            return
        try:
            with self.database.transaction() as connection:
                _append(connection, self.attempt_id, self.source, events)
        except Exception:   # noqa: BLE001 - recording activity must never fail or slow the agent
            self.failures += 1


def _row(row: Any) -> dict[str, Any]:
    return {"seq": int(row["seq"]), "type": row["event_type"], "recorded_at": row["recorded_at"], "body": json.loads(row["body_json"])}


def read_events(database: Any, attempt_id: str, after: int = 0, limit: int = MAX_CHUNK_EVENTS) -> list[dict[str, Any]]:
    """The events after sequence ``after`` (oldest first, at most ``limit``), read from any database that offers ``query``.  A worker uses this to upload from its ledger."""
    limit = max(1, min(int(limit), MAX_PAGE))
    rows = database.query("SELECT seq,event_type,recorded_at,body_json FROM activity_events WHERE attempt_id=? AND seq>? ORDER BY seq LIMIT ?", (attempt_id, max(0, int(after)), limit))
    return [_row(row) for row in rows]


class ActivityStore:
    """The controller's reader and the one door for events a worker uploads."""

    def __init__(self, database: Any) -> None:
        self.db = database

    def events(self, attempt_id: str, after: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        return read_events(self.db, attempt_id, after, min(int(limit), MAX_PAGE))

    def stream_state(self, attempt_id: str) -> dict[str, Any] | None:
        rows = self.db.query("SELECT event_count,byte_count,last_seq,truncated,source,started_at,updated_at FROM activity_streams WHERE attempt_id=?", (attempt_id,))
        if not rows:
            return None
        row = rows[0]
        return {"event_count": int(row["event_count"]), "byte_count": int(row["byte_count"]), "last_seq": int(row["last_seq"]), "truncated": bool(row["truncated"]),
                "source": row["source"], "started_at": row["started_at"], "updated_at": row["updated_at"]}

    def accept_remote_chunk(self, attempt_id: str, first_seq: int, events: list[Mapping[str, Any]]) -> dict[str, Any]:
        """Store a numbered chunk a worker uploaded.

        An exact replay of numbers already stored is acknowledged without a change (``replayed``); a chunk that starts beyond the next expected number raises ``ActivityGap`` (its
        ``expected`` is the number to send); a partly new chunk stores only the new part.  Every event is redacted and capped again here.  Raises ``ActivityError`` for a chunk that is
        malformed, too long (more than 64 events), or for an attempt whose feed is the controller's own (a local agent)."""
        if isinstance(first_seq, bool) or not isinstance(first_seq, int) or first_seq < 1:
            raise ActivityError("An activity chunk starts at sequence 1 or later.")
        if not isinstance(events, list) or not 1 <= len(events) <= MAX_CHUNK_EVENTS:
            raise ActivityError(f"An activity chunk carries between 1 and {MAX_CHUNK_EVENTS} events.")
        prepared: list[tuple[str, dict[str, Any]]] = []
        for item in events:
            if not isinstance(item, Mapping) or item.get("type") not in STORED_TYPES or not isinstance(item.get("body"), Mapping):
                raise ActivityError("An activity event needs a known type and a body.")
            prepared.append(normalize_event(str(item["type"]), item["body"]))
        with self.db.transaction() as connection:
            stream = connection.execute("SELECT last_seq,source FROM activity_streams WHERE attempt_id=?", (attempt_id,)).fetchone()
            if stream is not None and stream["source"] != "remote":
                raise ActivityError("This attempt's activity is recorded by the controller itself, so an uploaded chunk is refused.")
            last = 0 if stream is None else int(stream["last_seq"])
            end = first_seq + len(prepared) - 1
            if first_seq > last + 1:
                raise ActivityGap(last + 1)
            if end <= last:
                return {"accepted": 0, "replayed": True, "next_seq": last + 1}
            fresh = prepared[last + 1 - first_seq:]
            result = _append(connection, attempt_id, "remote", fresh, first_seq=last + 1)
        return {"accepted": result["stored"] + result["dropped"], "replayed": False, "next_seq": result["last_seq"] + 1, "truncated_dropped": result["dropped"]}
