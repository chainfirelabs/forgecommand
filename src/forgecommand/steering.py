"""Directions: a person steering work that is already running (Stage 17c, D-036).

"Add direction" records the person's note on a request, with any new documents, and one decision about what to do with it:

* ``next_step``: keep the running step going; every step that starts afterwards (and the reviewer) is given the direction;
* ``interrupt``: stop the running step now (its partial work is kept exactly as cancellation keeps it), and ask the planner for a corrected plan that includes the direction;
* ``replan``: ask the planner for a corrected plan that includes the direction, without stopping anything yet.

Either the person chose to interrupt, or the planner decided with a structured answer (exactly ``apply`` and ``reason``), or no planner was available and the direction simply
applies at the next step.  A direction never widens authority, never approves anything and never starts a plan: a corrected plan still waits for the person to confirm it.

This module is the store and the vocabulary.  The carrying out lives in ``request_flow``; the planner's question lives in ``answer_model``.  No provider or model name appears here.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from . import __version__
from .errors import ConductorError
from .security import redact_text

MAX_DIRECTION_CHARS = 20_000
MAX_REASON_CHARS = 500
MAX_DIRECTIONS_PER_REQUEST = 50
DECISIONS = ("next_step", "interrupt", "replan")
DECIDERS = ("person", "planner", "controller")
UNUSABLE_REASON = "the planner's answer could not be used"
TIMEOUT_REASON = "the planner did not answer in time"
DIRECTIONS_PACKET_BYTES = 40_000      # what a worker is given of the directions, in UTF-8 bytes (the agent prompt is bounded in bytes, not characters)
DIRECTION_FLOOR_BYTES = 200
SHORTENED_MARK = " ... (shortened; see the request)"
NO_PLANNER_REASON = "no planner was available to decide, so the direction applies at the next step"
PERSON_INTERRUPT_REASON = "you asked to interrupt the running step"


def no_planner_reason(error: BaseException | None) -> str:
    """NO_PLANNER_REASON, with a bounded hint (F-083) when a planner was asked and failed: its fixed failure category, its exit status and what to do, never the tool's own words.

    Only entries that were tried and failed carry a hint; an entry that was skipped (not qualified, cloud off, ...) does not, so the plain reason stays the plain reason."""
    trace = getattr(error, "trace", None)
    for item in reversed(list(getattr(trace, "unavailable", None) or [])):
        if getattr(item, "category", None) is not None:
            return f"{NO_PLANNER_REASON} (the planner {item.connection_id} was asked and failed: {item.words})"[:MAX_REASON_CHARS]
    return NO_PLANNER_REASON
_DIRECTION_ID = re.compile(r"^dir-[0-9a-f]{16}$")

DECISION_WORDS = {
    "next_step": "Applied at the next step: the running step carries on, and every step that starts from now on is given this direction.",
    "interrupt": "The step was started again as a new attempt of the same task, with this direction (a running step is stopped first; what it did so far is kept). The plan and the task's checks are unchanged.",
    "replan": "The planner is preparing a corrected plan that includes this direction. Nothing starts until you confirm that plan, and the running step is not stopped before then.",
}
DECIDED_BY_WORDS = {"person": "you", "planner": "the planner", "controller": "the controller"}


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def clean_note(value: Any) -> str:
    """A direction's text: required, plain text, at most 20,000 characters (tabs and line breaks allowed)."""
    if not isinstance(value, str) or not value.strip() or any(ord(ch) < 32 and ch not in "\n\t\r" for ch in value):
        raise ConductorError(f"A direction must be plain text of 1 to {MAX_DIRECTION_CHARS} characters. Write what the work should do differently, then add it again.")
    text = value.strip()
    if len(text) > MAX_DIRECTION_CHARS:
        raise ConductorError(f"This direction is {len(text)} characters, more than the {MAX_DIRECTION_CHARS} allowed. Shorten it, or put the detail in an attached document, then add it again.")
    return text


def parse_decision(content: Any) -> tuple[str, str, bool]:
    """(apply, reason, usable) from the planner's reply.  The reply must be one JSON object with exactly ``apply`` and ``reason``.

    Anything else (prose, extra fields, an unknown choice, a long or empty reason, bad JSON) is unusable and means ``next_step`` with the fixed reason."""
    unusable = ("next_step", UNUSABLE_REASON, False)
    if not isinstance(content, str):
        return unusable
    text = content.strip()
    fence = re.fullmatch(r"^```[A-Za-z]*\s*(.*?)\s*```$", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    try:
        body = json.loads(text)
    except (ValueError, RecursionError):
        return unusable
    if not isinstance(body, dict) or set(body) != {"apply", "reason"}:
        return unusable
    apply, reason = body["apply"], body["reason"]
    if not isinstance(apply, str) or apply not in DECISIONS or not isinstance(reason, str):
        return unusable
    reason = " ".join(redact_text(reason).split())
    if not reason or len(reason) > MAX_REASON_CHARS:
        return unusable
    return apply, reason, True


def clip_bytes(text: str, limit: int) -> str:
    """``text`` cut to at most ``limit`` UTF-8 bytes, never in the middle of a character."""
    raw = text.encode("utf-8")
    return text if len(raw) <= limit else raw[:max(limit, 0)].decode("utf-8", "ignore")


def packet_directions(rows: list[Mapping[str, Any]], *, limit: int = DIRECTIONS_PACKET_BYTES) -> list[dict[str, Any]]:
    """The directions a worker is given, oldest first, as {"n", "direction"}.  Bounded in UTF-8 **bytes** (a character can be four), and nothing is dropped: when they do
    not all fit, the newest keep as much of their text as the budget allows and the oldest are shortened first, with a note saying so."""
    notes = [str(row["note"]) for row in rows]
    sizes = [len(text.encode("utf-8")) for text in notes]
    budget = max(limit - len(SHORTENED_MARK.encode("utf-8")) * len(rows), 0)
    floors = [min(size, DIRECTION_FLOOR_BYTES) for size in sizes]
    extra = max(budget - sum(floors), 0)
    allowance = list(floors)
    if sum(sizes) > budget:
        for index in range(len(rows) - 1, -1, -1):          # newest first get the room
            give = min(sizes[index] - floors[index], extra)
            allowance[index] += give
            extra -= give
    else:
        allowance = list(sizes)
    out = []
    for row, text, size, room in zip(rows, notes, sizes, allowance):
        shown = text if size <= room else clip_bytes(text, room) + SHORTENED_MARK
        out.append({"n": int(row["sequence"]), "direction": shown})
    return out


def shrink_directions(directions: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """The same directions cut further so that together they take at most about ``limit`` bytes (used when the rest of a worker's prompt leaves less room)."""
    if not directions:
        return directions
    each = max(limit // len(directions) - len(SHORTENED_MARK.encode("utf-8")), 64)
    return [{"n": item["n"], "direction": item["direction"] if len(item["direction"].encode("utf-8")) <= each else clip_bytes(item["direction"], each) + SHORTENED_MARK}
            for item in directions]


def feedback_lines(rows: list[Mapping[str, Any]], *, new: Mapping[str, Any]) -> list[str]:
    """The text the planner is given when a corrected plan is made because of a direction: why, and every direction so far (the new one marked)."""
    lines = ["The person who asked for this work gave a direction while the work was running. Make a corrected plan that follows it."]
    for row in rows[-5:]:
        marker = "New direction" if row["direction_id"] == new["direction_id"] else f"Earlier direction {int(row['sequence'])}"
        lines.append(f"{marker}: {str(row['note'])[:1_400]}")
    return lines[:6]


class Directions:
    """The ``request_directions`` table: add a direction, record its one decision, read them back."""

    def __init__(self, db: Any, clock: Callable[[], datetime] | None = None) -> None:
        self.db = db
        self._clock = clock or (lambda: datetime.now(UTC))

    @staticmethod
    def new_id() -> str:
        return "dir-" + uuid.uuid4().hex[:16]

    def add(self, request_id: str, principal_id: str, note: str, interrupt_requested: bool, *, direction_id: str | None = None, within: Callable[[Any], None] | None = None) -> dict[str, Any]:
        """Add a direction.  ``within`` (FC-33.2) is called with the open write transaction after the row and its audit event are written, so a record that must exist exactly when the direction does
        (the thread message of an approval with direction) is committed with it or not at all."""
        direction_id = direction_id or self.new_id()
        with self.db.transaction() as connection:
            count = connection.execute("SELECT COUNT(*) FROM request_directions WHERE request_id=?", (request_id,)).fetchone()[0]
            if int(count) >= MAX_DIRECTIONS_PER_REQUEST:
                raise ConductorError(f"This request already has {MAX_DIRECTIONS_PER_REQUEST} directions, which is the limit. Describe the remaining work as a new request.")
            sequence = int(connection.execute("SELECT COALESCE(MAX(sequence),0)+1 FROM request_directions WHERE request_id=?", (request_id,)).fetchone()[0])
            connection.execute(
                "INSERT INTO request_directions(direction_id,request_id,sequence,principal_id,note,interrupt_requested,created_at) VALUES(?,?,?,?,?,?,?)",
                (direction_id, request_id, sequence, principal_id, note, 1 if interrupt_requested else 0, _iso(self._clock())))
            self.db.audit(connection, actor=principal_id, event_type="REQUEST_DIRECTION_ADDED", reason="a person gave a direction for work in progress",
                          controller_version=__version__, policy_version="steering-1",
                          details={"request_id": request_id, "direction_id": direction_id, "sequence": sequence, "characters": len(note),
                                   "summary": " ".join(redact_text(note[:160]).split())[:120], "interrupt_requested": bool(interrupt_requested)})
            if within is not None:
                within(connection)
        return self.get(direction_id)

    def decide(self, direction_id: str, decision: str, decided_by: str, reason: str, *, route: str | None = None, **details: Any) -> dict[str, Any]:
        if decision not in DECISIONS or decided_by not in DECIDERS:
            raise ConductorError("That direction decision is not one the controller knows.")
        reason = " ".join(redact_text(reason).split())[:MAX_REASON_CHARS] or "no reason was given"
        with self.db.transaction() as connection:
            row = connection.execute("SELECT request_id,decision FROM request_directions WHERE direction_id=?", (direction_id,)).fetchone()
            if row is None:
                raise ConductorError("That direction is not known.")
            if row["decision"] is not None:
                return self.get(direction_id)   # decided once; the first decision stands
            route = None if route is None else " ".join(str(route).split())[:60] or None
            connection.execute("UPDATE request_directions SET decision=?,decided_by=?,reason=?,decided_at=?,route=? WHERE direction_id=? AND decision IS NULL",
                               (decision, decided_by, reason, _iso(self._clock()), route, direction_id))
            self.db.audit(connection, actor="controller", event_type="REQUEST_DIRECTION_DECIDED",
                          reason=f"the direction will be applied: {decision.replace('_', ' ')}", controller_version=__version__, policy_version="steering-1",
                          details={"request_id": row["request_id"], "direction_id": direction_id, "decision": decision, "decided_by": decided_by, "reason": reason[:300],
                                   **({"route": route} if route else {}), **details})
        return self.get(direction_id)

    def get(self, direction_id: str) -> dict[str, Any]:
        rows = self.db.query("SELECT * FROM request_directions WHERE direction_id=?", (direction_id,))
        if not rows:
            raise ConductorError("That direction is not known.")
        return dict(rows[0])

    def for_request(self, request_id: str) -> list[dict[str, Any]]:
        return [dict(row) for row in self.db.query("SELECT * FROM request_directions WHERE request_id=? ORDER BY sequence", (request_id,))]

    def undecided(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self.db.query("SELECT * FROM request_directions WHERE decision IS NULL ORDER BY created_at")]
