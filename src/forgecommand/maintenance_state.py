"""Whether the running controller is scheduling: startup recovery done, and when the maintenance cycle last completed.

``serve`` runs no scheduling phase until startup recovery has returned once, and retries it every tick.  A recovery that keeps failing (or a
maintenance cycle that hangs) used to stop all scheduling with no sign: health stayed ok and the CONTROLLER_PHASE_FAULT rows were read by
nothing.  ``serve`` now keeps one ``controller_metadata`` row (``maintenance_state``) with whether recovery completed and when the last cycle
completed, so a separate process (``health --probe``, ``status``, the Status page) can tell.  Writes are throttled; reads never raise.
"""
from __future__ import annotations

import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

from .phase_faults import PHASE_FAULT_EVENT

LOG = logging.getLogger("forgecommand")

KEY = "maintenance_state"
RECORD_EVERY_SECONDS = 15.0       # a completed cycle is written at most this often
STALE_FLOOR_SECONDS = 120.0       # a last completed cycle older than max(this, STALE_INTERVALS * interval) means scheduling stopped
STALE_INTERVALS = 30
FAULTS_SHOWN = 3
RESOLVED_FLOOR_SECONDS = 600.0    # a repeating fault not seen again for max(this, STALE_INTERVALS * interval) is taken as resolved


def _now() -> datetime:
    return datetime.now(UTC)


def _parse(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


class Recorder:
    """Held by ``serve``: writes the record on its own thread of control (the maintenance loop).  A failed write is logged, never raised."""

    def __init__(self, db: Any, *, interval_seconds: float, faults: Any = None):
        self.db, self.interval = db, float(interval_seconds)
        self.started_at = _now().isoformat(timespec="seconds")      # (the audit rows' occurred_at form, so "since" compares as text)
        self.recovered = False
        self.last_cycle: str | None = None
        self._written_at = 0.0
        self._faults = faults            # the controller (PhaseFaultMixin): its still-unresolved repeating faults are kept in the record
        self._written_faults: list[tuple[str, str]] = []
        if faults is not None:           # a restart carries over what the previous run left unresolved, until it stops recurring
            try:
                with db.transaction(immediate=False) as connection:
                    previous = read(connection) or {}
                faults.carry_open_faults(previous.get("open_faults"))
            except Exception as exc:  # noqa: BLE001 - the record is advisory
                LOG.warning("the previous maintenance state could not be read: %s", type(exc).__name__)

    def _open_faults(self) -> list[dict[str, Any]]:
        if self._faults is None:
            return []
        try:
            return list(self._faults.open_faults(resolve_after_seconds(self.interval)))[:FAULTS_SHOWN]
        except Exception:  # noqa: BLE001 - the record is advisory
            return []

    def _write(self, **extra: Any) -> None:
        faults = self._open_faults()
        value = {"recovered": self.recovered, "started_at": self.started_at, "last_cycle_completed_at": self.last_cycle,
                 "interval_seconds": self.interval, "written_at": _now().isoformat(), "open_faults": faults, **extra}
        self._written_faults = [(fault["phase"], fault["subject"]) for fault in faults]
        try:
            with self.db.transaction() as connection:
                connection.execute(
                    "INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                    (KEY, json.dumps(value, sort_keys=True), value["written_at"]))
            self._written_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001 - the record is advisory; the loop goes on
            LOG.warning("the maintenance state could not be recorded: %s", type(exc).__name__)

    def recovery(self, recovered: bool) -> None:
        changed = recovered != self.recovered or not self._written_at
        self.recovered = recovered
        if changed or time.monotonic() - self._written_at >= RECORD_EVERY_SECONDS:
            self._write()

    def cycle_completed(self) -> None:
        self.last_cycle = _now().isoformat()
        faults_changed = [(fault["phase"], fault["subject"]) for fault in self._open_faults()] != self._written_faults
        if faults_changed or time.monotonic() - self._written_at >= RECORD_EVERY_SECONDS:
            self._write()

    def stopped(self) -> None:
        self._write(stopped_at=_now().isoformat())


def read(connection: Any) -> dict[str, Any] | None:
    """The record, or None when no controller has written one (or it cannot be read)."""
    try:
        row = connection.execute("SELECT value FROM controller_metadata WHERE key=?", (KEY,)).fetchone()
        value = json.loads(row[0]) if row is not None else None
    except Exception:  # noqa: BLE001 - an unreadable record is treated as absent
        return None
    return value if isinstance(value, dict) else None


def stale_after_seconds(state: dict[str, Any]) -> float:
    try:
        interval = float(state.get("interval_seconds") or 1.0)
    except (TypeError, ValueError):
        interval = 1.0
    return max(STALE_FLOOR_SECONDS, STALE_INTERVALS * interval)


def resolve_after_seconds(interval: float) -> float:
    """A repeating fault not seen again for this long is taken as resolved."""
    return max(RESOLVED_FLOOR_SECONDS, STALE_INTERVALS * float(interval or 0.0))


def open_faults(state: dict[str, Any] | None) -> list[dict[str, str]]:
    """The still-unresolved repeating faults the running controller recorded, bounded and as text."""
    faults = (state or {}).get("open_faults")
    out = []
    for fault in faults if isinstance(faults, list) else []:
        if isinstance(fault, dict) and fault.get("phase"):
            out.append({name: str(fault.get(name) or "")[:300] for name in ("phase", "subject", "error_type", "error", "first_seen_at", "last_seen_at", "count")})
    return out[:FAULTS_SHOWN]


def phase_words(phase: str) -> str:
    """``recover.ingest_active_result`` as words: "ingest active result (during startup recovery)"."""
    head, _, rest = str(phase).partition(".")
    words = (rest or head).replace(".", " ").replace("_", " ").strip()
    where = {"recover": " (during startup recovery)", "maintenance": " (in the maintenance cycle)"}.get(head, "") if rest else ""
    return f"{words}{where}"


def assess(state: dict[str, Any] | None, *, now: datetime | None = None) -> tuple[str, str | None]:
    """``("ok"|"recovery_incomplete"|"stale"|"stopped"|"absent", sentence)``: the sentence says, in plain words, why nothing is being scheduled."""
    if state is None:
        return "absent", None
    if state.get("stopped_at"):
        return "stopped", None
    moment = now or _now()
    if not state.get("recovered"):
        since = _parse(state.get("started_at"))
        when = f" since {since.isoformat(timespec='seconds')}" if since else ""
        return "recovery_incomplete", (f"Startup recovery has not completed{when}, so the controller schedules no work; it retries every cycle.")
    last = _parse(state.get("last_cycle_completed_at")) or _parse(state.get("written_at"))
    if last is None:
        return "ok", None
    age = (moment - last).total_seconds()
    if age > stale_after_seconds(state):
        return "stale", (f"The controller's maintenance cycle last completed at {last.isoformat(timespec='seconds')} ({int(age)} seconds ago), "
                         "so no work is being scheduled.")
    return "ok", None


def recent_faults(connection: Any, state: dict[str, Any] | None, *, limit: int = FAULTS_SHOWN) -> list[dict[str, str]]:
    """The newest CONTROLLER_PHASE_FAULT rows since this controller started: phase, error type, bounded message, time."""
    since = str((state or {}).get("started_at") or "")
    try:
        rows = connection.execute(
            "SELECT occurred_at,details_json FROM audit_events WHERE event_type=? AND occurred_at>=? ORDER BY audit_id DESC LIMIT ?",
            (PHASE_FAULT_EVENT, since, int(limit))).fetchall()
    except Exception:  # noqa: BLE001
        return []
    out = []
    for row in rows:
        try:
            details = json.loads(row[1] or "{}")
        except (TypeError, ValueError):
            details = {}
        details = details if isinstance(details, dict) else {}
        out.append({"occurred_at": str(row[0]), "phase": str(details.get("phase") or "")[:120],
                    "error_type": str(details.get("error_type") or "")[:80], "error": str(details.get("error") or "")[:300]})
    return out
