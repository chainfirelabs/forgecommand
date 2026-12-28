"""Fault isolation for controller maintenance phases and recovery rows (FR-01).

One failing row or phase must not stop scheduling, and a persistent fault must not flood the audit trail.
Isolation never turns a refusal into progress: the failing step simply did not happen, so state stays where
it was and the same safety checks run again on the next cycle.
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import UTC, datetime
from typing import Any, Callable, TypeVar

from . import __version__
from .security import redact_text

LOG = logging.getLogger("forgecommand")
T = TypeVar("T")

PHASE_FAULT_EVENT = "CONTROLLER_PHASE_FAULT"
PHASE_FAULT_REPEAT_SECONDS = 3600.0
PHASE_FAULT_MAX_TRACKED = 256
PHASE_FAULT_MESSAGE_LIMIT = 300
OPEN_FAULT_MIN_COUNT = 2           # a fault seen this often (and seen again lately) is shown as still unresolved
_OPEN_FAULTS_LOCK = threading.Lock()   # the notes are written by any thread that records a fault and read by the maintenance loop
_ROW_CORRELATION = ("dispatch_id", "lease_id", "machine_id", "runner_id", "integration_job_id")


class PhaseFaultMixin:
    """Mixed into :class:`Controller`; needs ``self.db`` and ``self.policy``."""

    def record_phase_fault(
        self, phase: str, exc: BaseException, *, subject: str | None = None,
        repository_id: str | None = None, task_id: str | None = None, attempt_id: str | None = None,
        **correlation: Any,
    ) -> bool:
        """Log a fault and write one bounded, correlated audit row; return True when a row was written.

        Repeats of the same fault for the same phase and subject are suppressed for an hour so a persistent
        fault leaves one row (carrying the suppressed count on the next one) instead of one per tick.
        """
        message = redact_text(str(exc))[:PHASE_FAULT_MESSAGE_LIMIT]
        signature = type(exc).__name__  # message text may vary per tick; the type keeps one persistent fault to one row
        key = f"{phase}|{subject or task_id or attempt_id or ''}"
        LOG.warning("controller phase fault phase=%s subject=%s error=%s: %s", phase, subject or task_id or attempt_id or "-",
                    type(exc).__name__, message)
        tracked: dict[str, list[Any]] = self.__dict__.setdefault("_phase_faults", {})
        now = time.monotonic()
        self._note_open_fault(key, phase, subject or task_id or attempt_id or "", type(exc).__name__, message, now)
        previous = tracked.get(key)
        suppressed = 0
        if previous is not None and previous[0] == signature:
            if now - previous[1] < PHASE_FAULT_REPEAT_SECONDS:
                previous[2] += 1
                return False
            suppressed = int(previous[2])
        details = {
            "phase": phase, "subject": (subject or "")[:256], "error_type": type(exc).__name__,
            "error": message, "suppressed_repeats": suppressed,
        }
        linked = {name: value for name, value in correlation.items() if name in _ROW_CORRELATION and value}
        linked["outcome_class"] = "FAILED"
        written = False
        for attempt_correlation in (linked, {"outcome_class": "FAILED"}):
            try:
                with self.db.transaction() as connection:
                    self.db.audit(
                        connection, actor="controller", event_type=PHASE_FAULT_EVENT,
                        reason=f"{phase} failed with {type(exc).__name__}; the controller continues with the next step",
                        controller_version=__version__, policy_version=self.policy.version,
                        repository_id=repository_id, task_id=task_id, attempt_id=attempt_id,
                        details=details, correlation=attempt_correlation,
                    )
                written = True
                break
            except Exception as audit_exc:  # the database itself may be the fault; never raise from isolation
                LOG.warning("could not record phase fault audit phase=%s error=%s", phase, type(audit_exc).__name__)
        if written:
            if len(tracked) >= PHASE_FAULT_MAX_TRACKED:
                tracked.pop(next(iter(tracked)))
            tracked[key] = [signature, now, 0]
        return written

    # A fault that keeps repeating writes one audit row an hour, and once startup recovery has completed nothing else said that the work it holds
    # back is still waiting.  Every occurrence (written or suppressed) is noted here; ``open_faults`` gives the ones seen more than once and seen again
    # recently, which ``serve`` keeps in its maintenance record (so Status and `forgecommand status` show it, and a restart carries it over).
    def _note_open_fault(self, key: str, phase: str, subject: str, error_type: str, message: str, now: float) -> None:
        notes: dict[str, dict[str, Any]] = self.__dict__.setdefault("_open_faults", {})
        stamp = datetime.now(UTC).isoformat(timespec="seconds")
        with _OPEN_FAULTS_LOCK:
            note = notes.get(key)
            if note is None or note["error_type"] != error_type:
                if note is None and len(notes) >= PHASE_FAULT_MAX_TRACKED:
                    notes.pop(next(iter(notes)))
                note = notes[key] = {"phase": phase[:120], "subject": subject[:256], "error_type": error_type[:80], "first_seen_at": stamp, "count": 0}
            note.update(error=message, last_seen_at=stamp, count=int(note["count"]) + 1, seen=now)

    def open_faults(self, resolve_after_seconds: float, *, now: float | None = None) -> list[dict[str, Any]]:
        """The faults seen more than once and seen again within ``resolve_after_seconds``, newest first; older ones are taken as resolved and dropped."""
        notes: dict[str, dict[str, Any]] = self.__dict__.setdefault("_open_faults", {})
        moment = time.monotonic() if now is None else now
        with _OPEN_FAULTS_LOCK:
            for key in [key for key, note in notes.items() if moment - float(note["seen"]) > resolve_after_seconds]:
                del notes[key]
            open_now = [{name: value for name, value in note.items() if name != "seen"} for note in notes.values() if int(note["count"]) >= OPEN_FAULT_MIN_COUNT]
            return sorted(open_now, key=lambda note: str(note.get("last_seen_at") or ""), reverse=True)

    def carry_open_faults(self, faults: Any, *, now: float | None = None) -> None:
        """At start: the faults the previous run left open stay shown until they have not recurred for a full resolve window of this run."""
        notes: dict[str, dict[str, Any]] = self.__dict__.setdefault("_open_faults", {})
        moment = time.monotonic() if now is None else now
        with _OPEN_FAULTS_LOCK:
            for fault in faults if isinstance(faults, list) else []:
                if not isinstance(fault, dict) or not fault.get("phase"):
                    continue
                key = f"{fault['phase']}|{fault.get('subject') or ''}"
                try:
                    count = int(fault.get("count") or OPEN_FAULT_MIN_COUNT)
                except (TypeError, ValueError):
                    count = OPEN_FAULT_MIN_COUNT
                notes.setdefault(key, {"phase": str(fault["phase"])[:120], "subject": str(fault.get("subject") or "")[:256], "error_type": str(fault.get("error_type") or "")[:80],
                                       "error": str(fault.get("error") or "")[:PHASE_FAULT_MESSAGE_LIMIT], "first_seen_at": str(fault.get("first_seen_at") or ""),
                                       "last_seen_at": str(fault.get("last_seen_at") or ""), "count": count, "seen": moment})

    def record_row_fault(self, phase: str, row: Any, exc: BaseException) -> bool:
        """``record_phase_fault`` with identifiers taken from a database row."""
        ids: dict[str, Any] = {}
        try:
            names = set(row.keys())
            ids = {name: row[name] for name in names if name in {"task_id", "attempt_id", "repository_id", *_ROW_CORRELATION}}
        except (AttributeError, TypeError):
            pass
        subject = str(ids.get("task_id") or ids.get("attempt_id") or ids.get("lease_id") or ids.get("integration_job_id") or "")
        return self.record_phase_fault(
            phase, exc, subject=subject or None, repository_id=ids.pop("repository_id", None),
            task_id=ids.pop("task_id", None), attempt_id=ids.pop("attempt_id", None), **ids,
        )

    def isolated_phase(self, phase: str, call: Callable[[], T], *, default: T | None = None) -> T | None:
        """Run one maintenance phase; on failure record it and return ``default`` instead of raising."""
        try:
            result = call()
        except Exception as exc:
            self.record_phase_fault(phase, exc)
            return default
        tracked = self.__dict__.get("_phase_faults")
        if tracked:
            for key in [name for name in tracked if name.startswith(f"{phase}|")]:
                del tracked[key]
        with _OPEN_FAULTS_LOCK:
            notes = self.__dict__.get("_open_faults")
            if notes:      # the phase ran through: its fault is resolved
                for key in [name for name in notes if name.startswith(f"{phase}|")]:
                    del notes[key]
        return result
