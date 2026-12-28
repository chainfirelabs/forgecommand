"""RC-F3d: the per-machine record of shared-folder copies whose bytes did not match their manifest.

A worker that places a copy and finds the bytes do not match the manifest stops the step with cause ``folders_mismatch``.  The job's staged inputs are removed, so the retry
stages the copy again.  Two of those in a row on one machine set a flag, and while it is set the controller sends no folder copies to that machine.  A step that was sent
folders and finished sets the count back to 0.  Only an administrator clears the flag (``admin.machines.clear_folders_flag``), with a reason.
"""
from __future__ import annotations

import sqlite3
from typing import Any

from . import __version__
from .errors import ConductorError

CAUSE = "folders_mismatch"
CLEARED = "FOLDERS_FLAG_CLEARED"
POLICY_VERSION = "folders-flag"
MAX_REASON = 300
NOT_FLAGGED_WORDS = "{machine} has no folders flag set, so there is nothing to clear. Nothing was changed."
THRESHOLD = 2      # (mismatches in a row that set the flag)
FLAG_REASON = "Twice in a row, the copy of a shared folder this machine was sent did not match its manifest."


def record_mismatch(connection: sqlite3.Connection, machine_id: str, now: str, reason: str | None = None) -> bool:
    """Count one mismatch for the machine, in the caller's transaction; True when the flag is set afterwards."""
    connection.execute("INSERT OR IGNORE INTO machine_folders_flags(machine_id) VALUES(?)", (machine_id,))
    connection.execute("UPDATE machine_folders_flags SET consecutive_failures=consecutive_failures+1,last_failure_at=? WHERE machine_id=?", (now, machine_id))
    connection.execute("UPDATE machine_folders_flags SET flagged=1,flagged_at=?,flag_reason=?,cleared_by=NULL,cleared_at=NULL,clear_reason=NULL "
                       "WHERE machine_id=? AND flagged=0 AND consecutive_failures>=?", (now, (reason or FLAG_REASON)[:500], machine_id, THRESHOLD))
    row = connection.execute("SELECT flagged FROM machine_folders_flags WHERE machine_id=?", (machine_id,)).fetchone()
    return bool(row[0])


def record_success(connection: sqlite3.Connection, machine_id: str) -> None:
    """A step that was sent folders finished on the machine: the count goes back to 0.  A set flag stays until an administrator clears it."""
    connection.execute("UPDATE machine_folders_flags SET consecutive_failures=0 WHERE machine_id=? AND consecutive_failures>0", (machine_id,))


class ClearRefused(ConductorError):
    """A plain refusal.  Nothing was changed: no audit row."""


def clear(database: Any, machine_id: str, *, by: str, reason: str, now: str) -> dict[str, Any]:
    """An administrator clears the machine's flag: the count goes to 0, the flag is off, who/when/why are written on the row, and one audit row records it, all in one transaction.
    Raises ``ClearRefused`` (nothing written) when the machine is not flagged or the reason is empty or too long."""
    by, reason = (by or "").strip()[:120], (reason or "").strip()
    if not by:
        raise ClearRefused("Clearing a folders flag must name the person who did it. Nothing was changed.")
    if not reason or len(reason) > MAX_REASON:
        raise ClearRefused(f"Give a reason of 1 to {MAX_REASON} characters. Nothing was changed.")
    with database.transaction() as connection:
        row = connection.execute("SELECT flagged,flag_reason FROM machine_folders_flags WHERE machine_id=?", (machine_id,)).fetchone()
        if row is None or not row[0]:
            raise ClearRefused(NOT_FLAGGED_WORDS.format(machine=machine_id))
        connection.execute("UPDATE machine_folders_flags SET consecutive_failures=0,flagged=0,cleared_by=?,cleared_at=?,clear_reason=? WHERE machine_id=?", (by, now, reason, machine_id))
        database.audit(connection, actor=by, event_type=CLEARED, controller_version=__version__, policy_version=POLICY_VERSION, reason=reason,
                       details={"machine_id": machine_id, "reason": reason, "flag_reason": row[1]}, correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})
    return {"machine_id": machine_id, "cleared_by": by, "cleared_at": now, "reason": reason}


def is_flagged(database: Any, machine_id: str) -> bool:
    """Whether folder copies are kept off the machine, read from the stored row each time."""
    rows = database.query("SELECT flagged FROM machine_folders_flags WHERE machine_id=?", (machine_id,))
    if not rows:
        return False
    try:
        return bool(rows[0]["flagged"])
    except (KeyError, IndexError, TypeError):      # (a row that does not carry the column is no flag: a stand-in database that answers every query with one fixed row)
        return False
