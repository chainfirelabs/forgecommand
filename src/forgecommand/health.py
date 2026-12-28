"""Read-only liveness/readiness probe for container and Kubernetes exec probes.

``probe`` never creates, migrates, or writes anything: it opens the controller
database read-only, requires the schema version this release expects, runs
SQLite's quick integrity check, and (optionally) confirms that a live
``serve`` process owns the controller lock.  It returns one plain line.
"""
from __future__ import annotations

import os
import socket
import sqlite3
from pathlib import Path

from .config import Settings
from .controller_lock import lock_is_held, lock_path_for, read_lock_owner
from .database import CURRENT_SCHEMA_VERSION, read_only_connection
from . import maintenance_state
from .errors import ConductorError


def _controller_running(state_dir: Path) -> str | None:
    """Return a problem description, or None when a live serve process owns the lock."""
    if not lock_path_for(state_dir).is_file():
        return "no controller has started in this state directory yet"
    owner = read_lock_owner(state_dir)
    if lock_is_held(state_dir) is False:
        return "no process currently holds the controller lock (the owner record is left over from a stopped controller)"
    if not owner or owner.get("purpose") != "serve" or not isinstance(owner.get("pid"), int):
        return "no running controller is recorded as the owner of the controller lock"
    if owner.get("hostname") != socket.gethostname():
        return "the controller lock was recorded by a different host or container"
    try:
        os.kill(owner["pid"], 0)
    except ProcessLookupError:
        return f"the recorded controller process {owner['pid']} is no longer running"
    except PermissionError:
        pass  # The process exists but is owned by someone else.
    return None


def probe(root: str | Path, *, require_controller: bool = False) -> tuple[bool, str]:
    """Return (healthy, one-line message).  Never raises for an unhealthy controller."""
    try:
        settings = Settings.from_root(root)
        database = Path(settings.database).expanduser().resolve()
        if not database.is_file():
            return False, f"unhealthy: no controller database at {database}; the controller has not initialized its state yet"
        with read_only_connection(database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=True) as connection:
            connection.execute("SELECT 1").fetchone()
            scheduling = maintenance_state.read(connection)
            faults = maintenance_state.recent_faults(connection, scheduling, limit=1)
        running = _controller_running(database.parent)
        if require_controller and running:
            return False, f"unhealthy: {running}"
        if running is None:      # REL-05: a live controller that is not scheduling (recovery failing, or the cycle stopped) is not ready
            value, sentence = maintenance_state.assess(scheduling)
            if value in {"recovery_incomplete", "stale"}:
                fault = f" Last fault: {faults[0]['phase']} {faults[0]['error_type']}: {faults[0]['error']}" if faults else ""
                return False, f"unhealthy: {sentence}{fault}"[:600]
        return True, f"ok: schema {CURRENT_SCHEMA_VERSION}, integrity quick_check passed, rollout {settings.rollout_mode}"
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return False, f"unhealthy: {str(exc)[:300]}"
