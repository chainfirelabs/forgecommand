from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta

from .database import Database, utc_now
from .errors import ConductorError


# P6-05: heartbeats are liveness evidence, never read for decisions (the lease row carries last_heartbeat and lease_expires).  A row is kept only when the lease's
# activity or source changes, and only the newest rows of each lease are kept, so the table stays bounded however long a worker runs.
HEARTBEAT_ROWS_KEPT_PER_LEASE = 50


def prune_ended_heartbeats(connection: sqlite3.Connection) -> int:
    """Delete heartbeat rows whose lease is neither ACTIVE nor SUSPENDED (a lease row that is missing counts as ended); returns how many.  Runs in the caller's write transaction."""
    return connection.execute(
        "DELETE FROM heartbeats WHERE lease_id NOT IN (SELECT lease_id FROM leases WHERE state IN ('ACTIVE','SUSPENDED'))",
    ).rowcount


class LeaseManager:
    def __init__(self, database: Database):
        self.db = database

    def heartbeat(
        self, lease_id: str, activity: str, source: str, details: dict | None = None,
        renewal_seconds: int = 300,
    ) -> None:
        if activity not in {"thinking", "tools", "awaiting_inference", "idle", "blocked"}:
            raise ConductorError(f"unknown heartbeat activity: {activity}")
        now = utc_now()
        with self.db.transaction() as connection:
            lease = connection.execute("SELECT state FROM leases WHERE lease_id=?", (lease_id,)).fetchone()
            if lease is None or lease["state"] != "ACTIVE":
                raise ConductorError("heartbeat rejected for non-active lease")
            expires = (datetime.now(UTC) + timedelta(seconds=renewal_seconds)).isoformat(timespec="seconds")
            connection.execute(
                "UPDATE leases SET last_heartbeat=?,lease_expires=? WHERE lease_id=?",
                (now, expires, lease_id),
            )
            newest = connection.execute(
                "SELECT activity,source FROM heartbeats WHERE lease_id=? ORDER BY heartbeat_id DESC LIMIT 1", (lease_id,),
            ).fetchone()
            if newest is not None and (newest["activity"], newest["source"]) == (activity, source):
                return          # steady activity: the lease row above is the renewal; no new row
            connection.execute(
                "INSERT INTO heartbeats(lease_id,observed_at,activity,source,details_json) VALUES(?,?,?,?,?)",
                (lease_id, now, activity, source, json.dumps(details or {}, sort_keys=True)),
            )
            connection.execute(
                "DELETE FROM heartbeats WHERE lease_id=? AND heartbeat_id NOT IN "
                "(SELECT heartbeat_id FROM heartbeats WHERE lease_id=? ORDER BY heartbeat_id DESC LIMIT ?)",
                (lease_id, lease_id, HEARTBEAT_ROWS_KEPT_PER_LEASE),
            )

    def stale(self, threshold_seconds: int) -> list[str]:
        cutoff = (datetime.now(UTC) - timedelta(seconds=threshold_seconds)).isoformat(timespec="seconds")
        return [row["lease_id"] for row in self.db.query(
            "SELECT lease_id FROM leases WHERE state='ACTIVE' AND last_heartbeat<? ORDER BY lease_id", (cutoff,),
        )]
