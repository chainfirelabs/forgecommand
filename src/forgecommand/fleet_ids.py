"""Fleet id availability and the next-free-id suggestion (D-016).

A Fleet id is taken only while that Fleet is the ACTIVE one: the newest ``fleet_activation_events`` row is an ACTIVATED event
for it (the same rule ``fleet list`` and the controller's active Fleet use).  Every other id, whether never activated,
failed qualification, deactivated, or superseded by another Fleet's activation, is reusable: importing a different manifest
under it records a new version.  These helpers are pure over a read-only SQLite connection and never write.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

FLEET_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_SUFFIX = re.compile(r"^(?P<base>.+?)-(?P<number>[0-9]{3,})$")


def is_valid_fleet_id(value: Any) -> bool:
    return isinstance(value, str) and FLEET_ID_PATTERN.fullmatch(value) is not None


def suggest_fleet_id(requested: str, existing: Mapping[str, int] | set[str] | frozenset[str], active: str | None) -> str:
    """``<base>-NNN``: ``base`` is ``requested`` without a trailing ``-NNN`` (3+ digits); NNN is one more than the largest
    numeric suffix among the existing ids with that base (0 when there is none), zero-padded to three digits, skipping the
    active id.  The result always satisfies the Fleet id pattern (a long base is shortened)."""
    match = _SUFFIX.fullmatch(requested)
    base = match.group("base") if match else requested
    pattern = re.compile(re.escape(base) + r"-(?P<number>[0-9]{3,})")
    numbers = [int(found.group("number")) for item in existing if (found := pattern.fullmatch(item))]
    number = max(numbers, default=0) + 1
    while True:
        suffix = f"-{number:03d}"
        candidate = base[: 63 - len(suffix)].rstrip("-") + suffix
        if candidate != active and candidate not in existing:
            return candidate
        number += 1


def fleet_directory(connection: Any) -> tuple[dict[str, int], str | None]:
    """``({fleet_id: version count}, active fleet id or None)`` from one read-only connection."""
    versions = {str(row[0]): int(row[1]) for row in connection.execute("SELECT fleet_id,COUNT(*) FROM fleet_manifests GROUP BY fleet_id")}
    head = connection.execute("SELECT event_type,fleet_id FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
    active = str(head[1]) if head is not None and str(head[0]) == "ACTIVATED" else None
    return versions, active


def taken_message(fleet_id: str, suggested: str) -> str:
    return (f"Fleet '{fleet_id}' is active and taken, so a different manifest cannot be imported under it. "
            f"Use the next free id '{suggested}' (or deactivate '{fleet_id}' first).")


def describe_fleet_id(fleet_id: str, versions: Mapping[str, int], active: str | None) -> dict[str, Any]:
    """The ``fleet check-id`` answer for one id."""
    count = int(versions.get(fleet_id, 0))
    state = "ACTIVE" if active == fleet_id else ("INACTIVE" if count else "UNUSED")
    available = state != "ACTIVE"
    suggested = None if available else suggest_fleet_id(fleet_id, versions, active)
    if state == "UNUSED":
        message = f"Fleet id '{fleet_id}' is free: no Fleet has used it."
    elif state == "INACTIVE":
        message = (f"Fleet id '{fleet_id}' is not active ({count} earlier version{'s' if count != 1 else ''}), so it can be reused: importing a "
                   "different manifest under it records a new version; qualifications stay with the version they were recorded for.")
    else:
        message = taken_message(fleet_id, str(suggested))
    return {"fleet_id": fleet_id, "available": available, "state": state, "versions": count, "suggested_id": suggested, "message": message}
