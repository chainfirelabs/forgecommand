"""Acknowledging failed worker runtimes (FR-33).

A FAILED worker runtime row is permanent evidence: it is never deleted or edited.  Counting every failure
ever recorded would keep the operator state at NEEDS_OPERATOR_ACTION forever, so an operator can acknowledge a
failure ("I have seen it; its preserved result was handled").  The acknowledgement is one audit event per runner
(``RUNTIME_FAILURE_ACKNOWLEDGED``); a runtime is *unacknowledged* while no such event names it.  Nothing about the
runtime row, its result, or its task changes, so no recoverable evidence is lost and no schema change is needed.
"""
from __future__ import annotations

from typing import Any

ACK_EVENT = "RUNTIME_FAILURE_ACKNOWLEDGED"
ALL_TARGET = "all"
MAX_ACKNOWLEDGE_BATCH = 500

# A failed runtime with no acknowledgement event for the same task and runner.  ``r`` is runtime_runs.
UNACKNOWLEDGED_WHERE = (
    "r.state='FAILED' AND NOT EXISTS ("
    f"SELECT 1 FROM audit_events a WHERE a.event_type='{ACK_EVENT}' AND a.task_id=r.task_id AND a.runner_id=r.runner_id)"
)


def count_unacknowledged(connection: Any) -> int:
    return int(connection.execute(f"SELECT COUNT(*) FROM runtime_runs r WHERE {UNACKNOWLEDGED_WHERE}").fetchone()[0])


def list_unacknowledged(connection: Any, *, limit: int = 20) -> list[dict[str, Any]]:
    rows = connection.execute(
        f"SELECT r.runner_id,r.task_id,r.attempt_id,r.state,r.completed_at FROM runtime_runs r WHERE {UNACKNOWLEDGED_WHERE} "
        "ORDER BY r.completed_at DESC,r.runner_id DESC LIMIT ?", (int(limit),)).fetchall()
    return [{"runner_id": row[0], "task_id": row[1], "attempt_id": row[2], "state": row[3], "completed_at": row[4]} for row in rows]


def acknowledge_runtime_failures(database: Any, *, target: str, actor: str, reason: str,
                                 controller_version: str, policy_version: str) -> dict[str, Any]:
    """Acknowledge one failed runtime (``target`` is its runner ID) or every unacknowledged one (``all``).

    Idempotent: an already-acknowledged or unknown runner acknowledges nothing and says so.  The selection and the
    audit rows are written in one transaction, so two concurrent acknowledgements cannot double-record a runner.
    """
    from .errors import ConductorError
    with database.transaction() as connection:
        if target == ALL_TARGET:
            rows = connection.execute(
                f"SELECT r.runner_id,r.task_id,r.attempt_id FROM runtime_runs r WHERE {UNACKNOWLEDGED_WHERE} "
                "ORDER BY r.completed_at,r.runner_id LIMIT ?", (MAX_ACKNOWLEDGE_BATCH,)).fetchall()
        else:
            known = connection.execute("SELECT state FROM runtime_runs WHERE runner_id=?", (target,)).fetchone()
            if known is None:
                raise ConductorError(f"runner {target!r} is not known to this controller; nothing was acknowledged")
            if known[0] != "FAILED":
                raise ConductorError(f"runner {target!r} has not failed (it is {known[0]}); only failed runtimes can be acknowledged")
            rows = connection.execute(
                f"SELECT r.runner_id,r.task_id,r.attempt_id FROM runtime_runs r WHERE r.runner_id=? AND {UNACKNOWLEDGED_WHERE}", (target,)).fetchall()
        for runner_id, task_id, attempt_id in rows:
            database.audit(
                connection, actor=actor, event_type=ACK_EVENT, reason=reason, controller_version=controller_version,
                policy_version=policy_version, task_id=task_id,
                details={"runner_id": runner_id, "attempt_id": attempt_id, "note": "the failed runtime and its preserved result were not changed"},
                correlation={"runner_id": runner_id})
    acknowledged = [str(row[0]) for row in rows]
    return {"acknowledged": acknowledged, "count": len(acknowledged),
            "remaining_unacknowledged": count_unacknowledged_database(database)}


def count_unacknowledged_database(database: Any) -> int:
    return int(database.query(f"SELECT COUNT(*) FROM runtime_runs r WHERE {UNACKNOWLEDGED_WHERE}")[0][0])
