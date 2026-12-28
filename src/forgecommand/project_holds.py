"""The pause on a whole work project (FC-31.2, D-090, migration 073): "no further step of any task of this work project starts".

A person pauses a work project when they want everything in it to wait without cancelling anything.  Like the task hold (``task_holds``, FC-22.3) it is a controller-level dispatch control, not a
worker feature: no worker adapter can pause a running agent, so what is running finishes its current step, and nothing new starts until a person resumes.  Planning that is already running may finish;
the tasks of the plan it makes then wait.

* **The ledger.**  ``work_project_holds`` is append-only: a work project is *paused* when its newest event is a HOLD.  Resuming is a RELEASE row.  The triggers refuse UPDATE and DELETE.
* **Independent of the task hold.**  The two ledgers never touch each other.  Releasing a task (``task.release_hold``) or confirming a corrected plan (``task_holds.release_for_plan``) never lifts the
  pause on a work project, and resuming a work project never lifts a person's hold on one task.  A task can be held, paused with its work project, or both, and the read models say which.
* **Where a task belongs.**  A task reaches its work project through its plan: ``plan_nodes`` to ``request_plan_links`` to ``work_project_requests``.  A task that no work project's request made (for
  example one added from the command line) is never paused by this.
* **Where it is checked.**  In the same funnel as the task hold, never by a worker: ``task_holds.refuse_if_held`` also calls ``refuse_if_paused`` (so ``create_attempt``, ``_dispatch_task``, the
  environment saga and the verification starter all refuse), the selection queries of ``dispatch`` skip a paused task silently through ``paused_task_sql``, and the queued-instruction runner skips a
  paused work project through ``paused_project_sql``.  The emergency stop, pause and drain are unchanged and independent.

"Project" in ``INTENT_ACCESS``, ``repositories.paused`` and the queue reason "This project is paused" means a repository and is never reused here: this module always says *work project*.

This module reads and appends; the audit rows (WORK_PROJECT_PAUSED, WORK_PROJECT_RESUMED) are written by the caller in the same transaction.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from .errors import ConductorError
from .evidence import bounded_redacted
from .task_holds import TaskHeld

HOLD, RELEASE = "HOLD", "RELEASE"
MAX_REASON = 500
PAUSED_WORDS = "Paused with its work project"
ARCHIVED_LONG_WORDS = "This task belongs to a work project that is archived, so no new step starts. Unarchive the work project to continue."
PAUSED_LONG_WORDS = ("This task belongs to a work project that a person paused, so no new step starts. Resume the work project to continue; steps already running finish, and nothing is canceled.")
_NEWEST = "p.event_id=(SELECT MAX(event_id) FROM work_project_holds WHERE work_project_id=p.work_project_id)"
# The path from a task to the work project of the request that made it (the same path decisions use).
_TASK_PROJECT = ("SELECT wr.work_project_id FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id "
                 "JOIN work_project_requests wr ON wr.request_id=l.request_id WHERE pn.task_id=")


class ProjectPaused(TaskHeld):
    """A task of a paused work project was asked to start.  A kind of ``TaskHeld``: every place that already waits quietly for a held task waits for a paused one too.  Plain words; nothing was started."""


def paused_task_sql(task_column: str) -> str:
    """An SQL condition that is true when the task named by ``task_column`` (for example ``t.task_id``) belongs to a paused work project; for the selection queries."""
    return (f"EXISTS (SELECT 1 FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id JOIN work_project_requests wr ON wr.request_id=l.request_id "
            f"JOIN work_project_holds p ON p.work_project_id=wr.work_project_id WHERE pn.task_id={task_column} AND p.kind='HOLD' AND {_NEWEST})")


def dormant_task_sql(task_column: str) -> str:
    """FC-32.1a: true when the task belongs to a paused work project, or to one that is archived or deleted (an archived work project is read-only: nothing of it is dispatched, even a finished step a person
    sent back).  Only the dispatch selections use this; the read models keep asking ``paused_task_sql``, because an archived work project is not "paused"."""
    return (f"({paused_task_sql(task_column)} OR EXISTS (SELECT 1 FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id JOIN work_project_requests wr ON wr.request_id=l.request_id "
            f"JOIN work_projects wpj ON wpj.work_project_id=wr.work_project_id WHERE pn.task_id={task_column} AND wpj.state IN ('ARCHIVED','DELETED')))")


def paused_project_sql(project_column: str) -> str:
    """An SQL condition that is true when the work project named by ``project_column`` is paused."""
    return f"EXISTS (SELECT 1 FROM work_project_holds p WHERE p.work_project_id={project_column} AND p.kind='HOLD' AND {_NEWEST})"


def newest(connection: Any, work_project_id: str) -> Any:
    """The newest hold event of a work project (a row), or None."""
    return connection.execute("SELECT event_id,work_project_id,kind,reason,actor,intent_id,created_at FROM work_project_holds WHERE work_project_id=? ORDER BY event_id DESC LIMIT 1",
                              (work_project_id,)).fetchone()


def pause_of(connection: Any, work_project_id: str) -> dict[str, Any] | None:
    """The active pause on a work project as a dict (reason, actor, since, event_id), or None."""
    row = newest(connection, work_project_id)
    if row is None or row["kind"] != HOLD:
        return None
    return {"reason": str(row["reason"]), "actor": str(row["actor"]), "since": str(row["created_at"]), "event_id": int(row["event_id"])}


def is_paused(connection: Any, work_project_id: str) -> bool:
    return pause_of(connection, work_project_id) is not None


def newest_event_id(connection: Any, work_project_id: str) -> int:
    """The id of the newest hold event (0 when there is none): part of what a pause, resume, end or continue is bound to."""
    row = connection.execute("SELECT COALESCE(MAX(event_id),0) FROM work_project_holds WHERE work_project_id=?", (work_project_id,)).fetchone()
    return int(row[0])


def project_of_task(connection: Any, task_id: str) -> str | None:
    """The work project a task belongs to (through its plan and request), or None."""
    row = connection.execute(_TASK_PROJECT + "? LIMIT 1", (task_id,)).fetchone()
    return None if row is None else str(row[0])


def pause_of_task(connection: Any, task_id: str) -> dict[str, Any] | None:
    """The active pause on the work project of a task, with ``work_project_id`` added, or None.  Whether the task itself has ended is for the caller (the read models only ask about live tasks)."""
    project = project_of_task(connection, task_id)
    if project is None:
        return None
    found = pause_of(connection, project)
    return None if found is None else {**found, "work_project_id": project}


def paused_among(connection: Any, task_ids: Iterable[str]) -> dict[str, dict[str, Any]]:
    """The active pauses among some tasks, by task id (a few queries; the Agent Map and the lists use it)."""
    ids = sorted({str(item) for item in task_ids})
    out: dict[str, dict[str, Any]] = {}
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        rows = connection.execute(
            f"SELECT pn.task_id,p.work_project_id,p.reason,p.actor,p.created_at,p.event_id FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id "
            f"JOIN work_project_requests wr ON wr.request_id=l.request_id JOIN work_project_holds p ON p.work_project_id=wr.work_project_id "
            f"WHERE pn.task_id IN ({','.join('?' for _ in chunk)}) AND p.kind='HOLD' AND {_NEWEST}", chunk).fetchall()
        for row in rows:
            out[str(row[0])] = {"work_project_id": str(row[1]), "reason": str(row[2]), "actor": str(row[3]), "since": str(row[4]), "event_id": int(row[5])}
    return out


def refuse_if_paused(connection: Any, task_id: str) -> None:
    """Raise ``ProjectPaused`` when the task belongs to a paused work project.  Called by ``task_holds.refuse_if_held``, the one check every start goes through."""
    if pause_of_task(connection, task_id) is not None:
        raise ProjectPaused(PAUSED_LONG_WORDS)
    project = project_of_task(connection, task_id)      # FC-32.1a: nor does a task of an archived (or deleted) work project
    if project is not None:
        row = connection.execute("SELECT state FROM work_projects WHERE work_project_id=?", (project,)).fetchone()
        if row is not None and row[0] in ("ARCHIVED", "DELETED"):
            raise ProjectPaused(ARCHIVED_LONG_WORDS)


def clean_reason(reason: Any) -> str:
    return " ".join(str(bounded_redacted(str(reason or ""), maximum_string=MAX_REASON * 2)).split())[:MAX_REASON]


def append(connection: Any, work_project_id: str, kind: str, reason: str | None, actor: str, intent_id: str, created_at: str) -> int:
    """Append one event (HOLD or RELEASE) to the ledger and return its id.  The caller audits it in the same transaction."""
    if kind not in {HOLD, RELEASE}:
        raise ConductorError("A work project hold event is a HOLD or a RELEASE.")
    cursor = connection.execute("INSERT INTO work_project_holds(work_project_id,kind,reason,actor,intent_id,created_at) VALUES(?,?,?,?,?,?)",
                                (work_project_id, kind, clean_reason(reason), str(actor)[:200] or "controller", str(intent_id)[:80] or "none", created_at))
    return int(cursor.lastrowid)


def facts(connection: Any, work_project_id: str) -> Mapping[str, Any]:
    return {"hold_event": newest_event_id(connection, work_project_id)}
