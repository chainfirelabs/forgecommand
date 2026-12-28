"""The hard purge of a deleted work project (FC-32.1a, D-092): the one thing that deletes work-project rows.

A person deletes a work project and can recover it until ``deleted_at`` plus ``retention_days`` (``projects.WorkProjects.purge_due``).  After that date an administrator may purge it, through the
optional retention class ``work_projects`` (``gc plan``, then ``gc apply`` with the plan's digest; ``retention.py``).  The class is disabled unless the operator enables it, the page offers no
purge, and nothing else calls this module.

* **What a purge removes** (``TABLES``, in this order, each project's rows only): the directory grants (FC-32.2), the decisions and their events, the record of the files queued instructions held (FC-32.3), the queued instructions and their events, the thread, the plan links, the request
  links, the repository links, the pause ledger, the project's event history, its members' event history, and the member rows (owner included).  Migration 074 lets exactly these deletes through, and only while an unfinished ``work_project_purges`` row
  exists for the project; that row can be created only for a project that is DELETED and past its recovery date.
* **What it keeps.**  The ``work_projects`` row stays as a *tombstone* (named "Purged project", state DELETED, ``deleted_at`` kept, so the audit trail still names an id that exists) and the
  ``work_project_purges`` row (counts of what was removed); no other row of the project remains in any work-project table.  Requests, tasks, attempts, commits and the audit log are never touched: they
  have their own retention (what the audit log recorded about the project stays in it), and the request files keep naming the purged project.
* **Documents (FC-32.3).**  The files attached to the project's requests and the uploads its queued instructions held go with it: an attached document's row is marked removed (the row is the record that it
  existed, exactly as when a request is removed) and an upload that was never attached is deleted; in the same transaction.  After the commit the stored files that no live row uses any more are deleted (a file
  another project's document shares is kept).  The count is in the audit row as ``documents``.
* **One transaction for each project.**  The ledger row, the deletes, the tombstone, the audit row and the ledger's finish are one transaction: a failure leaves the project exactly as it was.
* **Judged again.**  The plan names a project by id and by an identity digest (its deletion time, its retention period, its newest activity and the row count of every table).  The purge recomputes
  both under the write lock and refuses a project that was recovered, changed or purged since the plan.
* **Never text.**  Plans, audit rows and ledger counts carry ids, dates and numbers only: no project name and no message text.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from . import __version__
from .database import Database
from .errors import ConductorError
from .projects import TOMBSTONE_NAME, WorkProjects

POLICY = "retention"
# (table, how its rows reach the project): "direct" has a work_project_id column; the others reach it through their parent row.  The order satisfies the foreign keys (children first).
TABLES: tuple[tuple[str, str], ...] = (
    ("task_name_allocations", "work_project_id=?"),
    ("project_path_grants", "work_project_id=?"),
    ("decision_events", "decision_id IN (SELECT decision_id FROM decisions WHERE work_project_id=?)"),
    ("decisions", "work_project_id=?"),
    ("project_instruction_documents", "instruction_id IN (SELECT instruction_id FROM project_instructions WHERE work_project_id=?)"),
    ("project_instruction_events", "instruction_id IN (SELECT instruction_id FROM project_instructions WHERE work_project_id=?)"),
    ("project_instructions", "work_project_id=?"),
    ("project_messages", "work_project_id=?"),
    ("work_project_plans", "work_project_id=?"),
    ("work_project_requests", "work_project_id=?"),
    ("work_project_repositories", "work_project_id=?"),
    ("work_project_holds", "work_project_id=?"),
    ("work_project_events", "work_project_id=?"),
    ("work_project_member_events", "work_project_id=?"),
    ("work_project_members", "work_project_id=?"),
)


class PurgeRefused(ConductorError):
    """The project is not purged (it was recovered, changed, is not past its date or is already purged); nothing was changed."""


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def row_counts(connection: sqlite3.Connection, work_project_id: str) -> dict[str, int]:
    """How many rows of each purgeable table belong to the project (numbers only)."""
    return {table: int(connection.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", (work_project_id,)).fetchone()[0]) for table, where in TABLES}


def identity(row: sqlite3.Row, counts: dict[str, int]) -> str:
    """What the plan is bound to for one project: when it was deleted, for how long it is kept, its newest activity and its row counts.  No name, no text."""
    body = json.dumps({"deleted_at": row["deleted_at"], "retention_days": int(row["retention_days"]), "last_activity_at": row["last_activity_at"], "counts": counts}, sort_keys=True)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _grace(days: int) -> timedelta:
    return timedelta(days=max(0, int(days)))


def candidates(connection: sqlite3.Connection, now: datetime, grace_days: int = 0) -> list[dict[str, Any]]:
    """Every deleted, not yet purged project with its purge date and, when that date and the policy's extra days (``min_age_days`` of the class) have passed, its row counts and identity (read only).  Newest
    deletion last."""
    found: list[dict[str, Any]] = []
    for row in connection.execute("SELECT * FROM work_projects p WHERE p.state='DELETED' AND p.deleted_at IS NOT NULL AND NOT EXISTS ("
                                  "SELECT 1 FROM work_project_purges u WHERE u.work_project_id=p.work_project_id) ORDER BY p.deleted_at, p.work_project_id").fetchall():
        due = WorkProjects.purge_due(row)
        item: dict[str, Any] = {"work_project_id": str(row["work_project_id"]), "purge_on": due, "due": due is not None and due <= _stamp(now - _grace(grace_days))}
        if item["due"]:
            counts = row_counts(connection, str(row["work_project_id"]))
            item.update({"rows": counts, "identity": identity(row, counts)})
        found.append(item)
    return found


DOCUMENTS_OF_PROJECT = ("SELECT document_id,digest,text_digest,request_id FROM request_documents WHERE removed_at IS NULL AND (request_id IN (SELECT request_id FROM work_project_requests WHERE work_project_id=?) "
                        "OR document_id IN (SELECT l.document_id FROM project_instruction_documents l JOIN project_instructions i ON i.instruction_id=l.instruction_id WHERE i.work_project_id=?))")


def _remove_documents(connection: sqlite3.Connection, work_project_id: str, stamp: str) -> tuple[int, list[str]]:
    """In the purge transaction: mark the project's attached documents removed and delete the uploads it held that were never attached.  Returns the count and the digests whose files may now be unused."""
    rows = connection.execute(DOCUMENTS_OF_PROJECT, (work_project_id, work_project_id)).fetchall()
    digests: list[str] = []
    for row in rows:
        if row["request_id"] is None:
            connection.execute("DELETE FROM request_documents WHERE document_id=? AND request_id IS NULL", (row["document_id"],))
        else:
            connection.execute("UPDATE request_documents SET removed_at=?,removed_reason=? WHERE document_id=? AND removed_at IS NULL", (stamp, "the work project was purged", row["document_id"]))
        digests += [str(row["digest"])] + ([str(row["text_digest"])] if row["text_digest"] else [])
    return len(rows), digests


def purge(database: Database, work_project_id: str, *, expected_identity: str, plan_digest: str, actor: str, now: datetime, grace_days: int = 0, documents: Any = None) -> dict[str, int]:
    """Purge one deleted work project past its recovery date (and the policy's extra days), in one transaction.  Returns the number of rows removed from each table.  Raises ``PurgeRefused`` (and changes
    nothing) when the project is not deleted, is not past its date, was purged already, or no longer matches the plan.  ``documents`` (a ``Documents``) deletes the stored files that no live
    document uses any more once the purge is committed; without it the periodic sweep removes them as unreferenced files."""
    started = _stamp(now)
    with database.transaction() as connection:
        row = connection.execute("SELECT * FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone()
        if row is None or row["state"] != "DELETED" or row["deleted_at"] is None:
            raise PurgeRefused("The project is not deleted any more (it was recovered, or it never was deleted), so it was kept.")
        if connection.execute("SELECT 1 FROM work_project_purges WHERE work_project_id=?", (work_project_id,)).fetchone() is not None:
            raise PurgeRefused("The project was purged already, so nothing was changed.")
        due = WorkProjects.purge_due(row)
        if due is None or due > _stamp(now - _grace(grace_days)):
            raise PurgeRefused("The project is not past its recovery date, so it was kept.")
        before = row_counts(connection, work_project_id)
        if identity(row, before) != expected_identity:
            raise PurgeRefused("The project changed since the plan was made, so it was kept. Run the plan again.")
        purge_id = "pg-" + secrets.token_hex(8)
        connection.execute("INSERT INTO work_project_purges(purge_id,work_project_id,due_at,planned_digest,actor,started_at) VALUES(?,?,?,?,?,?)",
                           (purge_id, work_project_id, due, plan_digest, actor[:200], started))
        removed: dict[str, int] = {}
        document_count, digests = _remove_documents(connection, work_project_id, started)
        for table, where in TABLES:
            removed[table] = connection.execute(f"DELETE FROM {table} WHERE {where}", (work_project_id,)).rowcount
        if removed != before:      # (cannot happen inside one write transaction; checked so that a surprise rolls everything back)
            raise PurgeRefused("The project's rows changed while it was purged, so nothing was changed. Run the plan again.")
        connection.execute("UPDATE work_projects SET name=? WHERE work_project_id=?", (TOMBSTONE_NAME, work_project_id))
        database.audit(connection, actor=actor, event_type="WORK_PROJECT_PURGED", reason="a deleted work project past its recovery date was purged", controller_version=__version__, policy_version=POLICY,
                       details={"work_project_id": work_project_id, "purge_id": purge_id, "plan_digest": plan_digest, "due_at": due, "removed": removed, "documents": document_count}, correlation={"outcome_class": "SUCCEEDED"})
        connection.execute("UPDATE work_project_purges SET finished_at=?,counts_json=? WHERE purge_id=?", (started, json.dumps(removed, sort_keys=True), purge_id))
    if documents is not None and digests:
        try:
            documents.forget_files(digests)
        except Exception:      # noqa: BLE001 - the purge is committed; an unreferenced file is removed by the next sweep
            pass
    return removed
