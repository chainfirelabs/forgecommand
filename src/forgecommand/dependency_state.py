"""Which steps a step still waits for, and the commit each finished one provides (D-042, Stage 17b.3b, F-092).

Ordinarily a step may start when every step it depends on is ACCEPTED, and then it starts from the repository's default branch, which holds the accepted work.  In SHADOW mode an
approved change is never merged and its step never becomes ACCEPTED, so a step that depends on it would wait for ever.  This module is the one place that decides, from the
controller's own records only (never a worker's or a model's words):

* ``accepted``: the step is ACCEPTED and its accepted commit is recorded (the rule outside SHADOW mode, unchanged);
* ``approved``: in SHADOW mode only, a person approved the step's change and that approval is still the current one (the step still waits for that decision, its candidate is
  still the commit that was approved, and the approval has not been replaced by a newer decision).  The dependent step builds on that approved commit;
* ``reviewed``: a step of a set of work across a group's repositories (D-041) whose change passed the controller's isolated integration (checks and all) and its automated review and now waits for the one decision on the whole set.
  A step that depends on it, in the same repository, starts from that change (the set decision covers each repository's complete change).

A dependency that is none of these is unmet.  Nothing here writes; the callers (the scheduler's readiness pass, attempt creation, the queue reason words) use the same answer.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .evidence import bounded_redacted

REVIEW_STATES = frozenset({"HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED"})
ACCEPTED, APPROVED, REVIEWED = "accepted", "approved", "reviewed"


@dataclass(frozen=True)
class Dependency:
    """One step another step depends on: its state, how it is satisfied (``None`` when it is not) and the commit it provides."""
    task_id: str
    state: str
    repository_id: str
    kind: str | None
    commit: str | None
    title: str = ""

    @property
    def met(self) -> bool:
        return self.kind is not None


def candidate_attempt(connection: Any, task_id: str) -> tuple[str, str] | None:
    """``(attempt_id, commit)`` of the step's newest attempt and the commit a person is asked to approve for it (its branch head, else the attempt's result commit), from one query; ``None`` when there is no attempt or no commit."""
    row = connection.execute(
        "SELECT a.attempt_id,b.head_sha,a.result_commit_sha FROM attempts a LEFT JOIN branches b ON b.attempt_id=a.attempt_id WHERE a.task_id=? ORDER BY a.attempt_number DESC LIMIT 1",
        (task_id,)).fetchone()
    if row is None or not (row[1] or row[2]):
        return None
    return str(row[0]), str(row[1] or row[2])


def candidate_commit(connection: Any, task_id: str) -> str | None:
    """The commit a person is asked to approve for a step: its newest attempt's branch head, else the attempt's result commit (what ``approved_change`` names)."""
    found = candidate_attempt(connection, task_id)
    return None if found is None else found[1]


def approval_is_current(connection: Any, task_id: str, approved_sha: str | None) -> bool:
    """True when ``approved_sha`` is the commit of the step's current approval: the step still waits at its decision, a person's approval is recorded since it got there, and the
    step's candidate has not changed since (a rejected, reworked or replaced change is never mistaken for the approved one)."""
    if not approved_sha:
        return False
    from . import operator_state
    row = connection.execute("SELECT state FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if row is None or str(row[0]) not in REVIEW_STATES:
        return False
    if operator_state.approval_record(connection, task_id) is None:
        return False
    return candidate_commit(connection, task_id) == approved_sha


def approval_binding(connection: Any, task_id: str) -> dict[str, str] | None:
    """The attempt and commit a person's current SHADOW approval named, ``{"attempt_id", "candidate_sha"}``, or ``None``.

    Only an approval that still holds counts (``approval_is_current``) and whose recorded names are the step's newest attempt and the commit its candidate is now: a new attempt, a moved branch head, a
    step that went back to its decision, an older approval written before the names were kept, and details that cannot be read all give ``None``, never an error.  What a later write to a person's folder
    is allowed to write is exactly this, and nothing a worker said."""
    from . import operator_state
    record = operator_state.approval_record(connection, task_id)
    if record is None:
        return None
    try:
        details = json.loads(record[3])
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(details, dict):
        return None
    attempt_id, sha = details.get("attempt_id"), details.get("candidate_sha")
    if not (isinstance(attempt_id, str) and attempt_id and isinstance(sha, str) and sha):
        return None
    if candidate_attempt(connection, task_id) != (attempt_id, sha) or not approval_is_current(connection, task_id, sha):
        return None
    return {"attempt_id": attempt_id, "candidate_sha": sha}


def simulated(connection: Any, task_id: str, commit: str) -> bool:
    """True when the controller's own isolated integration of the step's newest attempt passed (checks and all) for exactly ``commit``.  A step reaches its decision state by other roads too
    (a machine was lost, a reconciliation), and none of them is proof that the change passed its checks."""
    row = connection.execute(
        "SELECT j.status,j.candidate_sha FROM attempts a JOIN integration_jobs j ON j.attempt_id=a.attempt_id WHERE a.task_id=? "
        "ORDER BY a.attempt_number DESC, j.created_at DESC LIMIT 1", (task_id,)).fetchone()
    return row is not None and str(row[0]) == "SIMULATED" and str(row[1]) == commit


def set_member(connection: Any, task_id: str) -> dict[str, Any] | None:
    """The set of work across a group's repositories a step belongs to (the member's plan in force or an earlier version of it), else ``None``."""
    row = connection.execute(
        "SELECT m.set_id,m.repository_id,m.version,m.objective_plan_id,s.group_id,s.request_id,"
        "(SELECT MAX(version) FROM work_set_members x WHERE x.set_id=m.set_id AND x.repository_id=m.repository_id) newest "
        "FROM plan_nodes pn JOIN work_set_members m ON m.objective_plan_id=pn.plan_id JOIN work_sets s ON s.set_id=m.set_id WHERE pn.task_id=?", (task_id,)).fetchone()
    if row is None:
        return None
    return {"set_id": str(row[0]), "repository_id": str(row[1]), "version": int(row[2]), "objective_plan_id": str(row[3]), "group_id": str(row[4]),
            "request_id": str(row[5]), "current": int(row[2]) == int(row[6])}


def resolve(connection: Any, task_id: str, *, shadow: bool) -> list[Dependency]:
    """Every dependency of ``task_id`` with how it is satisfied now (oldest first)."""
    rows = connection.execute(
        "SELECT d.depends_on_task_id,d.accepted_sha,d.approved_sha,p.state,p.repository_id,p.objective FROM dependencies d JOIN tasks p ON p.task_id=d.depends_on_task_id "
        "WHERE d.task_id=? ORDER BY p.created_at,p.task_id", (task_id,)).fetchall()
    member = set_member(connection, task_id) if any(str(row[3]) != "ACCEPTED" for row in rows) else None
    own = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    own_repository = str(own[0]) if own is not None else ""
    out: list[Dependency] = []
    for row in rows:
        dependency, accepted, approved, state, repository, objective = str(row[0]), row[1], row[2], str(row[3]), str(row[4]), str(row[5] or "")
        kind: str | None = None
        commit: str | None = None
        if state == "ACCEPTED" and accepted:
            kind, commit = ACCEPTED, str(accepted)
        elif shadow and approval_is_current(connection, dependency, approved):
            kind, commit = APPROVED, str(approved)
        elif member is not None and member["current"] and state in REVIEW_STATES and repository == own_repository:
            other = set_member(connection, dependency)
            reviewed = candidate_commit(connection, dependency)
            if other is not None and other["set_id"] == member["set_id"] and other["current"] and reviewed and simulated(connection, dependency, reviewed):
                kind, commit = REVIEWED, reviewed
        out.append(Dependency(dependency, state, repository, kind, commit, objective))
    return out


def unmet(connection: Any, task_id: str, *, shadow: bool) -> list[Dependency]:
    return [item for item in resolve(connection, task_id, shadow=shadow) if not item.met]


def built_on(connection: Any, task_id: str) -> list[dict[str, str]]:
    """The earlier steps whose approved (or reviewed) change the step's newest attempt was started from, with the branch each one's change is on.

    Read from the controller's own record of how the attempt was created, never from a worker; empty when the step started from the default branch."""
    row = connection.execute("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='ATTEMPT_CREATED' ORDER BY audit_id DESC LIMIT 1", (task_id,)).fetchone()
    try:
        recorded = json.loads(row[0]).get("built_on") if row is not None else None
    except (TypeError, ValueError):
        recorded = None
    out: list[dict[str, str]] = []
    for item in recorded if isinstance(recorded, list) else []:
        if not isinstance(item, dict) or not item.get("task_id"):
            continue
        earlier = connection.execute(
            "SELECT t.objective,b.branch_name FROM tasks t LEFT JOIN branches b ON b.task_id=t.task_id LEFT JOIN attempts a ON a.attempt_id=b.attempt_id "
            "WHERE t.task_id=? ORDER BY a.attempt_number DESC LIMIT 1", (str(item["task_id"]),)).fetchone()
        title = " ".join(str(bounded_redacted(" ".join(str(earlier[0] or "").split())[:200], maximum_string=200)).split())[:80] if earlier is not None else ""
        out.append({"task_id": str(item["task_id"]), "kind": str(item.get("kind") or ""), "commit": str(item.get("commit") or ""),
                    "title": title, "branch": str(earlier[1] or "") if earlier is not None else ""})
    return out
