"""The project line: what a Work project in SHADOW mode already holds, as one commit (FC-SHADOW-FOLLOWUP, slice 11q-1).

In SHADOW mode an approved change is never merged, so the default branch does not hold it.  For one Work project and one repository the *project line* is the default branch head ``H``
combined with every approval of that project that still holds.  Everything here is decided from the controller's own records and Git; nothing a worker or a model said counts.  This slice
only provides the pieces (nothing in planning or dispatch calls them yet):

* ``approval_holds``: a current approval whose own foundations hold too (every approval recorded in its newest attempt's ``built_on`` must hold, recursively).  A withdrawn earlier step
  therefore removes everything built on it.  Any doubt (a cycle, too deep a chain, unreadable details, an unknown kind of foundation) is "does not hold".
* ``included_approvals``: the project's steps in one repository whose approval holds and whose candidate commit is present, in a fixed order (approval time, then task id).  Unreadable
  state is an error in plain words, never an empty answer.
* ``line_digest``: the identity of a line, over ``H`` and the sorted ``(task_id, commit)`` pairs.  The combined commit itself need not be byte-stable, so a line that was already
  combined is found again through its reference (below) rather than made again.
* ``compute_line`` / ``pin_line``: the commit ``L`` and its controller-owned reference ``refs/forgecommand/lines/<digest>``, written before anything scans or plans at ``L``.
* ``cleanup_line_refs``: removes a reference only when no record needs it and it has outlived its grace period.  Slice 11q-2 binds plans to lines; until a record names a line, only the
  grace period protects a reference (so a reference written just before its plan record is not lost), and the records that can already name a commit (a plan's repository context, an
  attempt's base) keep it.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import dependency_state, operator_state
from .errors import ConductorError, MergeConflict
from .gitops import GitCoordinator

MAX_DEPTH = 32
DEFAULT_GRACE_SECONDS = 24 * 60 * 60
HOLDING_KINDS = frozenset({"approved", "project"})
# Statuses after which a plan or an attempt no longer needs the commit it was based on; any other (or unknown) status keeps the reference.
ENDED_PLAN_STATUSES = frozenset({"DISCARDED", "EXPIRED", "CANCELED", "SUPERSEDED", "REJECTED", "FAILED"})
ENDED_ATTEMPT_STATUSES = frozenset({"CANCELED", "DISPATCH_FAILED", "RESULT_REJECTED", "MISSING_RESULT", "LEASE_EXPIRED", "MACHINE_ABANDONED", "INTERRUPTED"})


class ProjectLineError(ConductorError):
    """The project line could not be worked out safely; the words say what failed and what to do."""


class ProjectLineConflict(MergeConflict):
    """The project's approved changes cannot be combined; ``task_ids`` names the steps involved."""

    def __init__(self, message: str, task_ids: tuple[str, ...]) -> None:
        super().__init__(message)
        self.task_ids = task_ids


@dataclass(frozen=True)
class IncludedApproval:
    task_id: str
    commit: str
    approved_at: str


@dataclass(frozen=True)
class ProjectLine:
    line_sha: str
    head_sha: str
    included: tuple[tuple[str, str], ...]   # (task_id, approved commit), sorted; only approvals the default branch head does not already hold
    digest: str

    @property
    def is_head(self) -> bool:
        return not self.included


def _recorded_built_on(connection: Any, task_id: str) -> list[dict[str, Any]] | None:
    """What the step's newest attempt was built on, as recorded when it was created; ``None`` when the record cannot be read."""
    row = connection.execute("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='ATTEMPT_CREATED' ORDER BY audit_id DESC LIMIT 1", (task_id,)).fetchone()
    if row is None:
        return []
    try:
        details = json.loads(row[0])
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(details, dict):
        return None
    recorded = details.get("built_on")
    if recorded is None:
        return []
    if not isinstance(recorded, list) or not all(isinstance(item, dict) for item in recorded):
        return None
    return recorded


def _approved_commit(connection: Any, task_id: str) -> str | None:
    """The commit the step's current approval is for, or ``None`` when no approval is current.  When the approval record names the commit it approved, that must still be the candidate."""
    candidate = dependency_state.candidate_commit(connection, task_id)
    if not dependency_state.approval_is_current(connection, task_id, candidate):
        return None
    record = operator_state.approval_record(connection, task_id)
    try:
        details = json.loads(record[3])
    except (TypeError, ValueError, RecursionError):
        return None
    named = details.get("candidate_sha") if isinstance(details, dict) else None
    if named is not None and named != candidate:
        return None
    return candidate


def _holds(connection: Any, task_id: str, expected: str | None, path: tuple[str, ...]) -> bool:
    if task_id in path or len(path) >= MAX_DEPTH:
        return False   # a cycle or an implausibly long chain: fail closed
    commit = _approved_commit(connection, task_id)
    if commit is None or (expected is not None and expected != commit):
        return False
    built_on = _recorded_built_on(connection, task_id)
    if built_on is None:
        return False
    for item in built_on:
        earlier = item.get("task_id")
        if not isinstance(earlier, str) or not earlier or item.get("kind") not in HOLDING_KINDS:
            return False   # an unnamed foundation, or one a person did not approve (reviewed set work is not part of a line)
        recorded_commit = item.get("commit")
        if not isinstance(recorded_commit, str) or not _holds(connection, earlier, recorded_commit, (*path, task_id)):
            return False
    return True


def approval_holds(connection: Any, task_id: str) -> bool:
    """True when the step's approval is current and every approval its newest attempt was built on still holds (recursively).  Doubt of any kind gives ``False``."""
    try:
        return _holds(connection, task_id, None, ())
    except sqlite3.Error:
        return False


def foundation_refusal(connection: Any, git: GitCoordinator, checkout: Path, task_id: str, base_sha: str, default_head: str) -> str | None:
    """11q-2b (contract amendment A4): ``None`` when the step's newest attempt may be integrated or published, else the plain words saying why not.

    An attempt whose recorded ``built_on`` names an earlier approval (kind ``approved`` or ``project``) was built on work the default branch may not hold.  Merging it would carry that
    unpublished work into the default branch, so it is allowed only when the attempt's base commit is an ancestor of ``default_head`` (the earlier work has been published since).  Otherwise
    the answer is a refusal; when one of those approvals no longer holds (``approval_holds``, the cascade rule) the words say so.  An attempt that names nothing, or only work that is not an
    approval, is not decided here.  An unreadable record, a missing commit or a failed Git read is a refusal, never an allowance."""
    try:
        recorded = _recorded_built_on(connection, task_id)
    except sqlite3.Error:
        recorded = None
    if recorded is not None and not any(item.get("kind") != dependency_state.REVIEWED for item in recorded):
        return None   # nothing recorded, or only work a person has not approved (handled by the reviewed-set rules, unchanged)
    try:
        if git.is_ancestor(checkout, base_sha, default_head):
            return None   # everything the step was built on is already in the default branch
    except ConductorError:
        pass
    if recorded is None:
        return ("The controller cannot read what this step was built on, so it cannot tell whether merging it would carry unpublished approved work into the default branch. "
                "Run the controller's database check, then plan the step again.")
    earlier = sorted({str(item.get("task_id") or "?") for item in recorded if item.get("kind") != dependency_state.REVIEWED})
    try:
        names = list(titles_of(connection, earlier[:5]).values())
    except sqlite3.Error:
        names = earlier[:5]
    shown = ", ".join(f'"{title}"' for title in names) + (f" and {len(earlier) - 5} more" if len(earlier) > 5 else "")
    if not all(approval_holds(connection, name) for name in earlier):
        return (f"This step was built on approved work that no longer holds ({shown}): an approval was withdrawn, replaced or never recorded, and that work was never published. "
                "Plan the step again on what the project holds now.")
    return (f"This step was built on approved work that is not in the default branch yet ({shown}). Merging it would carry that unpublished work into the default branch. "
            "Publish those earlier approvals first, or plan the step again once they are in the default branch.")


def included_approvals(connection: Any, git: GitCoordinator, checkout: Path, work_project_id: str, repository_id: str, *, exclude_tasks: frozenset[str] = frozenset()) -> list[IncludedApproval]:
    """The approvals of the Work project's steps in ``repository_id`` that hold and whose candidate commit is in ``checkout``, ordered by approval time then task id.

    A step belongs to the project through its request's ``work_project_id`` (the immutable link made when the request was submitted).  A database that cannot be read is an error, not an empty line.
    ``exclude_tasks`` leaves out steps of the plan being checked (they are built on the line, never part of it)."""
    try:
        rows = connection.execute(
            "SELECT DISTINCT t.task_id FROM tasks t JOIN plan_nodes pn ON pn.task_id=t.task_id JOIN work_project_plans wp ON wp.plan_id=pn.plan_id "
            "JOIN work_project_requests r ON r.request_id=wp.request_id WHERE r.work_project_id=? AND t.repository_id=? AND t.state IN ('HUMAN_APPROVAL_REQUIRED','PUBLICATION_REVIEW_REQUIRED') "
            "ORDER BY t.task_id", (work_project_id, repository_id)).fetchall()
        found: list[IncludedApproval] = []
        for row in rows:
            task_id = str(row[0])
            if task_id in exclude_tasks or not approval_holds(connection, task_id):
                continue
            commit = dependency_state.candidate_commit(connection, task_id)
            record = operator_state.approval_record(connection, task_id)
            if commit is None or record is None or not git.has_commit(checkout, commit):
                continue
            found.append(IncludedApproval(task_id, commit, str(record[1])))
    except (sqlite3.Error, KeyError, IndexError, TypeError) as exc:
        raise ProjectLineError("The controller could not read the approvals of this project, so it cannot say what the project already holds. Nothing was changed; try again, and if it keeps failing run the controller's database check.") from exc
    found.sort(key=lambda item: (item.approved_at, item.task_id))
    return found


def line_digest(head_sha: str, pairs: Any) -> str:
    """The identity of a line: sha256 over the default branch head and the sorted ``(task_id, commit)`` pairs (stable for the same inputs, whatever their order)."""
    canonical = json.dumps({"head": head_sha, "approvals": sorted([str(task_id), str(commit)] for task_id, commit in pairs)}, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _conflicting_tasks(git: GitCoordinator, checkout: Path, pending: list[IncludedApproval]) -> tuple[str, ...]:
    """The steps whose changes cannot be combined: the pairs that conflict, else (the conflict needs three or more) all of them."""
    names: list[str] = []
    for index, later in enumerate(pending):
        for earlier in pending[:index]:
            try:
                git.combine_commits(checkout, [earlier.commit, later.commit], message="ForgeCommand: conflict probe")
            except MergeConflict:
                names.extend(item for item in (earlier.task_id, later.task_id) if item not in names)
    return tuple(sorted(names)) or tuple(sorted(item.task_id for item in pending))


def _pending_line(connection: Any, git: GitCoordinator, checkout: Path, work_project_id: str, repository_id: str, head_sha: str, exclude_tasks: frozenset[str]) -> tuple[list[IncludedApproval], tuple[tuple[str, str], ...], str]:
    """``(the approvals the default branch head does not hold yet, their sorted (task_id, commit) pairs, the line's digest)``: the cheap part of the line, with nothing combined."""
    approvals = included_approvals(connection, git, checkout, work_project_id, repository_id, exclude_tasks=exclude_tasks)
    pending = [item for item in approvals if not git.is_ancestor(checkout, item.commit, head_sha)]
    pairs = tuple(sorted((item.task_id, item.commit) for item in pending))
    return pending, pairs, line_digest(head_sha, pairs)


def current_digest(connection: Any, git: GitCoordinator, checkout: Path, work_project_id: str, repository_id: str, head_sha: str, *, exclude_tasks: frozenset[str] = frozenset()) -> str:
    """The digest the project line has right now against default branch head ``head_sha``, from the records alone (nothing is combined, written or referenced).  Raises ``ProjectLineError`` when the records cannot be read."""
    return _pending_line(connection, git, checkout, work_project_id, repository_id, head_sha, exclude_tasks)[2]


def compute_line(connection: Any, git: GitCoordinator, checkout: Path, work_project_id: str, repository_id: str, head_sha: str) -> ProjectLine:
    """The project line for one Work project and repository at default branch head ``head_sha`` (``H``), from the controller's records.

    ``H`` itself when nothing is included or all of it is already in ``H``; one approval that descends from ``H`` as it is; otherwise one commit made with ``combine_commits``, with the same
    checks as ``Dispatch._dispatch_base`` (each approved commit descends from the base its own attempt was built on and ends up an ancestor of the line).  A conflict raises
    ``ProjectLineConflict`` naming the steps; there is never a silent fall back to ``H``.  A line already combined for the same inputs is reused through its reference."""
    pending, pairs, digest = _pending_line(connection, git, checkout, work_project_id, repository_id, head_sha, frozenset())
    if not pending:
        return ProjectLine(head_sha, head_sha, (), digest)
    for item in pending:
        built = connection.execute("SELECT base_sha FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (item.task_id,)).fetchone()
        if built is None or not git.is_ancestor(checkout, str(built[0]), item.commit):
            raise ProjectLineError(f"The approved change of step {item.task_id} does not descend from the commit it was built on, so the project cannot build on it. Withdraw that approval or plan the step again.")
    reused = git.read_line_ref(checkout, digest)
    if reused is not None and git.is_ancestor(checkout, head_sha, reused) and all(git.is_ancestor(checkout, item.commit, reused) for item in pending):
        return ProjectLine(reused, head_sha, pairs, digest)
    commits = list(dict.fromkeys(item.commit for item in pending))
    try:
        line = git.combine_commits(checkout, [head_sha, *commits], message=f"ForgeCommand: project line {digest[:12]}")
    except MergeConflict as exc:
        names = _conflicting_tasks(git, checkout, pending)
        raise ProjectLineConflict(f"The approved changes of steps {', '.join(names)} change the same files in ways that cannot be combined ({str(exc)[:200]}). Withdraw one of those approvals, or resolve the difference and plan again.", names) from exc
    outside = [item.task_id for item in pending if not git.is_ancestor(checkout, item.commit, line)]
    if outside or not git.is_ancestor(checkout, head_sha, line):
        raise ProjectLineError("The combined project commit does not hold every approved change: " + ", ".join(sorted(outside)) + ". Nothing was used; plan again.")
    return ProjectLine(line, head_sha, pairs, digest)


def pin_line(git: GitCoordinator, checkout: Path, line: ProjectLine) -> ProjectLine:
    """Write the line's controller-owned reference before anything scans or plans at it.  A line that is just ``H`` needs none.  When the reference already exists its commit wins (a plan may be bound to it)."""
    if line.is_head:
        return line
    kept = git.write_line_ref(checkout, line.digest, line.line_sha)
    return line if kept == line.line_sha else ProjectLine(kept, line.head_sha, line.included, line.digest)


def _named_by_records(connection: Any, repository_id: str, commit: str, digest: str | None = None) -> bool:
    """True when a plan that has not ended, or an attempt that has not finished, is based on ``commit`` or (11q-2a) names the line ``digest`` in its bound repository context (any status not
    known to be ended counts as not ended)."""
    plans = connection.execute(
        "SELECT p.status FROM objective_plans p JOIN repository_contexts c ON c.context_id=p.context_id "
        "WHERE p.repository_id=? AND (c.base_sha=? OR (? IS NOT NULL AND json_extract(CASE WHEN json_valid(c.summary_json) THEN c.summary_json ELSE '{}' END,'$.project_line.digest')=?))",
        (repository_id, commit, digest, digest)).fetchall()
    if any(str(row[0]) not in ENDED_PLAN_STATUSES for row in plans):
        return True
    attempts = connection.execute(
        "SELECT a.status FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE t.repository_id=? AND a.base_sha=?", (repository_id, commit)).fetchall()
    return any(str(row[0]) not in ENDED_ATTEMPT_STATUSES for row in attempts)


def cleanup_line_refs(connection: Any, git: GitCoordinator, checkout: Path, repository_id: str, *, now: float | None = None, grace_seconds: int = DEFAULT_GRACE_SECONDS) -> list[str]:
    """Remove the line references nothing needs; returns the digests removed.

    A reference stays while a plan that has not ended or an attempt that has not finished is based on its commit, and while it is younger than ``grace_seconds`` (or its age cannot be read):
    slice 11q-2 binds plans to lines and will add the plan and attempt records that name a digest, so until then the grace period is what protects a reference written just before its plan
    record.  An older reference no record needs is an orphan and is removed.  A failure to read the records removes nothing."""
    current = time.time() if now is None else now
    removed: list[str] = []
    for digest, commit, created in git.list_line_refs(checkout):
        if created is None or current - created < grace_seconds:
            continue
        try:
            if _named_by_records(connection, repository_id, commit, digest):
                continue
        except sqlite3.Error as exc:
            raise ProjectLineError("The controller could not read its plan records, so it removed no project line reference. Nothing was changed.") from exc
        git.delete_line_ref(checkout, digest, commit)
        removed.append(digest)
    return removed


# ---- 11q-2a: planning and dispatch read the line.  Behind ``LINE_PLANNING_ENABLED`` (on since 11q-2e): with it off nothing below is reached for a new plan, and a plan that names no line is never touched.
LINE_PLANNING_ENABLED = True
_SHA = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
STALE_WORDS = ("The work this step was planned on top of changed since it was planned: an approval the plan builds on was withdrawn, replaced or added, or the main branch moved. "
               "Nothing was started. Plan the work again so it builds on what the project holds now.")


def binding(line: ProjectLine, work_project_id: str) -> dict[str, Any]:
    """What a plan records about the line it was made on: the commit ``L``, the default branch head it was combined with, the digest and the included ``(task_id, commit)`` pairs.  It is written into
    the plan's repository context (an existing JSON column), so it is covered by the context digest the plan is bound to."""
    return {"digest": line.digest, "line_sha": line.line_sha, "head_sha": line.head_sha, "work_project_id": work_project_id, "included": [[task_id, commit] for task_id, commit in line.included]}


def valid_binding(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict) or not isinstance(value.get("work_project_id"), str) or not value["work_project_id"]:
        return None
    if not isinstance(value.get("digest"), str) or re.fullmatch(r"[0-9a-f]{64}", value["digest"]) is None:
        return None
    if not all(isinstance(value.get(key), str) and _SHA.fullmatch(value[key]) for key in ("line_sha", "head_sha")):
        return None
    included = value.get("included")
    if not isinstance(included, list) or not included or not all(isinstance(pair, list) and len(pair) == 2 and all(isinstance(part, str) and part for part in pair) for pair in included):
        return None
    if line_digest(value["head_sha"], [tuple(pair) for pair in included]) != value["digest"]:
        return None
    return value


def bound_for_task(connection: Any, task_id: str) -> dict[str, Any] | None:
    """The line the step's plan is bound to, or ``None`` when the plan names none (every plan made without a line, and every task not made by a plan).  A binding that is present but damaged, or
    whose context does not match the digest the plan is bound to, raises ``ProjectLineError``: the step is never started on a guess."""
    try:
        row = connection.execute(
            "SELECT op.context_digest,rc.digest,rc.summary_json FROM plan_nodes pn JOIN objective_plans op ON op.plan_id=pn.plan_id JOIN repository_contexts rc ON rc.context_id=op.context_id WHERE pn.task_id=?", (task_id,)).fetchone()
        if row is None:
            return None
        text = str(row[2])
        if '"project_line"' not in text:
            return None
        summary = json.loads(text)
        found = summary.get("project_line") if isinstance(summary, dict) else None
        if found is None:
            return None
        if hashlib.sha256(text.encode("utf-8")).hexdigest() != str(row[1]) or str(row[0]) != str(row[1]):
            raise ValueError("context digest")
        checked = valid_binding(found)
        if checked is None:
            raise ValueError("binding")
        return checked
    except (sqlite3.Error, TypeError, ValueError, RecursionError) as exc:
        raise ProjectLineError("The project line this step was planned on could not be read back from the controller's records, so the step was not started. Plan the work again.") from exc


def plan_task_ids(connection: Any, task_id: str) -> frozenset[str]:
    """The steps of the plan the step belongs to (they are built on the line, never part of it)."""
    rows = connection.execute("SELECT task_id FROM plan_nodes WHERE plan_id IN (SELECT plan_id FROM plan_nodes WHERE task_id=?)", (task_id,)).fetchall()
    return frozenset(str(row[0]) for row in rows)


def line_problem(connection: Any, git: GitCoordinator, repository: Any, task_id: str, *, shadow: bool) -> tuple[dict[str, Any] | None, str | None]:
    """``(the bound line or None, the plain reason the step must not start on it or None)``, decided inside the caller's transaction from the records and the current default branch head.

    A step starts on its bound line only while the line's identity is exactly what it was when the plan was made: the same default branch head and the same set of approvals that hold (the steps of
    the plan itself are not part of it).  Outside SHADOW mode a line that the default branch does not hold yet is not started on either (the step is planned again); one it already holds is no
    longer a line and the step starts from the default branch."""
    try:
        bound = bound_for_task(connection, task_id)
        if bound is None:
            return None, None
        checkout = repository.local_checkout
        head = git.resolve_branch(checkout, repository.default_branch)
        if not shadow:
            if git.is_ancestor(checkout, bound["line_sha"], head):
                return None, None
            return bound, "SHADOW mode is off, so the approved work this step was planned on top of is not part of the project any more. Nothing was started. Plan the work again."
        current = current_digest(connection, git, checkout, bound["work_project_id"], str(repository.repository_id), head, exclude_tasks=plan_task_ids(connection, task_id))
        if current != bound["digest"] or not git.has_commit(checkout, bound["line_sha"]):
            return bound, STALE_WORDS
        return bound, None
    except ProjectLineError as exc:
        return None, str(exc)
    except ConductorError as exc:
        return None, f"The controller could not check the project line this step was planned on ({str(exc)[:200]}), so the step was not started. Plan the work again."


def titles_of(connection: Any, task_ids: Any) -> dict[str, str]:
    """Short plain titles for steps, from their plan nodes (falling back to the step's name)."""
    out: dict[str, str] = {}
    for task_id in task_ids:
        row = connection.execute("SELECT COALESCE(NULLIF(pn.title,''),t.display_name,t.objective) FROM tasks t LEFT JOIN plan_nodes pn ON pn.task_id=t.task_id WHERE t.task_id=? LIMIT 1", (str(task_id),)).fetchone()
        out[str(task_id)] = " ".join(str(row[0] or task_id).split())[:80] if row is not None else str(task_id)
    return out


def planning_note(titles: list[str]) -> str:
    """The one plain sentence the planner is given: the project already holds approved changes that are not published, and the request builds on them."""
    count = len(titles)
    shown = ", ".join(f'"{title}"' for title in titles[:8]) + (f" and {count - 8} more" if count > 8 else "")
    return (f"This project already holds {count} approved change{'s' if count != 1 else ''} that {'are' if count != 1 else 'is'} not published yet ({shown}). "
            "The repository listing below already includes the files they add, so plan this request on top of them and do not start from scratch.")


GROUP_PENDING_WORDS = ("This request will be refused: this project holds {count} approved change{s} that {are} not published yet, and work across a group cannot yet build on approved changes. "
                       "Publish or withdraw {those} first, or ask for this work in a single-repository project.")
UNKNOWN_PENDING_WORDS = ("The controller could not tell whether this request will build on approved changes that are not published yet, so nothing is assumed. "
                         "Try again; if it keeps failing, run the controller's database check.")


def pending_line(count: int) -> str:
    """The one plain line shown before a request is queued."""
    return f"This request will build on {count} approved change{'s' if count != 1 else ''} that {'are' if count != 1 else 'is'} not published yet."


def pending_summary(connection: Any, git: GitCoordinator, repositories: list[Any], work_project_id: str, *, shadow: bool) -> dict[str, Any] | None:
    """What a request in this Work project would build on, for saying so before it is queued (11q-3a).  A read only.

    ``None`` outside SHADOW mode (or with line planning off): nothing applies.  Otherwise ``state`` is ``known`` (``count`` approvals that hold and are not in the default branch, with their ``titles``;
    ``line`` is the sentence, or ``None`` for none), ``refused`` (a group project, which cannot build on them yet) or ``unknown`` (the records or the repository cannot be read: never a count of 0)."""
    if not shadow or not LINE_PLANNING_ENABLED:
        return None
    try:
        pending: list[str] = []
        for repository in repositories:
            checkout = repository.local_checkout
            head = git.resolve_branch(checkout, repository.default_branch)
            pending.extend(item.task_id for item in included_approvals(connection, git, checkout, work_project_id, str(repository.repository_id))
                           if not git.is_ancestor(checkout, item.commit, head))
        titles = titles_of(connection, pending)
        names = [titles.get(task_id, task_id) for task_id in pending]
    except (ProjectLineError, ConductorError, sqlite3.Error, OSError, KeyError, TypeError):
        return {"state": "unknown", "count": None, "titles": [], "line": UNKNOWN_PENDING_WORDS}
    count = len(names)
    if count and len(repositories) > 1:
        return {"state": "refused", "count": count, "titles": names, "line": GROUP_PENDING_WORDS.format(count=count, s="s" if count != 1 else "", are="are" if count != 1 else "is", those="them" if count != 1 else "it")}
    return {"state": "known", "count": count, "titles": names, "line": pending_line(count) if count else None}
