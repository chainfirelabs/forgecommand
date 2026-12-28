"""Everything an administrator needs to understand one task, from the controller's own records (ECO-D-231, ECO-D-232): the ``detail`` key that ``GET /api/v1/tasks/{id}`` adds on the
listeners with sign-in.

The result names files on the controller's machines, so a caller must first have judged the reader to be an administrator (``request_authority.Viewer.admin``).  ``build`` checks no
authority.  It reads one database snapshot, writes nothing, contacts nothing and does not look for the files it names.  Every string is redacted and cut, and every list is bounded.  A
location is what the records say, and the file may since have been cleaned up.  Holds, causes, help and commands are the ones the controller already derives for its other views.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any, Mapping

from . import attempt_binding, project_holds, queue_reason, stopped_work, task_holds, task_names, timeline
from .errors import ConductorError
from .evidence import bounded_redacted
from .render import visible_marks

SCHEMA_VERSION = "1.0"

MAX_TEXT = 600
MAX_PATH = 1024
MAX_SCOPE = 100
MAX_FILES = 40
MAX_ATTEMPTS = 5          # the newest attempts whose files are listed
MAX_PER_ATTEMPT = 5       # working copies, command outputs and integration copies listed for one attempt
MAX_HELP = 8
MAX_BLOCKERS = 20

FILE_LABELS = {
    "repository_checkout": "Repository checkout", "working_copy": "Working copy", "result_file": "Result file", "run_folder": "Run folder", "run_log": "Run log",
    "command_output": "Command output", "integration_copy": "Integration working copy",
}
# The audit rows that say a step failed or was refused: the Status log's failures, and the ones that log leaves out.
FAILURE_EVENTS = tuple(sorted({name for name, outcome in timeline.LOG_OUTCOMES.items() if outcome == "failed"}
                              | {"DISPATCH_DEFERRED", "TASK_REJECT_NOT_REQUEUED", "REMOTE_RECONCILE_REFUSED", "AUTOMATED_REVIEW_UNAVAILABLE"}))


def _line(value: Any, limit: int = MAX_TEXT) -> str | None:
    """One redacted, bounded line, hidden characters shown; ``None`` stays ``None``."""
    if value is None:
        return None
    return " ".join(str(bounded_redacted(visible_marks(str(value)), maximum_string=limit)).split())


def _path(value: Any) -> str | None:
    """A recorded location: redacted and bounded, with its spaces as recorded; ``None`` when nothing is recorded."""
    if not value:
        return None
    text = visible_marks(str(value)).replace("\t", "<U+0009>").replace("\n", "<U+000A>").replace("\r", "<U+000D>")
    return str(bounded_redacted(text, maximum_string=MAX_PATH))


def _object(text: Any) -> Mapping[str, Any]:
    try:
        value = json.loads(text) if isinstance(text, str) and text else None
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _fields(row: Any, *names: str) -> dict[str, Any]:
    """The named columns of a row: text is cleaned, numbers and nulls are kept."""
    return {name: _line(row[name]) if isinstance(row[name], str) else row[name] for name in names}


def _one(connection: Any, sql: str, *values: Any) -> Any:
    return connection.execute(sql, values).fetchone()


def _attempt(connection: Any, task_id: str) -> dict[str, Any] | None:
    """The task's current attempt, with its lease, its agent run and its job on a machine (each ``None`` when there is none)."""
    attempt_id = attempt_binding.current_attempt_id(connection, task_id)
    if attempt_id is None:
        return None
    row = _one(connection, "SELECT attempt_id,attempt_number AS number,status,started_at,completed_at,base_sha,result_commit_sha FROM attempts WHERE attempt_id=?", attempt_id)
    shown = _fields(row, "attempt_id", "number", "status", "started_at", "completed_at", "base_sha", "result_commit_sha")
    lease = _one(connection, "SELECT l.state,l.worker_id,w.state AS worker_state,l.machine_id,l.lease_expires AS expires_at,l.last_heartbeat FROM leases l "
                             "LEFT JOIN workers w ON w.worker_id=l.worker_id WHERE l.attempt_id=? ORDER BY l.lease_started DESC,l.lease_id DESC LIMIT 1", attempt_id)
    shown["lease"] = None if lease is None else _fields(lease, "state", "worker_id", "worker_state", "machine_id", "expires_at", "last_heartbeat")
    run = _one(connection, "SELECT runner_id,runtime_kind AS kind,state,machine_id,started_at,last_heartbeat,completed_at,exit_code,evidence_json FROM runtime_runs "
                           "WHERE attempt_id=? ORDER BY started_at DESC,runner_id DESC LIMIT 1", attempt_id)
    shown["run"] = None
    if run is not None:
        reason = _object(run["evidence_json"]).get("reason")
        shown["run"] = {**_fields(run, "runner_id", "kind", "state", "machine_id", "started_at", "last_heartbeat", "completed_at", "exit_code"),
                        "reason": _line(reason) if isinstance(reason, str) else None}
    job = _one(connection, "SELECT state,machine_id,stop_kind,stop_proof,silent_at,finished_at FROM worker_jobs WHERE attempt_id=? ORDER BY offered_at DESC,job_id DESC LIMIT 1", attempt_id)
    shown["machine_job"] = None if job is None else _fields(job, "state", "machine_id", "stop_kind", "stop_proof", "silent_at", "finished_at")
    return shown


def _holds(connection: Any, task_id: str, state: str, repository_paused: bool, settings: Any, now: datetime | None) -> tuple[dict[str, Any], str | None]:
    """What keeps the task from moving, and the command the controller names for it (only a queued or ready task has one)."""
    hold = task_holds.hold_of(connection, task_id)
    pause = None if state in task_holds.ENDED_STATES else project_holds.pause_of_task(connection, task_id)
    waiting = queue_reason.for_task(connection, task_id, state=state, settings=settings, now=now)
    command = None
    if waiting is not None:
        action = waiting.get("action")
        command = _line(action.get("command")) if isinstance(action, Mapping) else None
        blockers = waiting.get("blockers") or []
        waiting = {"code": _line(waiting.get("code")), "words": _line(waiting.get("words"), MAX_PATH), "forever": bool(waiting.get("forever")),
                   "evidence": _line(waiting.get("evidence")),
                   "blockers": [{name: _line(item.get(name)) for name in ("task_id", "title", "state", "state_words")} for item in blockers[:MAX_BLOCKERS]],
                   "blockers_truncated": len(blockers) > MAX_BLOCKERS}
    return {
        "task": None if hold is None else {**{name: _line(hold[name]) for name in ("mode", "reason", "actor", "since")},
                                           "next_step": task_holds.TEMPLATE_HELD_LONG_WORDS if task_holds.is_template_high_risk({"intent_id": hold["intent_id"], "kind": task_holds.HOLD}) else task_holds.HELD_LONG_WORDS},
        "work_project": None if pause is None else {name: _line(pause[name]) for name in ("work_project_id", "reason", "actor", "since")},
        "repository_paused": repository_paused,
        "waiting": waiting,
    }, command


def _when(value: Any) -> datetime:
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _refused_action(connection: Any, task_id: str) -> dict[str, Any] | None:
    """The newest action aimed at this task that was refused (before it ran) or failed (while it ran)."""
    found: list[tuple[datetime, dict[str, Any]]] = []
    refused = _one(connection, "SELECT occurred_at,reason,details_json FROM (SELECT audit_id,occurred_at,event_type,reason,details_json FROM audit_events ORDER BY audit_id DESC LIMIT ?) "
                               "WHERE event_type='INTENT_REFUSED' AND CASE WHEN json_valid(details_json) THEN json_extract(details_json,'$.target') END=? "
                               "ORDER BY audit_id DESC LIMIT 1", timeline.SCAN_LIMIT, task_id)
    if refused is not None:
        found.append((_when(refused["occurred_at"]), {"intent_type": _line(_object(refused["details_json"]).get("intent_type")), "outcome": "refused",
                                                      "at": _line(refused["occurred_at"]), "reason": _line(refused["reason"])}))
    failed = _one(connection, "SELECT intent_type,created_at,result_json FROM controller_intents WHERE target=? AND outcome='FAILED' ORDER BY created_at DESC,intent_id DESC LIMIT 1", task_id)
    if failed is not None:
        error = _object(failed["result_json"]).get("error")
        found.append((_when(failed["created_at"]), {"intent_type": _line(failed["intent_type"]), "outcome": "failed", "at": _line(failed["created_at"]),
                                                    "reason": _line(error.get("message")) if isinstance(error, Mapping) else None}))
    return max(found, key=lambda item: item[0])[1] if found else None


def _problem(connection: Any, task_id: str) -> tuple[dict[str, Any], list[str]]:
    """The last things that went wrong, and what the controller says will help a stopped task."""
    summary = stopped_work.describe(connection, task_id)
    stopped, helps = None, []
    if summary is not None:
        details = summary["details"]
        stopped = {**{name: _line(summary[name], MAX_PATH) for name in ("cause", "cause_label", "what", "why")},
                   "failing_check": _line(details.get("failing")), "check_output": _line(details.get("check_output")), "worker_said": _line(details.get("worker_said"))}
        helps = [_line(item, MAX_PATH) for item in list(summary["help"])[:MAX_HELP]]      # (a help line can hold a whole command)
    decision = _one(connection, "SELECT failure_class,action,status,reason,retry_count,created_at,attempt_id FROM retry_decisions WHERE task_id=? "
                                "ORDER BY created_at DESC,rowid DESC,decision_id DESC LIMIT 1", task_id)
    event = _one(connection, f"SELECT audit_id,event_type,occurred_at,reason,attempt_id FROM audit_events WHERE task_id=? AND event_type IN ({','.join('?' for _ in FAILURE_EVENTS)}) "
                             "ORDER BY audit_id DESC LIMIT 1", task_id, *FAILURE_EVENTS)
    return {
        "stopped": stopped,
        "retry_decision": None if decision is None else _fields(decision, "failure_class", "action", "status", "reason", "retry_count", "created_at", "attempt_id"),
        "event": None if event is None else _fields(event, "audit_id", "event_type", "occurred_at", "reason", "attempt_id"),
        "refused_action": _refused_action(connection, task_id),
    }, helps


def _write_scope(text: Any) -> dict[str, Any]:
    try:
        value = json.loads(text)
    except (TypeError, ValueError):
        value = None
    items = value if isinstance(value, list) else []
    return {"items": [_path(item) for item in items[:MAX_SCOPE] if isinstance(item, str) and item], "truncated": len(items) > MAX_SCOPE}


def _files(connection: Any, task_id: str, checkout: Any) -> dict[str, Any]:
    """The locations the records name for this task: the repository checkout, then each of the newest attempts, newest first."""
    found: list[dict[str, Any]] = []
    cut = False

    def add(kind: str, location: Any, number: int | None, machine: Any) -> None:
        shown = _path(location)
        if shown is not None:
            found.append({"kind": kind, "label": FILE_LABELS[kind], "path": shown, "attempt_number": number, "machine_id": _line(machine)})

    def some(sql: str, attempt_id: str) -> list[Any]:
        nonlocal cut
        rows = connection.execute(sql + f" LIMIT {MAX_PER_ATTEMPT + 1}", (attempt_id,)).fetchall()
        cut = cut or len(rows) > MAX_PER_ATTEMPT
        return rows[:MAX_PER_ATTEMPT]

    add("repository_checkout", checkout, None, "local")
    attempts = connection.execute("SELECT attempt_id,attempt_number,result_path FROM attempts WHERE task_id=? ORDER BY attempt_number DESC,attempt_id DESC LIMIT ?",
                                  (task_id, MAX_ATTEMPTS + 1)).fetchall()
    cut = len(attempts) > MAX_ATTEMPTS
    for attempt in attempts[:MAX_ATTEMPTS]:
        attempt_id, number = str(attempt["attempt_id"]), int(attempt["attempt_number"])
        for row in some("SELECT t.worktree_path,w.machine_id FROM worktrees t LEFT JOIN workers w ON w.worker_id=t.worker_id WHERE t.attempt_id=? ORDER BY t.created_at DESC,t.worktree_id", attempt_id):
            add("working_copy", row["worktree_path"], number, row["machine_id"])
        add("result_file", attempt["result_path"], number, None)
        for row in some("SELECT control_socket_path,machine_id FROM runtime_runs WHERE attempt_id=? ORDER BY started_at DESC,runner_id", attempt_id):
            if row["control_socket_path"]:
                folder = PurePosixPath(str(row["control_socket_path"])).parent
                add("run_folder", str(folder), number, row["machine_id"])
                if row["machine_id"] == "local":      # (the controller's own supervisor writes its log beside the socket)
                    add("run_log", str(folder / "supervisor.log"), number, row["machine_id"])
        for row in some("SELECT o.output_artifact_path,r.machine_id FROM terminal_operations o LEFT JOIN runtime_runs r ON r.runner_id=o.runner_id "
                        "WHERE o.attempt_id=? AND o.output_artifact_path IS NOT NULL ORDER BY o.started_at DESC,o.terminal_operation_id", attempt_id):
            add("command_output", row["output_artifact_path"], number, row["machine_id"])
        for row in some("SELECT worktree_path FROM integration_jobs WHERE attempt_id=? AND worktree_path IS NOT NULL ORDER BY created_at DESC,integration_job_id", attempt_id):
            add("integration_copy", row["worktree_path"], number, "local")
    return {"items": found[:MAX_FILES], "truncated": cut or len(found) > MAX_FILES}


def build(db: Any, task_id: str, *, settings: Any = None, now: datetime | None = None) -> dict[str, Any]:
    """The detail of one task, read from one snapshot of ``db`` (a ``Database`` or a ``ReadOnlyDatabase``).  An unknown task is "not known".

    ``settings`` gives the worker limit and rollout mode a queued task's reason uses; without it those reasons are not offered."""
    with db.transaction(immediate=False) as connection:
        task = _one(connection, "SELECT task_id,repository_id,state,objective,display_name,risk_class,allowed_write_scope_json,current_attempt,attempt_limit,created_at,updated_at "
                                "FROM tasks WHERE task_id=?", task_id)
        if task is None:
            raise ConductorError(f"Task {_line(task_id, task_names.MAX_SHOWN)} is not known.")
        state = str(task["state"])
        repository = _one(connection, "SELECT local_checkout,paused FROM repositories WHERE repository_id=?", task["repository_id"])
        paused = repository is not None and bool(repository["paused"])
        project_id = project_holds.project_of_task(connection, task_id)
        project = None if project_id is None else _one(connection, "SELECT work_project_id,name,state FROM work_projects WHERE work_project_id=?", project_id)
        step = _one(connection, "SELECT plan_id,node_id,title AS name,position FROM plan_nodes WHERE task_id=? ORDER BY plan_id,node_id LIMIT 1", task_id)
        holds, command = _holds(connection, task_id, state, paused, settings, now)
        problem, helps = _problem(connection, task_id)
        return {
            "schema_version": SCHEMA_VERSION,
            "task": {"task_id": _line(task["task_id"]), "title": task_names.shown(task["display_name"], task["objective"]), "state": _line(state), "risk": _line(task["risk_class"]),
                     "created_at": _line(task["created_at"]), "updated_at": _line(task["updated_at"]), "attempts_used": int(task["current_attempt"] or 0),
                     "attempts_allowed": int(task["attempt_limit"] or 0)},
            "project": None if project is None else _fields(project, "work_project_id", "name", "state"),
            "repository": {"repository_id": _line(task["repository_id"]), "paused": paused},
            "request_id": _line(stopped_work.request_for_task(connection, task_id)[0]),
            "step": None if step is None else _fields(step, "plan_id", "node_id", "name", "position"),
            "attempt": _attempt(connection, task_id),
            "holds": holds,
            "problem": problem,
            "next": {"help": helps, "command": command},
            "write_scope": _write_scope(task["allowed_write_scope_json"]),
            "files": _files(connection, task_id, None if repository is None else repository["local_checkout"]),
        }
