"""Which agents are working on a work project, and what each did last (FC-31.3, D-091): the read behind the activity pill on the Work page.

``GET /api/v1/work-projects/pj-.../activity`` is a read snapshot.  It writes nothing, repairs nothing and starts nothing; the caller (``IntentService``) has already judged that the reader is a member of
the project (a non-member reads "not known", exactly like a missing project).

* **Who is listed.**  A worker that holds a live lease (``ACTIVE`` or ``SUSPENDED``) on a task of one of the project's requests, whose attempt is still being handed out or run.  The key is the worker id and
  the label is the worker id cleaned for display (a worker has no display name of its own; no hostname, address, path or credential is ever read).  Nothing else of the worker is sent.
* **The state of an agent** is worked out here from stored records, never from what a worker says: a task is ``blocked`` while its attempt has a pending question for a person, ``waiting`` while a person
  holds the task or paused the work project (or the lease is suspended), and ``working`` otherwise.  An agent is ``blocked`` when any of its listed tasks is, else ``working`` when any is, else ``waiting``.
* **What it did last** is the newest activity event of the attempt, shortened to a sentence of at most 200 characters.  Events are already redacted where they are stored; the sentence is cleaned again
  (control characters removed, web addresses replaced, secret-looking values redacted).  Plain text only.
* **What the reader may not see.**  A task the reader may not read (``visibility.Reading``, D-033) contributes nothing but one count, ``hidden_tasks``: no id, title, worker, event or summary.  A worker
  that has only such tasks is not listed at all.
* **Bounds.**  At most 200 tasks are scanned and 50 agents listed; ``truncated`` says when either bound was reached.  ``detail`` (the ``?detail=1`` option) adds the newest 10 events of each listed attempt.

No model, provider or product name appears here.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from . import project_holds, task_holds
from .capability_views import clean
from .visibility import Reading

SCHEMA_VERSION = "1.0"
MAX_TASKS = 200
MAX_AGENTS = 50
MAX_DETAIL_EVENTS = 10
MAX_SUMMARY = 200
MAX_TITLE = 120
MAX_LABEL = 80
LIVE_LEASE_STATES = ("ACTIVE", "SUSPENDED")
LIVE_ATTEMPT_STATUSES = ("DISPATCHING", "LEASED", "RUNNING")
WORKING, WAITING, BLOCKED = "working", "waiting", "blocked"
_RANK = {BLOCKED: 0, WORKING: 1, WAITING: 2}      # (an agent shows its most pressing task state)
_LIVE_TASKS = (
    "SELECT l.worker_id,l.task_id,l.attempt_id,l.state lease_state,l.lease_started,a.started_at,t.objective,t.repository_id "
    "FROM work_project_requests wr JOIN request_plan_links rl ON rl.request_id=wr.request_id JOIN plan_nodes pn ON pn.plan_id=rl.objective_plan_id "
    "JOIN leases l ON l.task_id=pn.task_id JOIN attempts a ON a.attempt_id=l.attempt_id JOIN tasks t ON t.task_id=l.task_id "
    f"WHERE wr.work_project_id=? AND l.state IN ({','.join('?' for _ in LIVE_LEASE_STATES)}) AND a.status IN ({','.join('?' for _ in LIVE_ATTEMPT_STATUSES)}) "
    "GROUP BY l.attempt_id ORDER BY COALESCE(a.started_at,l.lease_started) DESC,l.attempt_id LIMIT ?")


def parse_options(options: Mapping[str, str]) -> bool:
    """Whether ``?detail=1`` was given.  ``detail`` is the only option; its only value is 1 (the page asks for the detail while the pill is open)."""
    if set(options) - {"detail"}:
        raise ValueError("This read takes only: detail.")
    if "detail" in options and options["detail"] != "1":
        raise ValueError("The option detail takes only the value 1.")
    return "detail" in options


def summarize(event_type: str, body: Mapping[str, Any]) -> str:
    """One plain sentence for an activity event (at most 200 characters; never a transcript, a command's output or a path outside what the event itself named)."""
    def field(name: str) -> str:
        value = body.get(name)
        return value if isinstance(value, str) else ""
    if event_type == "message":
        text = field("text")
    elif event_type == "command_started":
        text = f"Started a command: {field('command')}" if field("command") else "Started a command"
    elif event_type == "command_finished":
        code = body.get("exit_code")
        text = f"A command finished with exit code {code}" if isinstance(code, int) and not isinstance(code, bool) else "A command finished"
    elif event_type == "file_changed":
        text = f"Changed a file: {field('path')}" if field("path") else "Changed a file"
    elif event_type == "check_result":
        code = body.get("exit_code")
        verdict = "passed" if code == 0 and not isinstance(code, bool) else "did not pass" if isinstance(code, int) and not isinstance(code, bool) else "finished"
        text = f"A check {verdict}: {field('command')}" if field("command") else f"A check {verdict}"
    elif event_type == "truncated":
        text = "The activity record reached its limit; later activity is not kept"
    else:
        text = ""
    return clean(text, MAX_SUMMARY)


def _events(db: Any, attempt_id: str, limit: int) -> list[dict[str, Any]]:
    """The newest events of one attempt, newest first, each with its sentence."""
    out: list[dict[str, Any]] = []
    for row in db.query("SELECT seq,event_type,recorded_at,body_json FROM activity_events WHERE attempt_id=? ORDER BY seq DESC LIMIT ?", (attempt_id, limit)):
        try:
            body = json.loads(row["body_json"])
        except (TypeError, ValueError):
            body = {}
        out.append({"seq": int(row["seq"]), "type": clean(row["event_type"], 24), "at": clean(row["recorded_at"], 40), "summary": summarize(str(row["event_type"]), body if isinstance(body, Mapping) else {})})
    return out


def build(db: Any, work_project_id: str, reading: Reading, *, detail: bool = False) -> dict[str, Any]:
    """The agents working on a work project, as this reader may see them (see the module text).  Pure read."""
    with db.transaction(immediate=False) as connection:      # (one read snapshot: the lease, the hold and the question of a task are read at the same moment)
        rows = [dict(row) for row in connection.execute(_LIVE_TASKS, (work_project_id, *LIVE_LEASE_STATES, *LIVE_ATTEMPT_STATUSES, MAX_TASKS + 1))]
        truncated = len(rows) > MAX_TASKS
        rows = rows[:MAX_TASKS]
        ids = [str(row["task_id"]) for row in rows]
        held = task_holds.held_among(connection, ids)
        paused = project_holds.pause_of(connection, work_project_id) is not None
        asking: set[str] = set()
        for start in range(0, len(rows), 400):
            chunk = [str(row["attempt_id"]) for row in rows[start:start + 400]]
            asking.update(str(row[0]) for row in connection.execute(
                f"SELECT attempt_id FROM runtime_questions WHERE state='PENDING' AND attempt_id IN ({','.join('?' for _ in chunk)})", chunk))
    hidden = 0
    by_worker: dict[str, dict[str, Any]] = {}
    for row in rows:
        task_id, attempt_id = str(row["task_id"]), str(row["attempt_id"])
        if not reading.task_ok(task_id, str(row["repository_id"])):
            hidden += 1
            continue
        if attempt_id in asking:
            state = BLOCKED
        elif paused or task_id in held or row["lease_state"] == "SUSPENDED":
            state = WAITING
        else:
            state = WORKING
        events = _events(db, attempt_id, 1)
        newest = {key: events[0][key] for key in ("type", "at", "summary")} if events else None
        entry = by_worker.setdefault(str(row["worker_id"]), {"agent_key": clean(row["worker_id"], 128), "label": clean(row["worker_id"], MAX_LABEL), "state": state, "tasks": []})
        entry["tasks"].append({"task_id": clean(task_id, 128), "title": clean(row["objective"], MAX_TITLE) or clean(task_id, MAX_TITLE), "state": state, "attempt_id": clean(attempt_id, 128),
                               "started_at": clean(row["started_at"] or row["lease_started"], 40), "latest": newest})
        if _RANK[state] < _RANK[entry["state"]]:
            entry["state"] = state
    agents = list(by_worker.values())      # (the rows came newest first, so the agents do too)
    if len(agents) > MAX_AGENTS:
        agents, truncated = agents[:MAX_AGENTS], True
    answer: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "work_project_id": work_project_id, "agents": agents,
        "summary": {"agents": len(agents), "working": sum(1 for item in agents if item["state"] == WORKING), "waiting": sum(1 for item in agents if item["state"] == WAITING),
                    "blocked": sum(1 for item in agents if item["state"] == BLOCKED), "hidden_tasks": hidden},
        "truncated": truncated}
    if detail:
        answer["detail"] = {task["attempt_id"]: _events(db, task["attempt_id"], MAX_DETAIL_EVENTS) for item in agents for task in item["tasks"]}
    return answer
