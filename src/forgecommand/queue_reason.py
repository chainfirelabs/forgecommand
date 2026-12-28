"""Why a task has not started, and whether a running task is alive (F-072): one plain answer for every surface.

The request card, ``forgecommand task show``, ``forgecommand status`` and the review page all call this module, so a task is never described
two different ways.  Everything is read from the controller's own durable records (the persistent switches, the dependency table, the
scheduler's active work, the persisted capability readiness, leases and heartbeats), never from the planner or from worker output, and
nothing is written.

``queued_reason`` explains one QUEUED or READY task, in priority order:

0. a person holds the task (FC-22.3): no new step starts until a person releases the hold;
0b. a person paused the whole work project the task belongs to (FC-31.2): no new step starts until a person resumes it (kept apart from the hold above and from the repository pause in 4);
1. the emergency stop is on;
2. new work is paused;
3. workers are draining;
4. the task's repository is paused (QUEUED only);
5. unmet dependencies, each named by its title and current state (QUEUED only);
6. a dispatch the controller keeps refusing, or full configured capacity (READY only);
7. every worker slot is busy;
8. no model server is reporting that it can take work;
9. otherwise the task starts on the controller's next scheduling pass.

``liveness`` says what a running task is doing: its role, its attempt, when it started, when the agent last reported progress (or, for a worker
that does not report it, when the worker last checked in) and, past ``ACTIVITY_STALE_SECONDS`` without any, that it may be stuck.  Activity is never invented: with no heartbeat
recorded the words say only when the task started.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from . import dependency_state, operator_commands as oc, project_holds, task_holds, time_words
from . import operator_state as ops
from .evidence import bounded_redacted

# A running task with no recorded activity for this long is described as possibly stuck (environment-neutral; not a model or provider setting).
ACTIVITY_STALE_SECONDS = 600
MAX_NAMED_DEPENDENCIES = 5
TITLE_CHARS = 80
SWITCHES = ("emergency_stop", "paused", "workers_drain")
RUNNING_STATES = frozenset({"LEASED", "RUNNING"})

# What a step the task waits for is doing, in a few plain words (the full wording lives on the request card).
_DEPENDENCY_STATE_WORDS = {
    "QUEUED": "waiting to start", "READY": "ready to start", "LEASED": "starting", "RUNNING": "running", "RESULT_PENDING": "collecting the result",
    "VERIFYING_CODE": "being checked", "CODE_VALID": "checks passed", "DOC_IMPACT_CHECK": "being checked", "DOCUMENTING": "documentation in progress",
    "VERIFYING_DOCS": "being checked", "READY_FOR_INTEGRATION": "waiting to be integrated", "AUTOMATED_REVIEW": "under independent review",
    "INTEGRATING": "being integrated", "ACCEPTED": "accepted, result being recorded", "HUMAN_APPROVAL_REQUIRED": "waiting for your review",
    "PUBLICATION_REVIEW_REQUIRED": "waiting for your review", "READY_FOR_MANUAL_PUBLICATION": "done", "FAILED": "failed", "STALLED": "stopped",
    "BLOCKED": "blocked", "BLOCKED_REMOTE_CONNECTIVITY": "blocked", "POLICY_BLOCKED": "blocked by policy", "REWORK": "being redone",
    "CANCEL_REQUESTED": "being canceled", "CANCELED": "canceled", "REMOTE_DIVERGENCE": "blocked", "RECONCILE_PENDING": "reconnecting",
}
_ENDED_BAD = frozenset({"FAILED", "CANCELED"})
# Steps that stay where they are until a person acts (they are not moving by themselves, and waiting does not change that).
_NEEDS_A_PERSON = frozenset({"STALLED", "BLOCKED", "POLICY_BLOCKED", "REMOTE_DIVERGENCE"})

# The one action that clears each switch: (intent, label, command).  The page shows the button only to a person allowed to use that intent.
_SWITCH_ACTIONS = {
    "emergency_stop": ("controller.clear_emergency_stop", "Clear the emergency stop", f"forgecommand clear-emergency-stop {oc.reason_argument('clear')}"),
    "paused": ("controller.resume", "Resume dispatch", "forgecommand resume"),
    "workers_drain": ("controller.undrain", "Resume workers", "forgecommand workers resume"),
}


def _short(value: Any, limit: int = TITLE_CHARS) -> str:
    text = " ".join(str(bounded_redacted(str(value if value is not None else ""), maximum_string=limit * 2)).split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _parse(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def span(seconds: int | float | None) -> str:
    """A length of time in a few plain words: "under a minute", "12 min", "2 h 5 min", "3 days"."""
    if seconds is None:
        return "an unknown time"
    seconds = max(0, int(seconds))
    if seconds < 60:
        return "under a minute"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    hours = minutes // 60
    if hours < 48:
        return f"{hours} h {minutes % 60} min" if minutes % 60 else f"{hours} h"
    return f"{hours // 24} days"


def _clock(stamp: datetime) -> str:
    return time_words.words(stamp, exact=True)


def _since(started: datetime | None, now: datetime) -> str:
    if started is None:
        return ""
    return f" since {_clock(started)} ({span((now - started).total_seconds())} ago)"


def _since_time(started: datetime | None) -> dict[str, Any]:
    """The additive read field next to a sentence that holds ``_since``'s UTC time (FC-31.6g3, D-129): ``sentence_time`` is ``{at, text}``, ``text`` exactly the time text ``_clock`` wrote
    into the words, so a page can show it in the viewer's zone.  No since gives no field.  The words themselves do not change."""
    if started is None:
        return {}
    return {"sentence_time": {"at": started.astimezone(UTC).isoformat(), "text": _clock(started)}}


def context(connection: Any, settings: Any = None, now: datetime | None = None) -> dict[str, Any]:
    """The controller-wide facts every queued task shares, read once: the switches (with when each was set), worker slot use and model-server readiness.

    ``settings`` supplies the configured worker limit; without it the slot reason is simply not offered (never guessed)."""
    current = now or datetime.now(UTC)
    switches: dict[str, dict[str, Any]] = {key: {"on": False, "since": None} for key in SWITCHES}
    for row in connection.execute("SELECT key,value,updated_at FROM controller_metadata WHERE key IN ('emergency_stop','paused','workers_drain')"):
        switches[str(row[0])] = {"on": str(row[1]) == "true", "since": _parse(row[2])}
    from .dispatch import ACTIVE_SCHEDULER_ROWS_SQL
    active = int(connection.execute(f"SELECT COUNT(*) FROM ({ACTIVE_SCHEDULER_ROWS_SQL})").fetchone()[0])
    limit = getattr(settings, "worker_limit", None)
    capabilities = [(str(row[0]), int(row[1]), _parse(row[2])) for row in connection.execute("SELECT availability,dispatchable,stale_after FROM worker_capabilities")]
    if not capabilities:
        model = "unknown"
    elif any(availability == "AVAILABLE" and dispatchable and (stale is None or stale > current) for availability, dispatchable, stale in capabilities):
        model = "available"
    else:
        model = "unavailable"
    return {"now": current, "switches": switches, "active_workers": active, "worker_limit": int(limit) if isinstance(limit, int) and limit > 0 else None, "model_server": model,
            "shadow": getattr(settings, "rollout_mode", None) == "SHADOW"}


def dependency_blockers(connection: Any, task_id: str, *, shadow: bool = False) -> list[dict[str, Any]]:
    """The steps this task still waits for, as the controller's own scheduler counts them (``dependency_state``: a step that is not accepted, or an accepted one whose result is not
    yet recorded; in SHADOW mode a step whose approved change is the current one counts as done, and so does a step waiting at its set's decision for a step of the same set)."""
    items = dependency_state.unmet(connection, task_id, shadow=shadow)[:50]
    return [{"task_id": item.task_id, "title": _short(item.title), "state": item.state,
             "state_words": _DEPENDENCY_STATE_WORDS.get(item.state, item.state.replace("_", " ").lower())} for item in items]


def _waiting_for(blockers: list[dict[str, Any]]) -> str:
    named = [f"{item['title']} ({item['state_words']})" for item in blockers[:MAX_NAMED_DEPENDENCIES]]
    if len(blockers) > MAX_NAMED_DEPENDENCIES:
        named.append(f"and {len(blockers) - MAX_NAMED_DEPENDENCIES} more")
    return ", ".join(named)


def _also(blockers: list[dict[str, Any]]) -> str:
    """The closing part of the words of a task that a switch or a person's hold stops and that also waits for steps (shared by ``queued_reason`` and ``for_reader``)."""
    return f" It also waits for: {_waiting_for(blockers)}." if blockers else ""


HIDDEN_STEP_WORDS = "Waits for a step in work you cannot read."   # (FC-31.6c1, D-119) what a reader who may not read a step this task waits for is told, instead of the step's title
HIDDEN_ALSO_WORDS = " It also waits for a step in work you cannot read."


def for_reader(reason: dict[str, Any], task_ok: Callable[[str], bool]) -> dict[str, Any]:
    """``reason`` as a reader sees it: the same object when the reader may read every step it names, else with those steps taken out (FC-31.6c1, D-119).

    Pure: ``task_ok(task_id)`` says whether the reader may read that step, and an id it cannot place must answer False (fail closed).  When a step is hidden:
    the dependency reason becomes ``HIDDEN_STEP_WORDS`` and says nothing of how the step is doing (not ``forever`` either: a step that ended badly would show); any other reason that
    ends in the "It also waits for" part keeps its own words, code, ``forever`` and ``action`` and gets ``HIDDEN_ALSO_WORDS`` there; no reason lists ``blockers``."""
    blockers = reason.get("blockers") or []
    if all(task_ok(str(item["task_id"])) for item in blockers):
        return reason
    if reason.get("code") == "WAITING_FOR_DEPENDENCIES":
        return {**reason, "words": HIDDEN_STEP_WORDS, "forever": False, "blockers": [], "action": None}
    also, words = _also(blockers), str(reason.get("words") or "")
    return {**reason, "words": words[:-len(also)] + HIDDEN_ALSO_WORDS if also and words.endswith(also) else words, "blockers": []}


def _action(switch: str) -> dict[str, str]:
    intent, label, command = _SWITCH_ACTIONS[switch]
    return {"intent": intent, "label": label, "command": command}


def queued_reason(connection: Any, task_id: str, *, state: str, role: str | None = None, ctx: Mapping[str, Any] | None = None,
                  settings: Any = None, now: datetime | None = None) -> dict[str, Any]:
    """Why a QUEUED or READY task has not started, in priority order (see the module docstring).

    Returns ``{code, forever, words, blockers, action, evidence?}``: ``forever`` is True when waiting cannot fix it (a person must act),
    ``blockers`` names the unmet dependencies, and ``action`` is the one switch action that would help (or None)."""
    facts = ctx or context(connection, settings, now)
    current = facts["now"]
    shadow = bool(facts.get("shadow"))
    blockers = dependency_blockers(connection, task_id, shadow=shadow) if state == "QUEUED" else []
    also = _also(blockers)

    def reply(code: str, words: str, *, forever: bool = False, action: dict[str, str] | None = None, **extra: Any) -> dict[str, Any]:
        return {"code": code, "forever": forever, "words": words, "blockers": blockers, "action": action, **extra}

    held = task_holds.hold_of(connection, task_id)
    if held is not None and task_holds.is_template_high_risk({"intent_id": held["intent_id"], "kind": task_holds.HOLD}):      # R23-HIGH-RISK-HOLD item 3b: no person held it; an administrator releases the plan
        row = connection.execute("SELECT plan_id FROM plan_nodes WHERE task_id=? ORDER BY plan_id LIMIT 1", (task_id,)).fetchone()
        command = f"forgecommand plan release-hold {row[0]}" if row is not None else "forgecommand plan release-hold PLAN_ID"
        return reply("HELD", f"{task_holds.TEMPLATE_HELD_WORDS}{_since(_parse(held['since']), current)}. {task_holds.TEMPLATE_HELD_LONG_WORDS}{also}", forever=True,
                     action={"intent": "plan.release_high_risk", "label": "Release the plan", "command": command}, hold_mode=held["mode"], **_since_time(_parse(held['since'])))
    if held is not None:      # FC-22.3: a person's hold comes first: only a person can lift it, whatever the switches say
        how = ("The step that was running was interrupted and its partial work is kept." if held["mode"] == task_holds.INTERRUPT
               else "A step that was already running finishes; what would follow it does not start.")
        why = f" Reason given: {_short(held['reason'], 200)}." if held["reason"] else ""
        return reply("HELD", f"{task_holds.HELD_WORDS}{_since(_parse(held['since']), current)}. No new step starts until a person releases the hold. {how}{why}{also}", forever=True,
                     action={"intent": "task.release_hold", "label": "Release the hold", "command": f"forgecommand task show {task_id}"}, hold_mode=held["mode"], **_since_time(_parse(held['since'])))
    pause = project_holds.pause_of_task(connection, task_id)
    if pause is not None:      # FC-31.2: a person paused the whole work project; kept apart from a person's hold on this one task (checked above) and equally lifted only by a person
        why = f" Reason given: {_short(pause['reason'], 200)}." if pause["reason"] else ""
        return reply("WORK_PROJECT_PAUSED", f"{project_holds.PAUSED_WORDS}{_since(_parse(pause['since']), current)}. No new step starts until a person resumes the work project. "
                                            f"A step that is already running finishes; nothing is canceled.{why}{also}", forever=True,
                     action=None, work_project_id=pause["work_project_id"], **_since_time(_parse(pause['since'])))
    switches = facts["switches"]
    if switches["emergency_stop"]["on"]:
        return reply("EMERGENCY_STOP", f"The emergency stop is on{_since(switches['emergency_stop']['since'], current)}, so nothing new starts. "
                                       f"It starts only after a person clears the emergency stop.{also}", forever=True, action=_action("emergency_stop"), **_since_time(switches["emergency_stop"]["since"]))
    if switches["paused"]["on"]:
        return reply("NEW_WORK_PAUSED", f"New work is paused{_since(switches['paused']['since'], current)}, so nothing new starts. "
                                        f"This task starts by itself when new work is resumed.{also}", action=_action("paused"), **_since_time(switches["paused"]["since"]))
    if switches["workers_drain"]["on"]:
        return reply("WORKERS_DRAINING", f"Workers are draining{_since(switches['workers_drain']['since'], current)}: they finish what they are doing and take no new work. "
                                         f"This task starts by itself when workers are resumed.{also}", action=_action("workers_drain"), **_since_time(switches["workers_drain"]["since"]))
    if state in ("QUEUED", "READY"):      # (a READY step of a paused project is not chosen either)
        paused = connection.execute("SELECT r.paused FROM tasks t JOIN repositories r ON r.repository_id=t.repository_id WHERE t.task_id=?", (task_id,)).fetchone()
        if paused is not None and paused[0]:
            return reply("REPOSITORY_PAUSED", "This project is paused, so its tasks do not start. They start by themselves when the project is resumed.")
    if state == "QUEUED":
        if blockers:
            words = f"Waits for: {_waiting_for(blockers)}."
            gone = [item for item in blockers if item["state"] in _ENDED_BAD]
            if gone:
                return reply("WAITING_FOR_DEPENDENCIES", words + " That step ended without being accepted, so this task will not start by waiting: cancel it, or deal with the step it waits for.", forever=True)
            stopped = [item for item in blockers if item["state"] in _NEEDS_A_PERSON]
            if stopped:
                return reply("WAITING_FOR_DEPENDENCIES", words + " That step has stopped and needs a person, so this task will not start by waiting: open the step to retry it, plan again, or cancel it.",
                             forever=True)
            review = [item for item in blockers if item["state"] in dependency_state.REVIEW_STATES]
            member = dependency_state.set_member(connection, task_id)
            if review:
                # An approval is a person's decision, and in SHADOW mode it does not accept the step: say what really lets this task start.  A publication review records no approved
                # change in SHADOW mode, so it never promises a start on approval.
                only_decisions = all(item["state"] == "HUMAN_APPROVAL_REQUIRED" for item in review)
                after = ("It starts as soon as you approve that step: the approved change becomes the base this task builds on." if shadow and only_decisions else
                         "It starts after you approve that step and it has been accepted.")
                return reply("WAITING_FOR_DEPENDENCIES", words + " " + after)   # (the step that needs the person is the one shown as needing attention, not this one)
            if member is not None:
                return reply("WAITING_FOR_DEPENDENCIES", words + " It starts once that step has passed its checks and review.")
            if shadow:
                return reply("WAITING_FOR_DEPENDENCIES", words + " It starts once that step has finished and you have approved it, or it finished with no change.")
            return reply("WAITING_FOR_DEPENDENCIES", words + " It starts by itself once they are accepted.")
    else:
        capacity, deferral = ops.latest_refusals(connection, task_id)
        if deferral is not None:
            reason = str(deferral.get("reason") or "")
            plain = ops.refusal_words(reason, role or None)
            if deferral.get("words"):
                plain = {**plain, "words": str(deferral["words"])[:900]}      # HO-RUN-13: the words recorded with the refusal (role needed, what exists, the commands)
            if ops.no_server_case(deferral):
                plain["guide"] = ops.NO_SERVER_GUIDE_LINK
            return {**plain, "evidence": _short(ops.reason_evidence(reason), 300),      # (ECO-D-303 A: the recorded reason names the task by its id, as ECO-D-231 says)
                    "blockers": [], "action": None}
        if capacity is not None:
            return reply("WAITING_FOR_CAPACITY", "Waiting for a free worker slot. It starts by itself as soon as one is free.")
    limit, active = facts.get("worker_limit"), int(facts.get("active_workers") or 0)
    if limit is not None and active >= limit:
        busy = "The one worker slot is busy" if limit == 1 else f"All {limit} worker slots are busy"
        return reply("WAITING_FOR_WORKER_SLOT", f"{busy} ({active} running). This task starts by itself as soon as a slot is free.", slots_in_use=active, slots_total=limit)
    if state == "READY" and facts.get("model_server") == "unavailable":   # becoming READY does not need a model server; starting does
        return reply("WAITING_FOR_MODEL_SERVER", "Waiting for the model server: none is reporting that it can take work right now. "
                                                 "This task starts by itself when one is ready (the Status page shows each model server).")
    return reply("NEXT_SCHEDULING_PASS", "Starts on the controller's next scheduling pass.")


def for_task(connection: Any, task_id: str, *, state: str | None = None, settings: Any = None, now: datetime | None = None, ctx: Mapping[str, Any] | None = None,
             role: str | None = None) -> dict[str, Any] | None:
    """``queued_reason`` for one task read from the database, or None when the task is neither QUEUED nor READY."""
    if state is None:
        row = connection.execute("SELECT state FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        state = None if row is None else str(row[0])
    if state not in {"QUEUED", "READY"}:
        return None
    return queued_reason(connection, task_id, state=state, role=role, ctx=ctx, settings=settings, now=now)


def next_action(reason: Mapping[str, Any], task_id: str) -> str:
    """The command that helps with a queued task: the switch's own command, else the task view."""
    action = reason.get("action")
    return str(action["command"]) if isinstance(action, Mapping) and action.get("command") else f"forgecommand task show {task_id}"


def _agent_progress(connection: Any, attempt_id: Any, after: datetime | None) -> tuple[bool, datetime | None]:
    """(whether the runtime reports progress for this attempt, the newest progress it recorded after ``after``).

    The local agent runtime records a progress mark each time the agent reports work (``session/update``) in ``runtime_runs.last_heartbeat``; that is real
    agent activity.  A lease heartbeat only proves that the worker process answers, so it is never shown as activity when progress is reported."""
    if attempt_id is None:
        return False, None
    row = connection.execute("SELECT last_heartbeat FROM runtime_runs WHERE attempt_id=?", (attempt_id,)).fetchone()
    if row is None:
        return False, None
    mark = _parse(row[0])
    return True, (mark if mark is not None and (after is None or mark > after) else None)


def last_activity(connection: Any, attempt_id: str | None, started: datetime | None, lease_started: datetime | None, lease_beat: datetime | None) -> tuple[datetime | None, str]:
    """The one last-activity rule (F-072): ``(when, source)``.  An attempt whose runtime reports progress gives the newest progress mark after the attempt started, source "agent"; any other gives the
    worker's own check-in (a lease heartbeat after the lease started), source "worker".  ``when`` is None when none was recorded: never guessed."""
    reports, progress = _agent_progress(connection, attempt_id, started)
    if reports:
        return progress, "agent"
    return (lease_beat if lease_beat is not None and lease_started is not None and lease_beat > lease_started else None), "worker"


def liveness(connection: Any, task_id: str, *, state: str, role: str | None, attempt: int, attempts_allowed: int, now: datetime | None = None,
             stale_seconds: int = ACTIVITY_STALE_SECONDS) -> dict[str, Any] | None:
    """What a running task is doing, from the controller's records only: None unless a worker is executing it now (LEASED or RUNNING).

    Last activity is the newest progress the agent reported through its runtime after the attempt started.  A runtime that reports no progress (a
    worker on another machine, a legacy runtime) falls back to the worker's own check-in (a lease heartbeat) and says so.  When nothing is recorded the
    words say when the task started and nothing more, and past ``stale_seconds`` without activity (counted from the start when there is none) the task
    is described as possibly stuck."""
    if state not in RUNNING_STATES:
        return None
    current = now or datetime.now(UTC)
    row = connection.execute(
        "SELECT a.started_at,l.lease_started,l.last_heartbeat,a.attempt_id FROM attempts a LEFT JOIN leases l ON l.attempt_id=a.attempt_id "
        "WHERE a.task_id=? ORDER BY a.attempt_number DESC LIMIT 1", (task_id,)).fetchone()
    started = _parse(row[0]) or _parse(row[1]) if row is not None else None
    lease_started = _parse(row[1]) if row is not None else None
    last, source = last_activity(connection, row[3] if row is not None else None, started, lease_started, _parse(row[2]) if row is not None else None)
    reports = source == "agent"
    started_seconds = None if started is None else max(0, int((current - started).total_seconds()))
    last_seconds = None if last is None else max(0, int((current - last).total_seconds()))
    quiet_seconds = last_seconds if last_seconds is not None else started_seconds
    stale = quiet_seconds is not None and quiet_seconds > stale_seconds
    bits = [f"Attempt {max(attempt, 1)} of {max(attempts_allowed, attempt, 1)}" + (f", {role} role" if role else "") + "."]
    if started_seconds is not None:
        bits.append(f"Started {span(started_seconds)} ago.")
    if last_seconds is not None:
        bits.append(f"The agent last reported progress {span(last_seconds)} ago." if source == "agent" else
                    f"The worker last checked in {span(last_seconds)} ago (this worker does not report the agent's progress).")
    elif reports and started_seconds is not None:
        bits.append("The agent has not reported progress yet.")
    advice = None
    if stale:
        quiet = "No progress from the agent" if source == "agent" else "No activity"
        advice = (f"{quiet} for {span(quiet_seconds)}, so it may be stuck. Use Add direction (and stop the running step) to steer it, or Cancel the task to stop it. "
                  "Nothing already produced is deleted.")
    return {"role": role or None, "attempt": attempt, "attempts_allowed": attempts_allowed, "started_at": None if started is None else started.isoformat(timespec="seconds"),
            "started_seconds": started_seconds, "last_activity_at": None if last is None else last.isoformat(timespec="seconds"), "last_activity_seconds": last_seconds,
            "activity_source": source, "activity_recorded": last is not None, "stale": bool(stale), "stale_after_seconds": stale_seconds, "words": " ".join(bits),
            "advice": advice, "actions": ["request.direction", "task.cancel"] if stale else []}
