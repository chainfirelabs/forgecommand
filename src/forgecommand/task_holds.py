"""The dispatch hold on a task (FC-22.3, D-064): "no further step of this task starts".

No worker adapter can pause a running agent, so the controller does not pretend to.  A hold is a controller-level dispatch control: while a task is held it never gets a new attempt.
What is already running is not paused; the person chooses what happens to it when they hold:

* ``FINISH_STEP`` (the default): the running step finishes.  What would follow it (the next step after its result, a retry, rework) does not start while the hold stands.
* ``INTERRUPT``: the existing interrupt runs (``controller.interrupt_task``): the attempt is cancelled, its partial work is kept as recoverable evidence, and the task goes back to
  QUEUED, still held.

The ledger is ``task_hold_events`` (schema 65), append-only: a task is *held* when its newest event is a HOLD and the task has not ended.  A task that ends (accepted, ready for
publication, canceled or failed) keeps its rows as history and is no longer reported as held.  Releasing is a new RELEASE row.  Only a person releases (the intent is human only).

(FC-31.2: a person can also pause a whole work project, in the separate ledger of ``project_holds``; ``refuse_if_held`` asks both, and the two never lift each other.)

The hold is checked where a task can start, in the controller's own funnel and never by a worker: ``create_attempt`` (before a stored CREATED attempt is reused, and again inside its
write transaction), ``_dispatch_task``, and the selection queries of ``refresh_ready``, ``dispatch_ready`` and ``dispatch_plan_ready`` (which skip a held task silently, so a held task
leaves no DISPATCH_DEFERRED noise).  The emergency stop, pause and drain are unchanged and independent.

This module reads and appends; the audit rows (TASK_HELD, TASK_HOLD_RELEASED) are written by the callers in the same transaction.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from . import task_refusals
from .database import utc_now
from .errors import ConductorError
from .evidence import bounded_redacted

FINISH_STEP, INTERRUPT = "FINISH_STEP", "INTERRUPT"
MODES = (FINISH_STEP, INTERRUPT)
HOLD, RELEASE = "HOLD", "RELEASE"
MAX_REASON = 500
# The states in which a task has ended; a hold on such a task is history, not an active hold.
ENDED_STATES = frozenset({"ACCEPTED", "READY_FOR_MANUAL_PUBLICATION", "FAILED", "CANCELED"})
HELD_WORDS = "Waiting: held by a person"
HELD_LONG_WORDS = "This task is held by a person, so no new step starts. Release the hold to continue."
_NEWEST = "h.event_id=(SELECT MAX(event_id) FROM task_hold_events WHERE task_id=h.task_id)"
# ECO-D-242: a HIGH or CRITICAL plan confirmed by a plan template (no person confirmed it) starts no task until an administrator releases it.  The hold is an ordinary FINISH_STEP hold in this
# ledger, written by the controller in the transaction that creates the tasks and recognised by this intent id.  A person's task.release_hold does not lift it; an administrator's release of the
# plan does, and so does a person's confirmation of a corrected plan for the task (ECO-D-257, ``release_for_plan``).  A template or automation never lifts it.
TEMPLATE_HIGH_RISK_INTENT = "template-high-risk"
TEMPLATE_HIGH_RISK_REASON = "A plan template confirmed this high-risk plan, so no task starts until an administrator releases it."
# What the Agent Map and the task's waiting reason say for that hold (R23-HIGH-RISK-HOLD item 3b).  It is not a person's hold, so it never says "held by a person".
TEMPLATE_HELD_WORDS = "Waiting for an administrator to release the plan"
TEMPLATE_HELD_LONG_WORDS = ("A plan template confirmed this high-risk plan and no person did, so no step starts until an administrator releases the plan. "
                            "Releasing the plan lets its tasks start on the controller's next scheduling pass.")
TEMPLATE_HIGH_RISK_REFUSAL = ("This task is held because a plan template confirmed its high-risk plan and no person did. An administrator's release of the plan lifts this hold, "
                              "and so does a person confirming a corrected plan for this task. Releasing the task alone does not.")


class TaskHeld(ConductorError):
    """A held task was asked to start.  Plain words; nothing was started and nothing is recorded as a failed dispatch."""


class TemplateHoldKept(ConductorError):
    """A person tried to release a task held because a plan template confirmed its high-risk plan.  Plain words; the hold stands."""


def is_template_high_risk(hold_or_event: Any) -> bool:
    """True for the hold a plan template's confirmation of a HIGH or CRITICAL plan puts on its tasks.  Takes a ``hold_of`` / ``held_among`` entry or a ``task_hold_events`` row; false for ``None``."""
    if hold_or_event is None:
        return False
    try:
        intent = hold_or_event["intent_id"]
        kind = hold_or_event["kind"] if "kind" in (hold_or_event.keys() if hasattr(hold_or_event, "keys") else ()) else HOLD
    except (KeyError, IndexError, TypeError):
        return False
    return str(intent) == TEMPLATE_HIGH_RISK_INTENT and str(kind) == HOLD


def held_sql(task_column: str) -> str:
    """An SQL condition that is true when the task named by ``task_column`` (for example ``t.task_id``) is held; for the selection queries (their rows are QUEUED or READY, never ended)."""
    return f"EXISTS (SELECT 1 FROM task_hold_events h WHERE h.task_id={task_column} AND h.kind='HOLD' AND {_NEWEST})"


def newest(connection: Any, task_id: str) -> Any:
    """The newest hold event of a task (a row), or None."""
    return connection.execute(
        "SELECT event_id,task_id,kind,mode,reason,actor,intent_id,created_at FROM task_hold_events WHERE task_id=? ORDER BY event_id DESC LIMIT 1", (task_id,)).fetchone()


def hold_of(connection: Any, task_id: str) -> dict[str, Any] | None:
    """The active hold on a task as a dict (mode, reason, actor, since), or None when it is not held (never held, released, or the task has ended)."""
    row = connection.execute(
        f"SELECT h.mode,h.reason,h.actor,h.created_at,h.event_id,h.intent_id FROM task_hold_events h JOIN tasks t ON t.task_id=h.task_id "
        f"WHERE h.task_id=? AND h.kind='HOLD' AND {_NEWEST} AND t.state NOT IN ({','.join('?' for _ in ENDED_STATES)})", (task_id, *sorted(ENDED_STATES))).fetchone()
    if row is None:
        return None
    return {"mode": str(row[0]), "reason": str(row[1]), "actor": str(row[2]), "since": str(row[3]), "event_id": int(row[4]), "intent_id": str(row[5])}


def is_held(connection: Any, task_id: str) -> bool:
    return hold_of(connection, task_id) is not None


def held_among(connection: Any, task_ids: Iterable[str]) -> dict[str, dict[str, Any]]:
    """The active holds among some tasks, by task id (one query; the Agent Map and the lists use it)."""
    ids = sorted({str(item) for item in task_ids})
    out: dict[str, dict[str, Any]] = {}
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        rows = connection.execute(
            f"SELECT h.task_id,h.mode,h.reason,h.actor,h.created_at,h.event_id,h.intent_id FROM task_hold_events h JOIN tasks t ON t.task_id=h.task_id "
            f"WHERE h.task_id IN ({','.join('?' for _ in chunk)}) AND h.kind='HOLD' AND {_NEWEST} AND t.state NOT IN ({','.join('?' for _ in ENDED_STATES)})",
            (*chunk, *sorted(ENDED_STATES))).fetchall()
        for row in rows:
            out[str(row[0])] = {"mode": str(row[1]), "reason": str(row[2]), "actor": str(row[3]), "since": str(row[4]), "event_id": int(row[5]), "intent_id": str(row[6])}
    return out


def refuse_if_held(connection: Any, task_id: str) -> None:
    """Raise ``TaskHeld`` when the task is held, or ``project_holds.ProjectPaused`` (a kind of ``TaskHeld``) when its work project is paused.  The one check every start goes through.

    The two ledgers are separate and neither lifts the other: this only asks both."""
    if is_held(connection, task_id):
        raise TaskHeld(HELD_LONG_WORDS)
    from . import project_holds
    project_holds.refuse_if_paused(connection, task_id)      # FC-31.2: a task of a paused work project never gets a new attempt either


def append(connection: Any, task_id: str, kind: str, mode: str | None, reason: str | None, actor: str, intent_id: str, created_at: str) -> int:
    """Append one event (HOLD with a mode, or RELEASE without) to the ledger and return its id.  The caller audits it in the same transaction."""
    if kind not in {HOLD, RELEASE} or (kind == HOLD and mode not in MODES) or (kind == RELEASE and mode is not None):
        raise ConductorError("A hold event is a HOLD with a mode, or a RELEASE with none.")
    text = " ".join(str(bounded_redacted(str(reason or ""), maximum_string=MAX_REASON * 2)).split())[:MAX_REASON]
    cursor = connection.execute("INSERT INTO task_hold_events(task_id,kind,mode,reason,actor,intent_id,created_at) VALUES(?,?,?,?,?,?,?)",
                                (task_id, kind, mode, text, str(actor)[:128] or "controller", str(intent_id)[:80] or "none", created_at))
    return int(cursor.lastrowid)


# ---------------------------------------------------------------- the two operations (the intents task.hold and task.release_hold call these)
_RUNNING = frozenset({"LEASED", "RUNNING"})


def _clean_reason(reason: Any) -> str:
    return " ".join(str(bounded_redacted(str(reason or ""), maximum_string=MAX_REASON * 2)).split())[:MAX_REASON]


def hold(controller: Any, task_id: str, *, mode: str = FINISH_STEP, reason: str | None = None, actor: str, attempt_id: str | None = None) -> dict[str, Any]:
    """Hold a task: no further step of it starts until a person releases the hold.

    One transaction records the HOLD event and its TASK_HELD audit row, after judging inside it that the task exists, has not ended, and (when ``attempt_id`` is given) that the attempt is
    still the task's current one.  Holding a task that is already held is a no-op that says so.  Then, only for ``INTERRUPT`` and only when a step is running, the existing interrupt runs
    (the attempt is cancelled and its partial work kept) and the stopped task goes back to QUEUED (still held).  If the step cannot be interrupted the hold stands, and the answer says why
    in plain words; a hold is never undone because an interrupt was impossible."""
    from . import __version__, attempt_binding
    from .database import CURRENT_INTENT_ID
    if mode not in MODES:
        raise ConductorError(f"A hold's mode is {FINISH_STEP} (let the running step finish) or {INTERRUPT} (stop the running step now).")
    text = _clean_reason(reason)
    with controller.db.transaction() as connection:
        row = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
        state = str(row["state"])
        if state in ENDED_STATES:
            raise task_refusals.mark(ConductorError(f"Task {task_id} has already ended ({state.replace('_', ' ').lower()}), so there is nothing to hold."), "hold_ended", task_id)
        attempt_binding.check(connection, task_id, attempt_id)
        existing = hold_of(connection, task_id)
        if existing is not None:
            return {"task_id": task_id, "held": True, "already_held": True, "mode": existing["mode"], "interrupted": False,
                    "message": "This task was already held, so nothing changed. Release the hold to let it continue."}
        intent_id = CURRENT_INTENT_ID.get() or "none"
        append(connection, task_id, HOLD, mode, text, actor, intent_id, utc_now())
        controller.db.audit(connection, actor=actor, event_type="TASK_HELD", reason=(text or "a person held the task")[:300], controller_version=__version__,
                            policy_version=controller.policy.version, repository_id=str(row["repository_id"]), task_id=task_id, attempt_id=attempt_id,
                            details={"mode": mode, "reason": text, "state": state})
    running = state in _RUNNING
    result: dict[str, Any] = {"task_id": task_id, "held": True, "already_held": False, "mode": mode, "interrupted": False}
    if mode == FINISH_STEP:
        result["message"] = ("Held. The step that is running now finishes; nothing further starts until you release the hold." if running
                             else "Held. No new step starts until you release the hold.")
        return result
    if not running:
        result["message"] = ("Held, but no step was interrupted: nothing is running right now "
                             f"(the task is {state.replace('_', ' ').lower()}). No new step starts until you release the hold.")
        return result
    result.update(_interrupt(controller, task_id, actor))
    return result


def _interrupt(controller: Any, task_id: str, actor: str) -> dict[str, Any]:
    """The interrupt half of a hold: stop the running step (partial work kept) and queue the task again, still held.  Never raises: every refusal becomes words.
    The re-queue records ``actor`` (the person who held) in ledger form."""
    from .intents import ledger_actor      # (intents imports this module)
    from .remote_dispatch import InterruptPending
    try:
        controller.interrupt_task(task_id)
    except InterruptPending as exc:
        return {"interrupted": False, "message": ("Held. The stop of the running step was sent to its machine, which has not confirmed it yet; "
                                                    f"nothing further starts until you release the hold. {str(exc)[:200]}")}
    except ConductorError as exc:
        return {"interrupted": False, "message": f"Held, but the running step was not interrupted: {str(exc)[:240]} The step finishes by itself, and nothing further starts until you release the hold."}
    try:
        controller.review_task(task_id, "retry", "Interrupted by a person's hold; it waits, held, for a new attempt", actor=ledger_actor(actor))
    except ConductorError as exc:
        return {"interrupted": True, "message": ("Held. The running step was interrupted and its partial work is kept, but the task could not be queued again "
                                                   f"({str(exc)[:200]}). Use Respond on the task when you are ready.")}
    return {"interrupted": True, "message": ("Held. The running step was interrupted and its partial work is kept. The task is queued and starts again, with a new attempt, "
                                               "after you release the hold.")}


PLAN_CONFIRMATION_REASON = "A corrected plan that continues this work was confirmed"


def hold_template_high_risk(connection: Any, controller: Any, task_ids: Iterable[str], plan_id: str, details: Mapping[str, Any] | None = None) -> list[str]:
    """Hold every task of a HIGH or CRITICAL plan that a plan template confirmed (ECO-D-242), on the caller's open write transaction (the one that creates the tasks, so no pass can see an
    unheld task).  One HOLD per task (``FINISH_STEP``, actor ``controller``, intent id ``TEMPLATE_HIGH_RISK_INTENT``) and one TASK_HELD audit row each; the audit details say that an
    administrator releases it, and carry the plan id and whatever the caller adds (the template id and version).  Returns the held task ids."""
    from . import __version__
    held: list[str] = []
    for task_id in task_ids:
        row = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
        append(connection, task_id, HOLD, FINISH_STEP, TEMPLATE_HIGH_RISK_REASON, "controller", TEMPLATE_HIGH_RISK_INTENT, utc_now())
        controller.db.audit(connection, actor="controller", event_type="TASK_HELD", reason=TEMPLATE_HIGH_RISK_REASON[:300], controller_version=__version__,
                            policy_version=controller.policy.version, repository_id=str(row["repository_id"]), task_id=task_id,
                            details={"mode": FINISH_STEP, "reason": TEMPLATE_HIGH_RISK_REASON, "state": "QUEUED", "released_by": "an administrator", "plan_id": plan_id, **(dict(details) if details else {})})
        held.append(str(task_id))
    return held


PLAN_HIGH_RISK_RELEASE_NOTHING = "Nothing was waiting on this plan, so nothing changed."


def template_held_tasks(connection: Any, plan_id: str) -> list[dict[str, Any]]:
    """The tasks of an objective plan that a plan template's confirmation of a HIGH or CRITICAL plan still holds, in task order: ``task_id``, ``event_id`` (the hold's), ``since`` and the plan node's
    ``title``.  A task that has ended, was released, or carries only a person's hold is not listed.  Reads only; the release and its digest both use it."""
    out: list[dict[str, Any]] = []
    for row in connection.execute("SELECT pn.task_id,pn.node_id,pn.title FROM plan_nodes pn WHERE pn.plan_id=? ORDER BY pn.position,pn.node_id,pn.task_id", (plan_id,)).fetchall():
        task_id = str(row[0])
        current = hold_of(connection, task_id)
        if current is not None and is_template_high_risk({"intent_id": current["intent_id"], "kind": HOLD}):
            out.append({"task_id": task_id, "node_id": str(row[1]), "title": str(row[2] or ""), "event_id": current["event_id"], "since": current["since"]})
    return out


def release_view(connection: Any, plan_id: str) -> dict[str, Any]:
    """What an administrator is shown before releasing a plan: the held tasks (``template_held_tasks``) and what the controller wrote when it held them (the template, its version, the job and the
    risk, from the ``TASK_HELD`` audit row of the first held task).  Reads only."""
    import json
    held = template_held_tasks(connection, plan_id)
    details: dict[str, Any] = {}
    if held:
        row = connection.execute("SELECT details_json FROM audit_events WHERE event_type='TASK_HELD' AND task_id=? ORDER BY rowid DESC LIMIT 1", (held[0]["task_id"],)).fetchone()
        try:
            parsed = json.loads(row[0]) if row is not None and row[0] else {}
            details = parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError):
            details = {}
    return {"plan_id": plan_id, "tasks": held, "template_id": details.get("template_id"), "template_version": details.get("template_version"), "job_id": details.get("job_id"),
            "risk": details.get("risk")}


def release_template_high_risk(controller: Any, plan_id: str, *, reason: str | None, actor: str) -> dict[str, Any]:
    """An administrator's release of a plan a plan template confirmed at HIGH or CRITICAL risk (ECO-D-242): every task of the plan whose newest hold event is that template hold gets a RELEASE.

    One transaction appends the RELEASE rows (actor: the administrator; intent id: the intent that carried the release), one ``TASK_HOLD_RELEASED`` audit row per task and one
    ``PLAN_HIGH_RISK_RELEASED`` row for the plan naming the administrator, the reason and the tasks (``released_by: administrator``).  Nothing waiting is not an error: no rows, and the answer says
    so.  A person's own hold on another task of the plan is left alone.  The intent (human only, administrator only, bound to ``template_held_tasks`` through its digest) is the caller; this function
    does not judge who may call it."""
    from . import __version__
    from .database import CURRENT_INTENT_ID
    text = _clean_reason(reason)
    if not text:
        raise ConductorError("A release of a high-risk plan needs a reason, kept in the audit trail.")
    with controller.db.transaction() as connection:
        if connection.execute("SELECT 1 FROM objective_plans WHERE plan_id=?", (plan_id,)).fetchone() is None:
            raise ConductorError(f"unknown plan: {plan_id}")
        held = template_held_tasks(connection, plan_id)
        if not held:
            return {"plan_id": plan_id, "released": False, "released_task_ids": [], "message": PLAN_HIGH_RISK_RELEASE_NOTHING}
        intent_id = CURRENT_INTENT_ID.get() or "none"
        repository_id = None
        for item in held:
            row = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (item["task_id"],)).fetchone()
            repository_id = repository_id or str(row["repository_id"])
            append(connection, item["task_id"], RELEASE, None, text, actor, intent_id, utc_now())
            controller.db.audit(connection, actor=actor, event_type="TASK_HOLD_RELEASED", reason=text[:300], controller_version=__version__, policy_version=controller.policy.version,
                                repository_id=str(row["repository_id"]), task_id=item["task_id"],
                                details={"reason": text, "state": str(row["state"]), "released_by": "administrator", "plan_id": plan_id, "intent_id": intent_id})
        task_ids = [item["task_id"] for item in held]
        controller.db.audit(connection, actor=actor, event_type="PLAN_HIGH_RISK_RELEASED", reason=text[:300], controller_version=__version__, policy_version=controller.policy.version,
                            repository_id=repository_id, details={"plan_id": plan_id, "task_ids": task_ids, "reason": text, "released_by": "administrator", "released_by_actor": str(actor)[:128],
                                                                  "intent_id": intent_id})
    return {"plan_id": plan_id, "released": True, "released_task_ids": task_ids,
            "message": f"The hold on {len(task_ids)} task{'s' if len(task_ids) != 1 else ''} of this high-risk plan is released. The next scheduling pass starts them as it would have before."}


def release(controller: Any, task_id: str, *, reason: str | None = None, actor: str, details: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Release a hold (people only; the intent is human only).  Releasing a task that is not held is a no-op that says so.  The next maintenance pass picks the task up.

    ``details`` are added to the audit row (``release_for_plan`` uses it); the people-only rule belongs to the intent, not to this function, so a caller must already hold a person's decision.
    A hold a plan template's confirmation of a HIGH or CRITICAL plan put on the task (``is_template_high_risk``) is not released here: ``TemplateHoldKept`` says so in plain words.  An
    administrator's release of the plan (``release_template_high_risk``) lifts it, and so does a person's confirmation of a corrected plan (``release_for_plan`` with ``person``)."""
    from . import __version__
    from .database import CURRENT_INTENT_ID
    text = _clean_reason(reason)
    with controller.db.transaction() as connection:
        row = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
        newest_event = newest(connection, task_id)
        if newest_event is None or newest_event["kind"] != HOLD:
            return {"task_id": task_id, "held": False, "released": False, "message": "This task was not held, so nothing changed."}
        if is_template_high_risk(newest_event):
            raise TemplateHoldKept(TEMPLATE_HIGH_RISK_REFUSAL)
        append(connection, task_id, RELEASE, None, text, actor, CURRENT_INTENT_ID.get() or "none", utc_now())
        controller.db.audit(connection, actor=actor, event_type="TASK_HOLD_RELEASED", reason=(text or "a person released the hold")[:300], controller_version=__version__,
                            policy_version=controller.policy.version, repository_id=str(row["repository_id"]), task_id=task_id,
                            details={"reason": text, "state": str(row["state"]), **(dict(details) if details else {})})
    return {"task_id": task_id, "held": False, "released": True, "message": "The hold is released. The next scheduling pass starts the task as it would have before."}


def _confirmed_by_person(connection: Any, actor: str, person: bool) -> bool:
    """True when ``actor`` may lift a template hold by confirming a corrected plan: the caller says a person confirmed (``person``), the actor is named, and the actor is not
    recorded as an automation principal.  A principal with no row (the workstation's own local principal) counts as a person.  The actor's name decides nothing more
    (R27-FIXED-ACTORS): a person's device may carry a name the system also uses, and the system acting passes ``person`` false."""
    name = str(actor or "").strip()
    if not person or not name:
        return False
    row = connection.execute("SELECT principal_kind FROM operator_principals WHERE principal_id=?", (name,)).fetchone()
    return row is None or str(row[0]) == "human"


def release_for_plan(controller: Any, task_id: str, *, plan_id: str, actor: str, person: bool = False) -> dict[str, Any]:
    """Lift the hold on a task because a corrected plan that continues it was confirmed (FC-22.4, D-067).

    The confirmation is the person's: ``work.confirm`` is a human-only intent bound to the plan's digest, and the plan the person read said that confirming also lifts this hold.  So this
    does not repeat the people-only check of ``task.release_hold``; it records the actor who confirmed, the intent that carried the confirmation, a fixed reason, and
    ``released_by: plan_confirmation`` with the plan id in the audit row.  A task that is not held is left alone (nothing is appended).

    A hold that a plan template's confirmation of a HIGH or CRITICAL plan put on the task (ECO-D-257) is lifted only when a person confirmed the corrected plan: ``person`` is true (only
    the ``work.confirm`` path sets it), the actor is named, and the actor is not an automation principal.  A person who confirmed a corrected plan has read the
    work, which is what the template hold waits for.  The RELEASE row is appended here, because ``release`` still refuses that hold, and the audit row adds ``lifted_template_high_risk: true``.
    Otherwise the hold stays and the answer carries ``TEMPLATE_HIGH_RISK_REFUSAL``."""
    from . import __version__
    from .database import CURRENT_INTENT_ID
    try:
        return release(controller, task_id, reason=PLAN_CONFIRMATION_REASON, actor=actor, details={"released_by": "plan_confirmation", "plan_id": plan_id})
    except TemplateHoldKept as exc:
        kept = {"task_id": task_id, "held": True, "released": False, "message": str(exc)}
    with controller.db.transaction() as connection:
        newest_event = newest(connection, task_id)
        if not is_template_high_risk(newest_event) or not _confirmed_by_person(connection, actor, person):
            return kept
        row = connection.execute("SELECT state,repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        intent_id = CURRENT_INTENT_ID.get() or "none"
        append(connection, task_id, RELEASE, None, PLAN_CONFIRMATION_REASON, actor, intent_id, utc_now())
        controller.db.audit(connection, actor=actor, event_type="TASK_HOLD_RELEASED", reason=PLAN_CONFIRMATION_REASON[:300], controller_version=__version__,
                            policy_version=controller.policy.version, repository_id=str(row["repository_id"]), task_id=task_id,
                            details={"reason": PLAN_CONFIRMATION_REASON, "state": str(row["state"]), "released_by": "plan_confirmation", "plan_id": plan_id, "intent_id": intent_id,
                                     "lifted_template_high_risk": True})
    return {"task_id": task_id, "held": False, "released": True,
            "message": "The hold is released because a person confirmed a corrected plan for this task. The next scheduling pass starts the task as it would have before."}
