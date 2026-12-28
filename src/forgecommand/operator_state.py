"""Operator state: one plain answer to "is this fine, and if not, what do I do?" (Stage 11B).

Pure.  Controller facts go in (task states with their last-update time, and a
fixed set of health facts); every fact comes out as exactly one item:

``subject``  what the item is about (``task:<id>`` or ``health:<fact>``)
``state``    HEALTHY, DEGRADED, BLOCKED, WAITING, FAILED, or NEEDS_OPERATOR_ACTION
``reason``   plain language, never empty
``next_action``  a concrete ``forgecommand`` command, never empty
``auto_recoverable``  true when the controller will recover without a person
``evidence_ref``  the identifier to look at (a task ID or a health fact name)

An unknown task state or an unknown health value is never HEALTHY: it needs an
operator, with a command that shows the evidence.  RECONCILE_PENDING waits
until a staleness bound and only then asks for an operator, because the
controller never restarts remote work without proof it stopped.
"""
from __future__ import annotations

import json
import shlex
from datetime import UTC, datetime, timedelta
from typing import Any, Iterable, Mapping

from . import operator_commands as oc, time_words
from .job_qualification import NEEDS_QUALIFYING, needs_qualifying
from .qualification_suite import EXPIRY_WARNING_DAYS
from .runtime.omp import capability_label
from .states import TaskState

HEALTHY, DEGRADED, BLOCKED, WAITING, FAILED, NEEDS_OPERATOR_ACTION = (
    "HEALTHY", "DEGRADED", "BLOCKED", "WAITING", "FAILED", "NEEDS_OPERATOR_ACTION")
OPERATOR_STATES = (HEALTHY, DEGRADED, BLOCKED, WAITING, FAILED, NEEDS_OPERATOR_ACTION)
# A state needing a human outranks BLOCKED, which usually clears itself
# (full capacity pool, unreachable machine) once its cause is resolved.
SEVERITY = {HEALTHY: 0, WAITING: 1, DEGRADED: 2, BLOCKED: 3, NEEDS_OPERATOR_ACTION: 4, FAILED: 5}
RECONCILE_STALE_SECONDS = 900
TOKEN_EXPIRY_WARNING_DAYS = 7
TELEMETRY_GRANT_WARNING_DAYS = 7   # a remote machine's telemetry grant is warned about this long before it ends (P5-01)
MACHINE_CERTIFICATE_WARNING_DAYS = 5   # a work machine renews in its last 7 days, so one still on its certificate with 5 days left (or none) is off or cannot reach the controller (P5-05/P5-06)

# Legacy attention wording (reason, guidance) shown by the dashboard and API; kept word for word.
ATTENTION_GUIDANCE = {
    "BLOCKED": ("Blocked by controller state.", "Inspect the preserved controller evidence."),
    "BLOCKED_REMOTE_CONNECTIVITY": ("Remote connectivity is blocked.", "Inspect the preserved controller evidence."),
    "FAILED": ("A controller check failed.", "Inspect the preserved controller evidence."),
    "HUMAN_APPROVAL_REQUIRED": ("A human decision is required.", "Review the preserved controller evidence."),
    "POLICY_BLOCKED": ("Controller policy blocks this work.", "Inspect the preserved controller evidence."),
    "PUBLICATION_REVIEW_REQUIRED": ("Publication review is required.", "Review the preserved controller evidence."),
    "READY_FOR_MANUAL_PUBLICATION": ("Ready for manual publication; not published.", "Use the approved publication process if appropriate."),
    "RECONCILE_PENDING": ("Contact with the machine running this work was lost; the controller is waiting to reconcile.",
                          "No action needed unless this persists; the controller will not restart the work without proof it stopped."),
    "REMOTE_DIVERGENCE": ("Remote state differs from the recorded expectation.", "Inspect the preserved controller evidence."),
    "REWORK": ("Controller requested bounded rework.", "Inspect the preserved controller evidence."),
    "STALLED": ("Controller work is stalled.", "Inspect the preserved controller evidence."),
}

# state -> (operator state, reason, next-action template, auto_recoverable); {id} is the task ID.
_SHOW = "forgecommand task show {id}"
_TASK_RULES: dict[str, tuple[str, str, str, bool]] = {
    "QUEUED": (WAITING, "Queued: not started yet. `forgecommand task show` says exactly what it is waiting for.", "forgecommand task show {id}", True),
    "READY": (WAITING, "Ready: waiting to be dispatched to a worker.", "forgecommand task show {id}", True),
    "LEASED": (HEALTHY, "A worker holds the lease and is starting.", _SHOW, True),
    "RUNNING": (HEALTHY, "A worker is running this task.", _SHOW, True),
    "RESULT_PENDING": (HEALTHY, "The worker finished; the controller is collecting its result.", _SHOW, True),
    "VERIFYING_CODE": (HEALTHY, "The controller is running its own checks on the candidate.", _SHOW, True),
    "CODE_VALID": (HEALTHY, "The candidate passed the controller's checks.", _SHOW, True),
    "DOC_IMPACT_CHECK": (HEALTHY, "The controller is deciding whether documentation is needed.", _SHOW, True),
    "DOCUMENTING": (HEALTHY, "A documentation job is running.", _SHOW, True),
    "VERIFYING_DOCS": (HEALTHY, "The controller is verifying the documentation.", _SHOW, True),
    "READY_FOR_INTEGRATION": (WAITING, "The candidate passed its gates and is waiting for controller-owned integration.", "forgecommand integrate {id}", True),
    "AUTOMATED_REVIEW": (HEALTHY, "An independent review of the candidate is in progress.", "forgecommand task show {id}", True),
    "INTEGRATING": (HEALTHY, "The controller is verifying the candidate in an isolated integration worktree.", _SHOW, True),
    "ACCEPTED": (HEALTHY, "Accepted: the controller verified and integrated this work.", _SHOW, False),
    "CANCELED": (HEALTHY, "Canceled on purpose; partial state was preserved.", _SHOW, False),
    "CANCEL_REQUESTED": (WAITING, "Cancellation was requested; the controller is waiting for proof the worker stopped.", _SHOW, True),
    "STALLED": (NEEDS_OPERATOR_ACTION, "The work stopped making progress and the controller will not decide what happens next; a person must look at it.", "forgecommand task show {id}", False),
    "REWORK": (DEGRADED, "The controller asked for bounded rework; a new attempt follows within its limits.", _SHOW, True),
    "BLOCKED": (BLOCKED, "The work is blocked by controller state.", _SHOW, False),
    "BLOCKED_REMOTE_CONNECTIVITY": (BLOCKED, "The machine for this work cannot be reached.", "forgecommand machine list", True),
    "POLICY_BLOCKED": (BLOCKED, "Controller policy does not allow this work to continue.", "forgecommand task show {id}", False),
    "FAILED": (FAILED, "The work failed a controller check and will not be retried automatically.", "forgecommand task show {id}", False),
    "HUMAN_APPROVAL_REQUIRED": (NEEDS_OPERATOR_ACTION, "A person must decide whether to accept this change.", "forgecommand task approve {id} --reason \"Approved after reviewing the summary\"", False),
    "PUBLICATION_REVIEW_REQUIRED": (NEEDS_OPERATOR_ACTION, "A publication review by a person is required before publishing.", "forgecommand task show {id}", False),
    "READY_FOR_MANUAL_PUBLICATION": (NEEDS_OPERATOR_ACTION, "Ready for manual publication; the controller has not published anything.", "forgecommand task show {id}", False),
    "REMOTE_DIVERGENCE": (NEEDS_OPERATOR_ACTION, "Remote state differs from what the controller recorded; nothing was changed.", "forgecommand task show {id}", False),
}
STRANDED_REWORK_WORDS = {
    "BUDGET": "A required check did not pass and the automatic retries are spent. Nothing will start another attempt, so this waits for a person to decide: retry it with directions, or cancel it.",
    "REJECTED": "You sent it back with direction and no new attempt could start by itself, so it waits for a person to decide: retry it with directions, or cancel it.",
}
# The same two stops once the attempts themselves are spent: a plain retry cannot start, so only a corrected plan (or a fresh request) carries on.
STRANDED_REWORK_SPENT_WORDS = {
    "BUDGET": "A required check did not pass and the automatic retries and the attempts are spent. Retrying with directions prepares a corrected plan for you to confirm; if that is refused, cancel it and describe the work again.",
    "REJECTED": "You sent it back with direction, but its attempts are spent, so no new attempt starts. Retrying with directions prepares a corrected plan for you to confirm; if that is refused, cancel it and describe the work again.",
}
# Notification (category, condition) pairs the controller already emits per state; the notification schema is unchanged.
_PRESENTATION = {
    "HUMAN_APPROVAL_REQUIRED": ("APPROVAL", "WAITING_FOR_APPROVAL"), "PUBLICATION_REVIEW_REQUIRED": ("APPROVAL", "WAITING_FOR_APPROVAL"),
    "BLOCKED": ("BLOCKED", "BLOCKED"), "BLOCKED_REMOTE_CONNECTIVITY": ("BLOCKED", "BLOCKED"), "POLICY_BLOCKED": ("BLOCKED", "BLOCKED"),
    "REMOTE_DIVERGENCE": ("BLOCKED", "BLOCKED"), "STALLED": ("BLOCKED", "BLOCKED"), "RECONCILE_PENDING": ("BLOCKED", "BLOCKED"),
    "FAILED": ("FAILURE", "FAILED_CHECK"), "REWORK": ("FAILURE", "FAILED_CHECK"),
}


def task_presentation(state: str) -> tuple[str, str] | None:
    """The desktop notification pair for a task state, or None when no notification is sent."""
    return _PRESENTATION.get(str(state))


def _item(subject: str, state: str, reason: str, next_action: str, auto: bool, ref: str, **extra: Any) -> dict[str, Any]:
    return {"subject": subject, "state": state, "reason": reason, "next_action": next_action,
            "auto_recoverable": auto, "evidence_ref": ref, **extra}


def _parse(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


REVIEW_APPROVAL_STATES = ("HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED")
APPROVED_WORDS = ("A person approved this change. In SHADOW mode an approval is recorded and nothing is merged: "
                  "the change stays on its branch for you to take.")


def approval_record(connection: Any, task_id: str) -> Any:
    """The TASK_APPROVED audit row (audit_id, occurred_at, actor, details_json) a person recorded since the task last entered a human-decision state, or None.

    In SHADOW mode an approval is an audit record only and the task stays in its state, so the state alone cannot say it was handled.  This is
    the one rule `attention`, the request view, `status` and `task show` all use; a new entry into a human-decision state needs a new decision."""
    return connection.execute(
        "SELECT audit_id,occurred_at,actor,details_json FROM audit_events WHERE task_id=? AND event_type='TASK_APPROVED' AND audit_id>"
        "COALESCE((SELECT MAX(audit_id) FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' "
        "AND json_extract(details_json,'$.to') IN ('HUMAN_APPROVAL_REQUIRED','PUBLICATION_REVIEW_REQUIRED')),0) "
        "ORDER BY audit_id DESC LIMIT 1", (task_id, task_id)).fetchone()


def _set_of(connection: Any, task_id: str) -> str | None:
    """The set of work across a group's repositories a step belongs to, if any (its decision is the set's)."""
    try:
        row = connection.execute("SELECT m.set_id FROM plan_nodes pn JOIN work_set_members m ON m.objective_plan_id=pn.plan_id WHERE pn.task_id=? LIMIT 1", (task_id,)).fetchone()
    except Exception:  # noqa: BLE001 - a database older than schema 55 has no sets
        return None
    return None if row is None else str(row[0])


def approval_recorded(connection: Any, task_id: str) -> bool:
    return approval_record(connection, task_id) is not None


APPROVED_NOT_MERGED = "APPROVED_NOT_MERGED"


def effective_task_counts(connection: Any, counts: dict[str, int]) -> dict[str, int]:
    """The task counts by state with every task a person approved in SHADOW mode moved out of its decision state into ``APPROVED_NOT_MERGED``.

    ``counts`` is the stored count by state; it is not changed.  The one rule `status`, `tasks` and the Work page use, so none of them counts an approved task as waiting."""
    effective = dict(counts)
    marks = ",".join("?" for _ in REVIEW_APPROVAL_STATES)
    for row in connection.execute(f"SELECT task_id,state FROM tasks WHERE state IN ({marks})", REVIEW_APPROVAL_STATES).fetchall():
        if approval_recorded(connection, row[0]):
            effective[row[1]] = effective.get(row[1], 0) - 1
            if effective[row[1]] <= 0:
                del effective[row[1]]
            effective[APPROVED_NOT_MERGED] = effective.get(APPROVED_NOT_MERGED, 0) + 1
    return dict(sorted(effective.items()))
OBJECTIVE_TERMINAL_STATUSES = frozenset({"ACCEPTED", "APPROVAL_REQUIRED", APPROVED_NOT_MERGED, "BLOCKED_CAPABILITY", "FAILED", "STALLED", "TERMINAL_WITH_FAILURE"})


def objective_effective_status(stored: str, tasks: Iterable[tuple[str, str]], connection: Any) -> tuple[str, list[str]]:
    """(effective status, task ids whose approval is recorded) of one objective, from its steps' ``(task_id, state)``.

    A step waiting for a person's decision counts as waiting only when no approval is recorded for it (``approval_record``, the one rule `attention`, the request
    view, `status` and `task show` use).  In SHADOW mode the approval is an audit record and the step stays in its decision state, so a recorded approval settles it:
    when every step is accepted, ready for manual publication or approved that way, the objective is ``APPROVED_NOT_MERGED`` (approved; SHADOW mode merges nothing)."""
    pairs = [(str(task_id), str(state)) for task_id, state in tasks]
    states = [state for _task_id, state in pairs]
    review = [task_id for task_id, state in pairs if state in REVIEW_APPROVAL_STATES]
    approved = [task_id for task_id in review if approval_recorded(connection, task_id)]
    if states and all(state == TaskState.READY_FOR_MANUAL_PUBLICATION for state in states):
        return "COMPLETE_LOCALLY", approved
    if states and all(state == TaskState.ACCEPTED for state in states):
        return "ACCEPTED", approved
    if len(approved) < len(review):
        return "APPROVAL_REQUIRED", approved
    if any(state in {TaskState.FAILED, TaskState.CANCELED} for state in states):
        return "TERMINAL_WITH_FAILURE", approved
    if approved and all(state in {TaskState.ACCEPTED, TaskState.READY_FOR_MANUAL_PUBLICATION} or task_id in approved for task_id, state in pairs):
        return APPROVED_NOT_MERGED, approved
    return stored, approved


def approved_change(connection: Any, task_id: str) -> dict[str, Any] | None:
    """Where a change a person approved can be found, from controller records only (None when no approval is recorded).

    It names the attempt's branch and commit, the repository's registered local checkout and the exact commands to look at and take the change.
    Taking the change is the person's own action: the controller merged and published nothing."""
    record = approval_record(connection, task_id)
    if record is None:
        return None
    mode = connection.execute("SELECT json_extract(details_json,'$.rollout_mode') FROM audit_events WHERE audit_id=?", (record[0],)).fetchone()
    branch = connection.execute(
        "SELECT b.repository_id,b.branch_name,b.head_sha,b.base_sha,a.result_commit_sha,r.local_checkout,r.default_branch FROM branches b "
        "JOIN attempts a ON a.attempt_id=b.attempt_id LEFT JOIN repositories r ON r.repository_id=b.repository_id "
        "WHERE b.task_id=? ORDER BY a.attempt_number DESC LIMIT 1", (task_id,)).fetchone()
    from . import dependency_state
    out: dict[str, Any] = {"recorded": True, "approved_by": str(record[2])[:80], "approved_at": str(record[1]),
                           "rollout_mode": mode[0] if mode and mode[0] else None, "branch": None, "commit": None, "checkout": None,
                           "controller_worktree": None, "commands": [], "built_on": dependency_state.built_on(connection, task_id)}
    if branch is None:
        return out
    name = str(branch[1])
    out.update(branch=name, commit=branch[2] or branch[4], repository_id=str(branch[0]), base=branch[6])
    checkout = str(branch[5]) if branch[5] else None
    if checkout:
        out["checkout"] = checkout
        out["commands"] = [f"git -C {shlex.quote(checkout)} log -p {shlex.quote(str(branch[6]))}..{shlex.quote(name)}",
                           f"git -C {shlex.quote(checkout)} merge --ff-only {shlex.quote(name)}"]
    else:
        worktree = connection.execute("SELECT worktree_path FROM worktrees WHERE task_id=? AND branch_name=? ORDER BY created_at DESC LIMIT 1", (task_id, name)).fetchone()
        out["controller_worktree"] = str(worktree[0]) if worktree else None
    return out


def _waits_on(reason: Mapping[str, Any]) -> dict[str, Any]:
    """FC-31.6c1 (D-119): what ``visibility.operator_item`` needs, at read time and without the database, to give a reader of the task who may not read a step it waits for the words with
    that step taken out: the ids of those steps and the words (``queue_reason.for_reader`` with every step hidden).  Never reaches a reader: ``visibility.anonymise_operator`` removes both keys."""
    blockers = reason.get("blockers")
    if not blockers:
        return {}
    from . import queue_reason
    hidden = queue_reason.for_reader(dict(reason), lambda _task_id: False)
    return {"waits_on": [str(item["task_id"]) for item in blockers],
            "waits_hidden": {"reason": str(hidden["words"]), "auto_recoverable": False if hidden["code"] == "WAITING_FOR_DEPENDENCIES" else not hidden.get("forever")}}


def attempts_spent_of(row: Mapping[str, Any] | None) -> bool | None:
    """True when a task row says every attempt is used, ``None`` when the row carries no attempt numbers."""
    try:
        used, limit = int(row["current_attempt"]), int(row["attempt_limit"])    # type: ignore[index]
    except (KeyError, TypeError, ValueError):
        return None
    return used >= limit > 0


def classify_task(task_id: str, state: str, updated_at: Any = None, *, now: datetime | None = None,
                  reconcile_stale_seconds: int = RECONCILE_STALE_SECONDS,
                  capacity_refusal: Mapping[str, Any] | None = None,
                  dispatch_deferral: Mapping[str, Any] | None = None,
                  queued_reason: Mapping[str, Any] | None = None,
                  approval_recorded: bool = False, change_set: str | None = None,
                  transfer_alert: Mapping[str, Any] | None = None, stranded: str | None = None, attempts_spent: bool | None = None) -> dict[str, Any]:
    state = str(state)
    subject = f"task:{task_id}"
    if state == TaskState.REWORK and stranded:
        # REWORK with nothing queued to move it (stopped_work.stranded_rework): it waits for a person, whatever the generic rule says about a new attempt.
        words = (STRANDED_REWORK_SPENT_WORDS if attempts_spent else STRANDED_REWORK_WORDS)
        return _item(subject, NEEDS_OPERATOR_ACTION, words.get(stranded, words["BUDGET"]),"forgecommand attention", False, task_id, notification=_PRESENTATION.get(state))
    if state == TaskState.RESULT_PENDING and transfer_alert:
        # P7-03: the controller could not bring a remote result home on its own; the alert names the exact command that finishes it.
        return _item(subject, NEEDS_OPERATOR_ACTION, str(transfer_alert.get("message") or "The controller could not fetch this step's result from the other machine."),
                     str(transfer_alert.get("command") or f"forgecommand task show {task_id}"), False, task_id)
    if state in REVIEW_APPROVAL_STATES and approval_recorded:
        # A person already decided (SHADOW mode records the approval and leaves the task here): settled, not waiting on anyone.
        return _item(subject, HEALTHY, APPROVED_WORDS, f"forgecommand task show {task_id}", False, task_id, approval_recorded=True)
    if state in REVIEW_APPROVAL_STATES and change_set:
        # D-041: a step of a set of work across a group's repositories is decided with the whole set, so the person is pointed at the set.
        return _item(subject, NEEDS_OPERATOR_ACTION,
                     "This step is one part of a set of work across a repository group. The whole set is approved or rejected together, so that changes that only work together never land apart.",
                     f"forgecommand changeset show {change_set}", False, task_id, notification=_PRESENTATION.get(state), change_set=change_set)
    if (state == TaskState.QUEUED or (state == TaskState.READY and queued_reason and queued_reason.get("code") in {"HELD", "WORK_PROJECT_PAUSED"})) and queued_reason and queued_reason.get("words"):
        # The precise, controller-derived reason (queue_reason.queued_reason): the same words the request card shows.
        action = queued_reason.get("action")
        command = str(action["command"]) if isinstance(action, Mapping) and action.get("command") else f"forgecommand task show {task_id}"
        return _item(subject, WAITING, str(queued_reason["words"]), command, not queued_reason.get("forever"), task_id, **_waits_on(queued_reason))
    if state == TaskState.READY and dispatch_deferral and not capacity_refusal and wait_lead(str(dispatch_deferral.get("reason") or "")):
        # RC-X-WAIT-WORDS: kept for this machine: it starts by itself once a capability here is free, so it is waiting, not a decision for a person
        return _item(subject, WAITING, refusal_words(str(dispatch_deferral["reason"]))["words"], f"forgecommand task show {task_id}", True, task_id)
    if state == TaskState.READY and dispatch_deferral and not capacity_refusal and dispatch_deferral.get("words"):
        # HO-RUN-13: no capability can take the step; the recorded words name the role it needs, what the model servers here offer and the commands that fix or cancel it
        return _item(subject, NEEDS_OPERATOR_ACTION, str(dispatch_deferral["words"])[:900],
                     f"forgecommand task cancel {task_id} --reason \"no model can take it\"", False, task_id)
    if state == TaskState.READY and dispatch_deferral and not capacity_refusal:
        why = str(dispatch_deferral.get("reason") or "no reason was recorded")[:300]      # (ECO-D-247: the recorded words name the task by its id; a title is never put in)
        return _item(subject, NEEDS_OPERATOR_ACTION,
                     f"The controller cannot dispatch this ready task and will keep refusing until something changes: {why} Nothing was claimed or started.",
                     f"forgecommand task show {task_id}", False, task_id)
    if state == TaskState.READY and capacity_refusal:
        where = (f"pool {capacity_refusal['pool']!r}" if capacity_refusal.get("pool") else
                 f"machine {capacity_refusal['machine']!r}" if capacity_refusal.get("machine") else
                 f"endpoint {capability_label(capacity_refusal['capability'])!r}" if capacity_refusal.get("capability") else "the eligible capabilities")
        return _item(subject, BLOCKED, f"The last dispatch was refused because configured capacity is full ({where}); nothing was claimed or started, and the task stays ready.",
                     "forgecommand capacity show", True, task_id)
    if state == TaskState.RECONCILE_PENDING:
        moment, started = (now or datetime.now(UTC)), _parse(updated_at)
        # An unknown start time is never treated as "recent": it asks for an operator.
        if started is not None and (moment - started).total_seconds() <= reconcile_stale_seconds:
            return _item(subject, WAITING, "Contact with the machine running this work was lost; the controller is waiting to reconcile before doing anything.",
                         f"forgecommand task show {task_id}", True, task_id, notification=_PRESENTATION[state])
        return _item(subject, NEEDS_OPERATOR_ACTION,
                     f"The controller has been waiting more than {reconcile_stale_seconds // 60} minutes to reconcile this work with its machine and will not restart it without proof it stopped.",
                     "forgecommand recover", False, task_id, notification=_PRESENTATION[state])
    rule = _TASK_RULES.get(state)
    if rule is None:
        return _item(subject, NEEDS_OPERATOR_ACTION, f"The task is in a state this controller does not recognize ({state!r}); it is not treated as healthy.",
                     f"forgecommand task show {task_id}", False, task_id)
    operator, reason, command, auto = rule
    return _item(subject, operator, reason, command.format(id=task_id), auto, task_id, notification=_PRESENTATION.get(state))


def _issue_command(token: Mapping[str, Any]) -> str:
    """The exact renew command for one token: its principal, kind and scopes are reused; the old token is never touched."""
    scopes = " ".join(f"--scope {shlex.quote(str(scope))}" for scope in token["scopes"])
    return f"forgecommand token issue --principal {shlex.quote(str(token['principal_id']))} --kind {token['principal_kind']} {scopes} --expires-in 30d"


def _access_tokens(make: Any, detail: Mapping[str, Any]) -> dict[str, Any]:
    """Dashboard and API access tokens (D-020): warn TOKEN_EXPIRY_WARNING_DAYS ahead; never a token id, hash, or secret."""
    soon = list(detail.get("expiring") or [])
    if detail.get("listener") and not detail.get("active_read_tokens") and not detail.get("sign_in_without_token"):
        last = detail.get("last_read")
        command = _issue_command(last) if last else oc.token_issue_command()
        return make(NEEDS_OPERATOR_ACTION,
                    f"The authenticated dashboard/API listener is enabled but no active access token can read, and no account with a password or setup code and no sign-in provider exists, so every request is refused. "
                    f"Issue a new reader token ({'its previous principal is reused' if last else 'one per reading device'}).", command)
    if not soon:
        return make(HEALTHY, f"No access token expires within {TOKEN_EXPIRY_WARNING_DAYS} days.", "forgecommand token list", True)
    shown = ", ".join(f"{token['principal_id']} on {str(token['expires_at'])[:10]}" for token in soon[:5]) + (" and more" if len(soon) > 5 else "")
    return make(DEGRADED,
                f"{len(soon)} access token(s) expire within {TOKEN_EXPIRY_WARNING_DAYS} days: {shown}. After that, that device or automation is refused. "
                "Issue the replacement now, switch the device to it, then revoke the old token (see `forgecommand token list`, `forgecommand token revoke`).",
                _issue_command(soon[0]))


def _telemetry_grants(make: Any, detail: Mapping[str, Any]) -> dict[str, Any]:
    """Machine telemetry grants (P5-01): warn TELEMETRY_GRANT_WARNING_DAYS ahead, and when a grant is open but past its end.  Names the machine, endpoint, date and the revoke-then-grant-again commands."""
    ending = list(detail.get("ending") or [])
    if not ending:
        return make(HEALTHY, f"No machine telemetry grant ends within {TELEMETRY_GRANT_WARNING_DAYS} days.", "forgecommand machine list", True)
    first = ending[0]
    shown = "; ".join(f"{grant['machine_id']} (endpoint {grant['endpoint_id']}) {'ended' if grant.get('lapsed') else 'ends'} {str(grant['expires_at'])[:10]}" for grant in ending[:5]) + (" and more" if len(ending) > 5 else "")
    machine = shlex.quote(str(first["machine_id"]))
    grant = f"forgecommand machine telemetry-grant --machine-id {machine} --endpoint {shlex.quote(str(first['endpoint_id']))} --expires-days 365 --actor YOU --reason 'why the machine is still trusted'"
    lapsed = bool(first.get("lapsed"))
    revoke = f"forgecommand machine telemetry-revoke --machine-id {machine} --actor YOU --reason 'renewing the grant'"
    if lapsed:
        tail = "A grant that has already ended is renewed by giving it again; the machine's secure front stays closed until you do, then pauses a few minutes while the machine fetches its new certificate."
    else:
        tail = "To renew it, revoke the grant and give it again; the machine's secure front then pauses for a few minutes until the machine fetches its new certificate."
    return make(DEGRADED,
                f"{len(ending)} machine telemetry grant(s) end within {TELEMETRY_GRANT_WARNING_DAYS} days or already ended: {shown}. "
                "When a grant ends, the controller stops reading that machine's telemetry and the machine's secure front closes; the controller reaches the model server by pinned https or plain http, so that connection does not stop. " + tail,
                grant if lapsed else f"{revoke} && {grant}")


def _machine_certificates(make: Any, detail: Mapping[str, Any]) -> dict[str, Any]:
    """Machine certificates (P5-06): a certificate machine whose newest certificate ends within MACHINE_CERTIFICATE_WARNING_DAYS has not renewed (a running machine renews in its last 7 days),
    or has ended.  Names the machine, the date and the commands."""
    ending = list(detail.get("ending") or [])
    if not ending:
        return make(HEALTHY, f"No machine certificate ends within {MACHINE_CERTIFICATE_WARNING_DAYS} days.", "forgecommand machine list", True)
    first = ending[0]
    shown = "; ".join(f"{item['machine_id']} {'ended' if item.get('lapsed') else 'ends'} {str(item['not_after'])[:10]}" for item in ending[:5]) + (" and more" if len(ending) > 5 else "")
    machine = shlex.quote(str(first["machine_id"]))
    if first.get("lapsed"):
        renamed = shlex.quote(f"{first['machine_id']}-2")      # a concrete new name: the guard on bare placeholders refuses NEW-NAME
        fix = (f"forgecommand machine revoke --machine-id {machine} --actor YOU --reason 'certificate ended' "
               f"&& forgecommand machine code create --machine-id {renamed} --actor YOU")
        tail = "A machine whose certificate ended cannot renew by itself and does no work: revoke it and enroll it again under a new machine name (machines guide, 'Enroll the machine')."
    else:
        fix = "forgecommand machine list"
        tail = "A running machine renews by itself in its last 7 days: start the worker on that machine and check it can reach the controller, before the certificate ends."
    return make(DEGRADED, f"{len(ending)} machine certificate(s) end within {MACHINE_CERTIFICATE_WARNING_DAYS} days or already ended: {shown}. " + tail, fix)


def _machine_certificate_facts(connection: Any, now: datetime) -> dict[str, Any]:
    """Read-only: certificate machines (QUARANTINED or APPROVED, not SSH or KUBERNETES) whose newest CURRENT non-job certificate ends within the window or has ended.  Unreadable is "unknown"."""
    try:
        rows = connection.execute(
            "SELECT i.machine_id, MAX(c.not_after) FROM machine_identities i JOIN machine_certificates c ON c.machine_id=i.machine_id AND c.state='CURRENT' AND c.job_id IS NULL "
            "WHERE i.state IN ('QUARANTINED','APPROVED') AND i.kind='WORKER' GROUP BY i.machine_id ORDER BY 2, 1").fetchall()
        horizon = (now + timedelta(days=MACHINE_CERTIFICATE_WARNING_DAYS)).astimezone(UTC).isoformat(timespec="seconds")
        current = now.astimezone(UTC).isoformat(timespec="seconds")
        ending = [{"machine_id": row[0], "not_after": row[1], "lapsed": str(row[1]) <= current} for row in rows if str(row[1]) <= horizon]
    except Exception:  # noqa: BLE001 - unknown is never healthy
        return {"machine_certificates": "unknown", "machine_certificates_detail": {}}
    return {"machine_certificates": "expiring" if ending else "ok", "machine_certificates_detail": {"ending": ending}}


def _telemetry_grant_facts(connection: Any, now: datetime) -> dict[str, Any]:
    """Read-only: the open telemetry grants that end within the warning window or have already run out.  An unreadable answer is "unknown"."""
    try:
        rows = connection.execute("SELECT machine_id,endpoint_id,expires_at FROM machine_telemetry_grants WHERE ended_at IS NULL ORDER BY expires_at, machine_id").fetchall()
        horizon = (now + timedelta(days=TELEMETRY_GRANT_WARNING_DAYS)).astimezone(UTC).isoformat(timespec="seconds")
        current = now.astimezone(UTC).isoformat(timespec="seconds")
        ending = [{"machine_id": row[0], "endpoint_id": row[1], "expires_at": row[2], "lapsed": str(row[2]) <= current} for row in rows if str(row[2]) <= horizon]
    except Exception:  # noqa: BLE001 - unknown is never healthy
        return {"telemetry_grants": "unknown", "telemetry_grants_detail": {}}
    return {"telemetry_grants": "expiring" if ending else "ok", "telemetry_grants_detail": {"ending": ending}}


def _access_token_facts(connection: Any, settings: Any, now: datetime) -> dict[str, Any]:
    """Read-only: which active tokens expire soon, and whether the authenticated listener is in use.  An unreadable answer is "unknown"."""
    from pathlib import Path
    from .intents import ConnectionRows, api_listener_status, sign_in_methods, token_metadata
    try:
        listener = bool(api_listener_status(Path(settings.database).parent)["enabled"])
        tokens = token_metadata(connection, now)
        other_sign_in = sign_in_methods(ConnectionRows(connection), now).non_token
    except Exception:  # noqa: BLE001 - unknown is never healthy
        return {"access_tokens": "unknown", "access_tokens_detail": {}}
    horizon = now + timedelta(days=TOKEN_EXPIRY_WARNING_DAYS)
    active = [token for token in tokens if token["status"] == "ACTIVE"]
    readers = [token for token in active if "read" in token["scopes"]]

    def expiry(token: Mapping[str, Any]) -> datetime:
        return _parse(token["expires_at"]) or now

    def renewed(token: Mapping[str, Any]) -> bool:
        # The same principal already holds another active token that outlives the warning window and grants at least these scopes.
        return any(other is not token and other["principal_id"] == token["principal_id"] and expiry(other) > horizon
                   and set(other["scopes"]) >= set(token["scopes"]) for other in active)

    def window_end(token: Mapping[str, Any]) -> datetime:
        # A token issued to be short-lived is not an alarm: its warning window is the shorter of the standard window and a quarter of its own lifetime.
        # An unknown issue time keeps the standard window (unknown warns).
        issued = _parse(token.get("issued_at"))
        expires = _parse(token["expires_at"])
        if issued is None or expires is None or expires <= issued:
            return horizon
        return min(horizon, now + (expires - issued) / 4)

    expiring = sorted((token for token in active if expiry(token) <= window_end(token) and not renewed(token)), key=lambda token: (expiry(token), token["principal_id"]))
    previous = [token for token in tokens if "read" in token["scopes"] and not token["revoked_at"]]
    last = max(previous, key=expiry, default=None)
    summarize = lambda token: {key: token[key] for key in ("principal_id", "principal_kind", "scopes", "expires_at")}  # noqa: E731 - no token id, hash, or secret
    detail = {"listener": listener, "active_tokens": len(active), "active_read_tokens": len(readers), "sign_in_without_token": other_sign_in, "expiring": [summarize(token) for token in expiring],
              "last_read": None if last is None else summarize(last)}
    value = "no_read_token" if listener and not readers and not other_sign_in else "expiring" if expiring else "ok"
    return {"access_tokens": value, "access_tokens_detail": detail}


def _is_task(connection: Any, task_id: Any) -> bool:
    """Whether ``task_id`` names a task, so a sentence that carries it can be worded without it for a reader who may not read that task (ECO-D-232)."""
    try:
        return bool(task_id) and connection.execute("SELECT 1 FROM tasks WHERE task_id=?", (str(task_id),)).fetchone() is not None
    except Exception:  # noqa: BLE001 - an unreadable table names nothing
        return False


def _maintenance_facts(connection: Any, now: datetime | None) -> dict[str, Any]:
    """REL-05: whether the running controller is scheduling (startup recovery done, maintenance cycle recent) and its newest phase faults.

    Absent when no running controller has recorded it (a stopped controller, or one from before this record), so nothing is claimed either way."""
    from . import maintenance_state
    state = maintenance_state.read(connection)
    value, sentence = maintenance_state.assess(state, now=now)
    if value in {"absent", "stopped"}:
        return {}
    faults = maintenance_state.recent_faults(connection, state) if value != "ok" else []
    repeating = [{**fault, "task": fault["subject"]} if _is_task(connection, fault.get("subject")) else fault for fault in maintenance_state.open_faults(state)]
    if value == "ok" and repeating:      # scheduling runs, but a step keeps failing and holds its work back: shown until it stops recurring
        value = "fault_repeating"
    return {"maintenance": value, "maintenance_detail": {"sentence": sentence, "faults": faults, "open_faults": repeating, "recovered": bool((state or {}).get("recovered")),
                                                        "last_cycle_completed_at": (state or {}).get("last_cycle_completed_at")}}


def _health(fact: str, value: Any, detail: Any = None) -> dict[str, Any]:
    subject = f"health:{fact}"

    def make(state: str, reason: str, command: str, auto: bool = False) -> dict[str, Any]:
        return _item(subject, state, reason, command, auto, fact)

    unknown = make(NEEDS_OPERATOR_ACTION, f"The {fact.replace('_', ' ')} could not be determined, so it is not treated as healthy.", "forgecommand doctor")
    if fact == "database":
        return {"ok": make(HEALTHY, "The controller database is readable and passed its integrity check.", "forgecommand status", True),
                "schema_mismatch": make(BLOCKED, "The database schema does not match this release; nothing was changed.", "forgecommand doctor"),
                "integrity_failed": make(FAILED, "The database failed its integrity check; do not trust controller state.", "forgecommand doctor"),
                "missing": make(BLOCKED, "No controller database exists at this root yet.", "forgecommand doctor")}.get(value, unknown)
    if fact in {"emergency_stop", "paused", "workers_drain"}:
        if value is True:
            command = {"emergency_stop": f"forgecommand clear-emergency-stop {oc.reason_argument('clear')}", "paused": "forgecommand resume", "workers_drain": "forgecommand workers resume"}[fact]
            state = BLOCKED if fact == "emergency_stop" else WAITING
            return make(state, f"The {fact.replace('_', ' ')} switch is on, so no new work is dispatched.", command)
        if value is False:
            return make(HEALTHY, f"The {fact.replace('_', ' ')} switch is off.", "forgecommand status", True)
        return unknown
    if fact == "capacity_policy":
        return {"VALID": make(HEALTHY, "The capacity policy is valid.", "forgecommand capacity show", True),
                "INVALID": make(BLOCKED, "The capacity policy is invalid, so no new work is claimed.", "forgecommand capacity show"),
                "unknown": make(DEGRADED, "No capacity policy activation has been recorded yet, so whether capacity is configured is unknown.", "forgecommand capacity show")}.get(value, unknown)
    if fact == "capabilities":
        return {"available": make(HEALTHY, "A worker capability is available.", "forgecommand capabilities", True),
                "stale": make(DEGRADED, "Capability health is out of date. A running controller re-checks it every minute, so if this stays, the controller is probably not running.", "forgecommand capabilities --refresh", True),
                "unavailable": make(BLOCKED, "No worker capability is available.", "forgecommand capabilities --refresh"),
                "unknown": make(DEGRADED, "Capability health has not been observed yet.", "forgecommand capabilities --refresh", True)}.get(value, unknown)
    if fact == "machines":
        names = detail if isinstance(detail, (list, tuple)) and detail else None
        named = f" ({', '.join(str(name) for name in names)})" if names else ""
        command = f"forgecommand machine readiness --machine-id {names[0]}" if names else "forgecommand machine list"
        return {"ready": make(HEALTHY, "Every registered machine reports ready.", "forgecommand machine list", True),
                "unready": make(DEGRADED, f"A registered machine is not ready for work{named}.", command),
                "none": make(HEALTHY, "No remote machine is registered.", "forgecommand machine list", True),
                "unknown": make(DEGRADED, f"A machine's readiness is stale or has not been observed{named}.", command)}.get(value, unknown)
    if fact == "qualification":
        names = sorted(detail.get("unqualified", {})) if isinstance(detail, Mapping) else []
        listed = ", ".join(f"{capability_label(name)} ({detail['unqualified'][name]})" for name in names[:3]) + (" and more" if len(names) > 3 else "")
        # The one-step path (qualification run --activate) replaces build-identity/record/plan-activate/activate.
        commands = detail.get("commands", {}) if isinstance(detail, Mapping) else {}
        endpoint = names[0].split(":", 1)[-1] if names else (sorted(commands)[0] if commands else oc.primary_endpoint_id(None))
        build = commands.get(endpoint) or oc.qualification_run_command(None, endpoint)
        unusable = detail.get("unusable", {}) if isinstance(detail, Mapping) else {}
        gap = "; ".join(f"{info['model']} ({endpoint_id}) is in the Fleet but cannot take work: no usable qualification for {', '.join(info['roles'])}"
                        for endpoint_id, info in sorted(unusable.items())[:3]) + (" and more" if len(unusable) > 3 else "")
        if unusable:
            first_gap = sorted(unusable.items())[0]
            build = commands.get(first_gap[0]) or oc.qualification_run_command(None, first_gap[0], first_gap[1]["fleet_id"])
        good = detail.get("qualified", {}) if isinstance(detail, Mapping) else {}
        soon = detail.get("expiring", {}) if isinstance(detail, Mapping) else {}
        positive = "; ".join(f"{name} qualified ({info['kind']}, roles {', '.join(info['roles'])}) until {time_words.words(info['expires_at'], exact=True)}" for name, info in sorted(good.items())[:3])
        first = min(soon.items(), key=lambda pair: pair[1]["expires_at"]) if soon else None
        # FC-QUAL-FAST QF-6c (R3): each expiring server is named once, with its earliest expiry, so the attention item says which servers to renew.
        by_server: dict[str, str] = {}
        for info in soon.values():
            server = str(info["endpoint_id"])
            by_server[server] = min(by_server.get(server, str(info["expires_at"])), str(info["expires_at"]))
        expiring_words = "; ".join(f"The qualification of server {server} expires {time_words.words(when, exact=True)}" for server, when in sorted(by_server.items(), key=lambda pair: (pair[1], pair[0])))
        requalify = ((commands.get(first[1]["endpoint_id"]) or oc.qualification_run_command(None, first[1]["endpoint_id"], first[1]["fleet_id"]))
                     if first else build)
        if value in {"not_required", "not_required_unqualified"} and isinstance(detail, Mapping) and detail.get("repositories") == 0:
            # M12 (HO-RUN-04): with nothing registered, no policy asks for qualification yet; say that instead of "not gated", and name the next step.
            return make(HEALTHY if value == "not_required" else DEGRADED,
                        "No repository registered yet, so no work is dispatched. Register one first with `forgecommand repo add` and the checkout's full path "
                        "(example: forgecommand repo add /srv/example/project --visibility private --plan); its policy then decides whether the model must be qualified.",
                        "forgecommand repo add --help", value == "not_required")
        return {"qualified": _item(subject, HEALTHY, positive or "Every configured capability holds a valid qualification bound to this controller build.", "forgecommand status", True, fact, positive=True),
                "qualified_expiring": make(DEGRADED, f"{expiring_words} within {EXPIRY_WARNING_DAYS} days; after that dispatch to it is refused. Requalify before then, then activate the new qualification in the Fleet.", requalify) if first else unknown,
                "unqualified": make(NEEDS_OPERATOR_ACTION, (f"Policy requires qualified dispatch, but {listed or 'a configured capability'} has no valid qualification, so ready work is refused and stays ready. Requalify it, then activate it in the Fleet."
                                                            if not unusable else
                                                            ((f"{listed} has no valid qualification. " if names else "") + f"{gap}. Policy requires qualified dispatch, so ready work that needs those roles is refused and stays ready. "
                                                             "Qualify the model for this Fleet, then activate it, or requalify the whole Fleet.")), build),
                "not_required": make(HEALTHY, "Dispatch is not gated by qualification (require_qualified_dispatch is off); unqualified output is always human-reviewed.", build, True),
                "not_required_unqualified": make(DEGRADED, (f"Dispatch is not gated by qualification (require_qualified_dispatch is off) and {listed or 'a configured capability'} has no valid qualification; its output is always human-reviewed, never trusted."
                                                            if not unusable else
                                                            ((f"{listed} has no valid qualification. " if names else "") + f"{gap}. Dispatch is not gated by qualification (require_qualified_dispatch is off), so its output is always human-reviewed, never trusted. "
                                                             "Qualify the model for this Fleet, then activate it, or requalify the whole Fleet.")), build),
                "unknown": unknown}.get(value, unknown)
    if fact == "planner":
        from .agent_routing import planner_unassigned_words
        endpoints = [str(name) for name in (detail.get("endpoints") if isinstance(detail, Mapping) else None) or []]
        reason, command = planner_unassigned_words(endpoints)
        return make(NEEDS_OPERATOR_ACTION, reason, command) if value == "unassigned" else unknown
    if fact == "access_tokens":
        return _access_tokens(make, detail) if isinstance(detail, Mapping) and value in {"ok", "expiring", "no_read_token"} else unknown
    if fact == "telemetry_grants":
        return _telemetry_grants(make, detail) if isinstance(detail, Mapping) and value in {"ok", "expiring"} else unknown
    if fact == "machine_certificates":
        return _machine_certificates(make, detail) if isinstance(detail, Mapping) and value in {"ok", "expiring"} else unknown
    if fact == "maintenance":
        detail = detail if isinstance(detail, Mapping) else {}
        if value == "ok":
            return make(HEALTHY, "The controller completed startup recovery and its maintenance cycle is running.", "forgecommand status", True)
        if value == "fault_repeating":
            from .maintenance_state import phase_words
            faults = [fault for fault in detail.get("open_faults") or [] if isinstance(fault, Mapping)]
            first = faults[0] if faults else {}
            since = f" since {time_words.words(first.get('first_seen_at'), exact=True)}" if first.get("first_seen_at") else ""
            more = f" ({len(faults) - 1} more step{'s' if len(faults) > 2 else ''} keep failing too.)" if len(faults) > 1 else ""

            def sentence(what: str) -> str:
                return (f"The controller is running, but one step keeps failing{since}: {phase_words(str(first.get('phase') or ''))}{what} failed "
                        f"{first.get('count') or 'several'} times, last with {first.get('error_type')}: {str(first.get('error') or '').rstrip('.')}. The work it holds waits until the step succeeds.{more} "
                        "Check the controller with the command below; if the fault stays, restart the ForgeCommand service.")
            item = make(NEEDS_OPERATOR_ACTION, sentence(f" for {first.get('subject')}" if first.get("subject") else ""), "forgecommand doctor")
            if first.get("task"):      # ECO-D-232: a reader who may not read the task gets the words without its id (``visibility.operator_item``)
                item.update(reads_task=str(first["task"]), reason_unnamed=sentence(" for one task"))
            return item
        if value in {"recovery_incomplete", "stale"}:
            faults = detail.get("faults") or []
            last = faults[0] if faults and isinstance(faults[0], Mapping) else None
            fault = f" The last fault the controller recorded: {last.get('phase')} failed with {last.get('error_type')}: {last.get('error')}." if last else ""
            return make(BLOCKED, f"{detail.get('sentence') or 'The controller is not scheduling work.'}{fault} Check the controller with the command below; "
                                 "if the fault stays, restart the ForgeCommand service.", "forgecommand doctor")
        return unknown
    if fact == "failed_runtimes":
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            if value == 0:
                return make(HEALTHY, "No unacknowledged worker runtime failure.", "forgecommand status", True)
            return make(NEEDS_OPERATOR_ACTION, (f"{value} failed worker run has" if value == 1 else f"{value} failed worker runs have") + " not been acknowledged; their results were preserved. Check them, then acknowledge them so they stop counting.",
                        f"forgecommand acknowledge-failures {oc.reason_argument('acknowledge')}")
        return unknown
    return unknown


INTERRUPTED_TITLE = "An interrupted request needs attention"


def _interrupted_intent(intent: Mapping[str, Any]) -> dict[str, Any]:
    """A request the controller recorded as interrupted (FR-23): nothing was reported as done.

    The page knows the item by ``interrupted`` and shows ``title``.  A task target reaches a reader as ``task`` only through ``visibility.operator_item``."""
    intent_id = str(intent.get("intent_id") or "unknown")
    kind, target = str(intent.get("intent_type") or "request")[:64], str(intent.get("target") or "")[:128]
    def sentence(what: str) -> str:
        return (f"The {kind} request for {what} was interrupted before it finished (the controller stopped). Nothing was reported as done; check the target's state, "
                "then send it again with a new idempotency key if it is still wanted.")
    extra = {"reads_task": target, "reason_unnamed": sentence("a task")} if intent.get("target_is_task") else {}      # ECO-D-232: see ``visibility.operator_item``
    return _item(f"intent:{intent_id}", NEEDS_OPERATOR_ACTION, sentence(target), "forgecommand status", False, intent_id,
                 interrupted=True, title=INTERRUPTED_TITLE, **extra)


HEALTH_FACTS = ("database", "emergency_stop", "paused", "workers_drain", "capacity_policy", "capabilities", "machines", "failed_runtimes")


def classify(facts: Mapping[str, Any], *, now: datetime | None = None) -> list[dict[str, Any]]:
    """One item per task and per health fact.  A health fact missing from ``facts`` is unknown, not healthy."""
    items = [classify_task(str(task["task_id"]), str(task["state"]), task.get("updated_at"), now=now,
                           reconcile_stale_seconds=int(facts.get("reconcile_stale_seconds", RECONCILE_STALE_SECONDS)),
                           capacity_refusal=task.get("capacity_refusal"), dispatch_deferral=task.get("dispatch_deferral"), queued_reason=task.get("queued_reason"),
                           approval_recorded=bool(task.get("approval_recorded")), change_set=task.get("change_set"),
                           transfer_alert=task.get("transfer_alert"), stranded=task.get("stranded_rework"))
             for task in facts.get("tasks", [])]
    items.extend(_interrupted_intent(intent) for intent in facts.get("interrupted_intents", []))
    health = facts.get("health", {})
    items.extend(_health(fact, health.get(fact), (health.get("machines_detail") or {}).get(health.get(fact)) if fact == "machines" else None) for fact in HEALTH_FACTS)
    if "qualification" in health:  # present only when the caller supplied the settings it is derived from (D-013)
        items.append(_health("qualification", health["qualification"], health.get("qualification_detail")))
    if health.get("planner") == "unassigned":  # present only when the planner list is empty although the Fleet holds a qualified planner role
        items.append(_health("planner", "unassigned", health.get("planner_detail")))
    if "access_tokens" in health:  # likewise: derived only when the settings (listener location) were supplied
        items.append(_health("access_tokens", health["access_tokens"], health.get("access_tokens_detail")))
    if "telemetry_grants" in health:
        items.append(_health("telemetry_grants", health["telemetry_grants"], health.get("telemetry_grants_detail")))
    if "machine_certificates" in health:
        items.append(_health("machine_certificates", health["machine_certificates"], health.get("machine_certificates_detail")))
    if "maintenance" in health:  # present only when a running controller has recorded it (REL-05)
        items.append(_health("maintenance", health["maintenance"], health.get("maintenance_detail")))
    return items


def qualification_needs_action(item: Mapping[str, Any]) -> bool:
    """True when a ``health:qualification`` item asks a person to act (Stage 14 ``attention``).

    A missing, blocked or failed qualification does.  A DEGRADED one does only for the expiring-qualification warning (its reason says to
    requalify); "dispatch is not gated" is information, because that output is always human-reviewed.  The wording is matched here, next to
    the text it matches."""
    state = item.get("state")
    return state in {NEEDS_OPERATOR_ACTION, BLOCKED, FAILED} or (state == DEGRADED and "Requalify before then" in str(item.get("reason", "")))


def worst_state(items: Iterable[Mapping[str, Any]]) -> str:
    return max((item["state"] for item in items), key=SEVERITY.__getitem__, default=HEALTHY)


def rollup(items: list[dict[str, Any]], *, tasks_truncated: bool | None = None) -> dict[str, Any]:
    counts = {state: 0 for state in OPERATOR_STATES}
    for item in items:
        counts[item["state"]] += 1
    worst = worst_state(items)
    leading = next((item for item in sorted(items, key=lambda item: -SEVERITY[item["state"]]) if item["state"] == worst), None)
    # (FC-31.6c1) a waiting lead keeps the two keys ``visibility.WAITS_KEYS`` so that ``visibility.anonymise_operator`` can word it for a reader; no reader is shown them
    result: dict[str, Any] = {"state": worst, "counts": counts, "lead": None if worst == HEALTHY or leading is None else
                              {key: leading[key] for key in ("subject", "reason", "next_action", "waits_on", "waits_hidden", "reads_task", "reason_unnamed",
                                                                                     "interrupted", "title") if key in leading}}
    if tasks_truncated is not None:
        # True when more unfinished tasks exist than were classified; the worst-state tasks are always among those shown.
        result["tasks_truncated"] = bool(tasks_truncated)
    return result


def doctor_item(check_id: str, status: str, reason: str, remediation: str | None) -> dict[str, Any]:
    """A doctor check as an operator-state item (HEALTHY/DEGRADED/BLOCKED pass through; INTERNAL_ERROR is FAILED)."""
    state = {"HEALTHY": HEALTHY, "DEGRADED": DEGRADED, "BLOCKED": BLOCKED}.get(status, FAILED)
    text = (reason or "no detail recorded") + (f" {remediation}" if remediation and state != HEALTHY else "")
    return _item(f"doctor:{check_id}", state, text, "forgecommand doctor", state == HEALTHY, check_id)


def format_lines(items: list[dict[str, Any]], *, include_healthy: bool = False) -> list[str]:
    """Human-readable lines, worst first."""
    lines = []
    for item in sorted(items, key=lambda item: (-SEVERITY[item["state"]], item["subject"])):
        if item["state"] == HEALTHY and not include_healthy:
            continue
        lines.append(f"[{item['state']}] {item['subject']}: {item['reason']} Next: {item['next_action']}")
    return lines


def positive_lines(items: list[dict[str, Any]]) -> list[str]:
    """Positive visibility (D-014): the one healthy line worth printing, a required qualification with its kind, roles and expiry."""
    return [f"[{item['state']}] {item['subject']}: {item['reason']}" for item in items if item.get("positive") and item["state"] == HEALTHY]


def healthy_summary(connection: Any, settings: Any, *, now: datetime | None = None) -> dict[str, Any]:
    """The healthy facts an operator needs to see (D-017): the active Fleet and each qualified capability's kind, roles and expiry.

    Informational only: it never changes ``operator_view`` classification.  Unknown or unreadable evidence yields ``None`` / an
    empty list, never an invented healthy fact."""
    from .policy_store import live_policies_body
    from .qualification_gate import active_fleet_suite_note, load_active_fleet, qualification_health
    current = (now or datetime.now(UTC)).astimezone(UTC)
    fleet_info: dict[str, Any] | None = None
    try:
        fleet, _reason = load_active_fleet(connection)
        if fleet is not None:
            fleet_info = {"fleet_id": str(fleet.activation["fleet_id"]), "activated_at": str(fleet.activation["occurred_at"])}
    except Exception:  # noqa: BLE001 - unknown is reported as no Fleet, never as healthy
        fleet_info = None
    qualifications: list[dict[str, Any]] = []
    try:
        _value, detail = qualification_health(connection, settings, live_policies_body(settings, connection), now=current)
        for capability, info in sorted((detail.get("qualified") or {}).items()):
            expires = _parse(info.get("expires_at"))
            qualifications.append({"capability_id": capability, "kind": info["kind"], "roles": list(info["roles"]), "expires_at": info["expires_at"],
                                   "days_left": None if expires is None else max(0, (expires - current).days)})
    except Exception:  # noqa: BLE001
        qualifications = []
    return {"fleet": fleet_info, "qualifications": qualifications, "suite_note": active_fleet_suite_note(connection)}


def transfer_alert(connection: Any, task_id: str) -> dict[str, Any] | None:
    """The one RESULT_TRANSFER_NEEDS_PERSON alert (message, command) for the task's current attempt, or None."""
    import json
    row = connection.execute(
        "SELECT details_json FROM audit_events WHERE task_id=? AND event_type='RESULT_TRANSFER_NEEDS_PERSON' "
        "AND attempt_id=(SELECT attempt_id FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1) ORDER BY audit_id DESC LIMIT 1",
        (task_id, task_id)).fetchone()     # only the current attempt's alert: an earlier attempt's alert names an attempt that is no longer the one waiting
    try:
        body = json.loads(row[0]) if row else None
    except (TypeError, ValueError):
        body = None
    return body if isinstance(body, dict) else None


def _latest_refusals(connection: Any, task_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """(capacity refusal, other dispatch deferral): only the newest refusal of either kind, unless a later successful claim superseded it."""
    import json
    row = connection.execute(
        "SELECT audit_id,event_type,details_json FROM audit_events WHERE task_id=? AND event_type IN ('DISPATCH_REFUSED_CAPACITY','DISPATCH_DEFERRED') ORDER BY audit_id DESC LIMIT 1", (task_id,)).fetchone()
    if row is None:
        return None, None
    later = connection.execute(
        "SELECT 1 FROM audit_events WHERE task_id=? AND event_type='CAPABILITY_CAPACITY_ACQUIRED' AND audit_id>? LIMIT 1", (task_id, row[0])).fetchone()
    if later is not None:
        return None, None
    try:
        body = json.loads(row[2])
    except (TypeError, ValueError):
        return None, None
    if not isinstance(body, dict):
        return None, None
    if row[1] == "DISPATCH_DEFERRED":
        local = body.pop("local_words", None)      # the words with this controller's root in their commands: for a terminal, never for an API answer
        if isinstance(local, str) and local and not oc.in_api_answer():
            body["words"] = local
        return None, body if body.get("code") == "dispatch_refused" else None
    return (body if body.get("code") in {"capacity_pool_exhausted", "machine_capacity_exhausted", "capacity_exhausted"} else None), None


latest_refusals = _latest_refusals


def refused_ready_tasks(connection: Any) -> dict[str, str]:
    """HO-RUN-12: READY tasks that no capability here can take, for a reason waiting does not clear (the dispatch recorded words for it), as {task_id: those words}.
    They are stuck as surely as a blocked task, so `blockers` lists them."""
    found: dict[str, str] = {}
    for (task_id,) in connection.execute("SELECT task_id FROM tasks WHERE state='READY' ORDER BY updated_at DESC,task_id LIMIT 200").fetchall():
        words = no_capability_status(connection, str(task_id))
        if words:
            found[str(task_id)] = words
    return found


def no_capability_status(connection: Any, task_id: str) -> str | None:
    """For a READY task: the words recorded when no capability here could take it (and waiting does not clear that), else None."""
    _capacity, deferral = _latest_refusals(connection, task_id)
    return str(deferral["words"])[:900] if deferral is not None and no_server_case(deferral) else None


def no_server_case(deferral: Mapping[str, Any]) -> bool:
    """True when a recorded deferral says no capability here can take the task, in words.  A page shows these with ``NO_SERVER_GUIDE_LINK``."""
    return str(deferral.get("reason") or "").startswith("no eligible capability") and bool(deferral.get("words"))


def wait_lead(reason: str) -> str:
    """RC-X-WAIT-WORDS: the wait sentences a recorded deferral starts with when the step is only waiting for this machine (``""`` for any other reason).

    The serve loop puts them in front of the reason (``dispatch.wait_words``).  dispatch is read here, when asked, because it is a large module that reads this one."""
    from .dispatch import wait_words
    lead = wait_words(reason)
    return lead if lead and reason.startswith(lead) else ""


def reason_evidence(reason: str) -> str:
    """The recorded reason as evidence: a wait's leading sentences are already in the words, so they are taken off and the id after them is shown."""
    lead = wait_lead(reason)
    return reason[len(lead):].lstrip() if lead else reason


def refusal_words(reason: str, role: str | None = None) -> dict[str, Any]:
    """A ready task the controller keeps refusing (D-023), in plain words: ``{code, forever, words}``.

    ``forever`` is True when waiting cannot fix it (no worker offers the task's role, nothing qualified, or policy refuses), so the person is told
    so and offered Cancel instead of a command to run.  The recorded reason is never dropped: callers show it as evidence.
    A step kept for this machine is only waiting: ``forever`` is False and the words are the recorded wait sentence and the next step a refused start gives.
    """
    lead = wait_lead(reason)
    if lead:
        from .task_refusals import LINES
        return {"code": "WAITING_FOR_THIS_MACHINE", "forever": False, "words": f"{lead} {LINES['waits_for_this_machine']}"}
    lowered = reason.lower()
    needs = f"the role '{role}'" if role else "the role this task needs"
    if "model_role_mismatch" in lowered:
        return {"code": "NO_WORKER_FOR_ROLE", "forever": True,
                "words": (f"Waiting: no worker is configured for {needs}, so this task cannot start and will not start by waiting. "
                          "Cancel it, or have the operator add that role to a model endpoint and qualify it (model server changes guide, 'Add a role to a model server').")}
    if "qualif" in lowered:
        return {"code": "NO_QUALIFIED_WORKER", "forever": True,
                "words": (f"Waiting: no qualified worker is available for {needs}. The controller never starts work on an unqualified model. "
                          "Cancel the task, or have the operator requalify the endpoint (fleet qualification guide, 'Requalify the Fleet').")}
    return {"code": "DISPATCH_REFUSED", "forever": True,
            "words": "The controller refused to start this task and will keep refusing until something changes. Cancel it, or read the reason and fix its cause."}


def _capacity_refusal(connection: Any, task_id: str) -> dict[str, Any] | None:
    return _latest_refusals(connection, task_id)[0]


def _machine_readiness(connection: Any, now: datetime) -> tuple[str, dict[str, list[str]]]:
    """Aggregate fresh readiness of every enabled remote machine from the registry (SELECTs only)."""
    from .machines import READINESS_CATEGORIES, load_machine_snapshot
    ids = [row[0] for row in connection.execute("SELECT DISTINCT machine_id FROM machine_manifest_imports ORDER BY machine_id")]
    unready: list[str] = []
    unknown: list[str] = []
    for machine_id in ids:
        snapshot = load_machine_snapshot(connection, machine_id)
        if snapshot is None:
            unknown.append(machine_id)
            continue
        if not snapshot.machine.enabled:
            continue
        needed = [name for name in READINESS_CATEGORIES if name != "CREDENTIAL"]
        facts = [snapshot.readiness.get(name) for name in needed]
        if any(fact is not None and fact.outcome not in ("READY", "UNKNOWN") for fact in facts):
            unready.append(machine_id)
        elif any(fact is None or fact.outcome == "UNKNOWN" or fact.stale_after <= now for fact in facts):
            unknown.append(machine_id)
    state = "unready" if unready else "unknown" if unknown else "ready" if ids else "none"
    return state, {"unready": unready, "unknown": unknown}


def _attention_states() -> tuple[str, ...]:
    """Every known task state that is not simply healthy or waiting; unknown states are found by exclusion in SQL."""
    return tuple(sorted({state for state, rule in _TASK_RULES.items() if rule[0] in {HEALTHY, WAITING}} | {"ACCEPTED", "CANCELED"}))


def operator_view(connection: Any, *, now: datetime | None = None, task_limit: int = 200, settings: Any = None, names: bool = True) -> tuple[list[dict[str, Any]], bool]:
    """(classified items, tasks_truncated) from a read-only connection: the one call every operator surface makes.

    With ``settings`` the ``qualification`` health item is derived too (D-013); without it that item is simply absent.  ``names`` False keeps task names (a person's
    text) out of every item, for a copy that must carry none (the diagnostics bundle).  A name is only ever put in an item whose subject is that task, so
    ``visibility.anonymise_operator`` replaces the whole item for a reader who may not read it (D-033)."""
    facts = facts_from_connection(connection, now=now, task_limit=task_limit, settings=settings, names=names)
    return classify(facts, now=now), bool(facts["tasks_truncated"])


def _held_ready_sql() -> str:
    from . import project_holds, task_holds
    return f"({task_holds.held_sql('tasks.task_id')} OR {project_holds.paused_task_sql('tasks.task_id')})"      # FC-22.3: a READY task a person holds is always classified (FC-31.2: so is one whose work project is paused)


def facts_from_connection(connection: Any, *, now: datetime | None = None, task_limit: int = 200, settings: Any = None, names: bool = True) -> dict[str, Any]:
    """Collect classification facts with SELECTs only, from a read-only connection (database health is the caller's).

    The newest ``task_limit`` unfinished tasks are always classified.  Tasks that need attention (anything not
    healthy or waiting, and any state this release does not recognize) are always included as well, up to a bound,
    so an old BLOCKED or STALLED task can never be hidden behind newer healthy work.  ``tasks_truncated`` says
    when unfinished tasks remain unclassified.
    """
    now = now or datetime.now(UTC)
    rows = connection.execute(
        "SELECT task_id,state,updated_at FROM tasks WHERE state NOT IN ('ACCEPTED','CANCELED') ORDER BY updated_at DESC,task_id LIMIT ?", (task_limit,)).fetchall()
    shown = {row[0] for row in rows}
    quiet = _attention_states()
    extra = [row for row in connection.execute(
        f"SELECT task_id,state,updated_at FROM tasks WHERE state NOT IN ({','.join('?' for _ in quiet)}) "
        "OR (state='READY' AND task_id IN (SELECT task_id FROM audit_events WHERE event_type IN ('DISPATCH_DEFERRED','DISPATCH_REFUSED_CAPACITY'))) "
        f"OR (state='READY' AND {_held_ready_sql()}) "
        "ORDER BY updated_at DESC,task_id LIMIT ?",
        (*quiet, task_limit * 4)).fetchall() if row[0] not in shown]
    rows = list(rows) + extra
    total = int(connection.execute("SELECT COUNT(*) FROM tasks WHERE state NOT IN ('ACCEPTED','CANCELED')").fetchone()[0])
    switches = {row[0]: row[1] == "true" for row in connection.execute("SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')")}
    last = connection.execute("SELECT state FROM capacity_policy_activations ORDER BY sequence_id DESC LIMIT 1").fetchone()
    capabilities = [(row[0], row[1], row[2]) for row in connection.execute("SELECT availability,dispatchable,stale_after FROM worker_capabilities")]
    fresh = [item for item in capabilities if (_parse(item[2]) or now) > now] if capabilities else []
    if not capabilities:
        capability_state = "unknown"
    elif any(item[0] == "AVAILABLE" and item[1] for item in fresh):
        capability_state = "available"
    elif any(item[0] == "AVAILABLE" and item[1] for item in capabilities):
        capability_state = "stale"
    else:
        capability_state = "unavailable"
    from . import stopped_work
    machine_state, machine_detail = _machine_readiness(connection, now)
    from .runtime_failures import count_unacknowledged
    failed = count_unacknowledged(connection)
    refusals = {row[0]: _latest_refusals(connection, row[0]) for row in rows if row[1] == "READY"}
    reasons: dict[str, Any] = {}
    from . import project_holds, task_holds
    ready_ids = [row[0] for row in rows if row[1] == "READY"]
    held_ready = {**project_holds.paused_among(connection, ready_ids), **task_holds.held_among(connection, ready_ids)}      # FC-22.3: a READY task a person holds is waiting for that person, not for the scheduler (FC-31.2: and so is one whose work project a person paused)
    if any(row[1] == "QUEUED" for row in rows) or held_ready:
        from . import queue_reason
        shared = queue_reason.context(connection, settings, now)
        reasons = {row[0]: queue_reason.queued_reason(connection, row[0], state=row[1], ctx=shared) for row in rows if row[1] == "QUEUED" or row[0] in held_ready}
    # Interrupted intents are shown for one day after they were recorded; older ones stay in the ledger only.
    try:
        interrupted = [{"intent_id": row[0], "intent_type": row[1], "target": row[2], **({"target_is_task": True} if _is_task(connection, row[2]) else {})}
                       for row in connection.execute(
            "SELECT intent_id,intent_type,target FROM controller_intents WHERE outcome='FAILED' AND json_extract(result_json,'$.error')='interrupted' "
            "AND completed_at>=? ORDER BY completed_at DESC LIMIT 20", ((now - timedelta(days=1)).isoformat(timespec="seconds"),)).fetchall()]
    except Exception:  # a database older than the intent ledger has none
        interrupted = []
    qualification: dict[str, Any] = {}
    if settings is not None:
        from .policy_store import live_policies_body
        from .qualification_gate import qualification_health
        try:
            policies = live_policies_body(settings, connection)
        except Exception:  # an unreadable policy file is an unknown, never healthy
            policies = None
        value, detail = ("unknown", {}) if policies is None else qualification_health(connection, settings, policies, now=now)
        from .qualification_gate import planner_unassigned
        lacking_planner = planner_unassigned(connection, settings, now=now)
        qualification = {"qualification": value, "qualification_detail": detail, **({"planner": "unassigned", "planner_detail": {"endpoints": lacking_planner}} if lacking_planner else {}),
                         **_access_token_facts(connection, settings, now), **_telemetry_grant_facts(connection, now), **_machine_certificate_facts(connection, now)}
    return {
        "tasks_truncated": total > len(rows), "tasks_total": total,
        "interrupted_intents": interrupted,
        "tasks": [{"task_id": row[0], "state": row[1], "updated_at": row[2],
                   "capacity_refusal": refusals.get(row[0], (None, None))[0], "dispatch_deferral": refusals.get(row[0], (None, None))[1],
                   **({"queued_reason": reasons[row[0]]} if row[0] in reasons else {}),
                   **({"transfer_alert": found_alert} if row[1] == "RESULT_PENDING" and (found_alert := transfer_alert(connection, row[0])) else {}),
                   **({"approval_recorded": approval_recorded(connection, row[0])} if row[1] in REVIEW_APPROVAL_STATES else {}),
                   **({"stranded_rework": found_stranded} if row[1] == "REWORK" and (found_stranded := stopped_work.stranded_rework(connection, row[0])) else {}),
                   **({"change_set": found} if row[1] in REVIEW_APPROVAL_STATES and (found := _set_of(connection, row[0])) else {})} for row in rows],
        "health": {"database": "ok", "emergency_stop": switches.get("emergency_stop", False), "paused": switches.get("paused", False),
                   "workers_drain": switches.get("workers_drain", False), "capacity_policy": "unknown" if last is None else str(last[0]),
                   "capabilities": capability_state, "machines": machine_state, "machines_detail": machine_detail, "failed_runtimes": int(failed), **qualification, **_maintenance_facts(connection, now)},
    }


# ---- the Status page health summary (Stage 16c, D-024) ----------------------------------------------------------------
UNKNOWN = "UNKNOWN"
ROW_LEVEL = {HEALTHY: "ok", WAITING: "amber", DEGRADED: "amber", UNKNOWN: "amber", BLOCKED: "red", NEEDS_OPERATOR_ACTION: "red", FAILED: "red"}
ROW_WORDS = {HEALTHY: "Healthy", WAITING: "Waiting", DEGRADED: "Needs attention soon", UNKNOWN: "Unknown", BLOCKED: "Blocked", NEEDS_OPERATOR_ACTION: "Needs you", FAILED: "Failed"}
_ROW_SEVERITY = {**SEVERITY, UNKNOWN: 2}
_GIB = 1_073_741_824


def _gib(value: Any) -> str:
    return "unknown" if not isinstance(value, int) or isinstance(value, bool) else f"{value / _GIB:.1f} GiB"


RESTORE_GUIDE_LINK = "/docs#administer-from-the-cli/restore-a-backup"
"""The Docs page section a failed integrity check points to (P10-05)."""
NO_SERVER_GUIDE_LINK = "/docs#administer-from-the-cli/when-no-model-server-can-take-a-task"
"""The Docs page section for a ready task that no model server can take."""


#: PX-11 P4 S4 (ECO-D-142): the states of the ``input_reader_ceiling`` fact (authenticated ``/health`` and the signed-in Controller row).
CEILING_REACHED, CEILING_NOT_RECORDED = "reached", "could_not_be_recorded"
_CEILING_NUMBERS = ("ceiling", "live", "refusals")


def _ceiling_numbers(record: Mapping[str, Any]) -> dict[str, int | None]:
    return {key: record.get(key) if isinstance(record.get(key), int) and not isinstance(record.get(key), bool) else None for key in _CEILING_NUMBERS}


def ceiling_not_known(reason: str) -> dict[str, Any]:
    """PX-R6 S7 (ECO-D-143): the exact event shape when its values are not known: ``{"state": "could_not_be_recorded", "reason", "at": None, "ceiling": None, "live": None,
    "refusals": None}``.  ``reason`` is one of ``worker_routes.CEILING_REASONS`` (anything else reads ``"unreadable"``): never a number made up, an OS error's text or a path."""
    from .worker_routes import CEILING_REASONS, CEILING_UNREADABLE
    return {"state": CEILING_NOT_RECORDED, "reason": reason if reason in CEILING_REASONS else CEILING_UNREADABLE, "at": None, **dict.fromkeys(_CEILING_NUMBERS)}


def input_reader_ceiling_event(database: Any) -> dict[str, Any] | None:
    """PX-11 P4 S4 (ECO-D-142): the reader-ceiling event for the controller whose database is ``database``, or ``None`` only when it was never reached (nothing in this
    process's memory and no persisted record found at the start) or the database is not known.

    Memory only (PX-R6 S6, ECO-D-143): this process's event (``worker_routes.READER_CEILING_EVENTS``) first, else what the controller's start read from the persisted record
    (``READER_CEILING_EVENTS.persisted``, loaded once by ``load_persisted``).  No request ever opens the file.  Shapes (S7):

    * ``{"state": "reached", "at", "ceiling", "live", "refusals"}``: the event and its values;
    * ``{"state": "could_not_be_recorded", "reason": "write_failed", "at", "ceiling", "live", "refusals"}``: this process reached it, its persisted copy could not be written;
    * ``ceiling_not_known(reason)``: the values are not known (``unreadable``, ``not_json``, ``bad_shape``, ``read_timeout``), every value ``None``.

    Informational: it never changes a health level."""
    from pathlib import Path
    from .worker_routes import CEILING_BAD_SHAPE, CEILING_WRITE_FAILED, READER_CEILING_EVENTS
    if not database:
        return None
    folder = Path(database).parent
    event = READER_CEILING_EVENTS.get(folder)
    if event is not None:
        at = event.get("at") if isinstance(event.get("at"), str) and event.get("at") else None
        numbers = _ceiling_numbers(event)
        if at is None or None in numbers.values():
            return ceiling_not_known(CEILING_WRITE_FAILED if event.get("write_failed") else CEILING_BAD_SHAPE)
        if event.get("write_failed"):
            return {"state": CEILING_NOT_RECORDED, "reason": CEILING_WRITE_FAILED, "at": at, **numbers}
        return {"state": CEILING_REACHED, "at": at, **numbers}
    record = READER_CEILING_EVENTS.persisted(folder)
    if record is None:
        return None
    if "reason" in record:
        return ceiling_not_known(str(record["reason"]))
    return {"state": CEILING_REACHED, "at": record["at"], **_ceiling_numbers(record)}


def input_reader_ceiling(settings: Any) -> dict[str, Any] | None:
    """PX-11 X2 (ECO-D-139): the worker listener's last record of reaching its input reader ceiling (``{"at", "ceiling", "live", "refusals"}``; P4 S4: this process's memory first,
    then what the start read from the persisted ``worker_routes.READER_CEILING_FILE``, PX-R6 S6), or ``None`` when it never has, the settings are not known, or the record is unreadable (the
    ``input_reader_ceiling`` fact of ``input_reader_ceiling_event`` says which).  Informational: it never changes a health level."""
    if settings is None or not getattr(settings, "database", None):
        return None
    event = input_reader_ceiling_event(settings.database)
    if event is None or event["at"] is None:
        return None
    return {key: event[key] for key in ("at", *_CEILING_NUMBERS)}


def _row(area: str, label: str, state: str, sentence: str, action: str | None = None, command: str | None = None, **facts: Any) -> dict[str, Any]:
    healthy = state == HEALTHY
    return {"area": area, "label": label, "state": state, "state_word": ROW_WORDS[state], "level": ROW_LEVEL[state], "sentence": sentence,
            "action": None if healthy else action, "command": None if healthy else command, "facts": facts}


READY_ACTION = "The requalification finished. Its results wait for you: review them and press Activate on the Fleet and qualification card."


def requalify_job_for_words(connection: Any, current: datetime) -> dict[str, Any] | None:
    """The requalification job the Qualification row should talk about: the active one, else the newest one if it ended badly within the last day."""
    from . import fleet_requalify as fr
    try:
        job = fr.read_active_job(connection)
        if job is not None:
            return job
        latest = fr.read_latest_job(connection)
        if latest is None or latest["state"] not in (fr.FAILED, fr.NEEDS_PERSON, fr.INTERRUPTED) or not latest.get("finished_at"):
            return None
        ended = datetime.fromisoformat(str(latest["finished_at"]).replace("Z", "+00:00"))
        if ended.tzinfo is None:
            ended = ended.replace(tzinfo=UTC)
        return latest if (current - ended).total_seconds() <= fr.VIEW_RECENT_SECONDS else None
    except Exception:  # noqa: BLE001 - an unreadable job changes nothing: the row keeps its usual words
        return None


def qualification_job_words(job: dict[str, Any] | None, current: datetime | None = None) -> dict[str, str] | None:
    """The words the Qualification row adds while a requalification job runs, waits or ended badly: ``{state, sentence, action}``, or None when no job applies.
    The hand command is dropped whenever this returns words, because a job already does what the command would."""
    from . import fleet_requalify as fr
    if job is None:
        return None
    state = job["state"]
    if state in fr.RUNNING_STATES:
        entries = [entry for entry in (job.get("endpoints") or []) if isinstance(entry, dict)]
        done = sum(1 for entry in entries if entry.get("state") in ("PASSED", "FAILED"))
        progress = f" {done} of {len(entries)} models are done." if entries else ""
        return {"state": state, "sentence": f" A requalification is running ({fr.STATE_WORDS.get(state, state).lower()}).{progress}",
                "action": "Nothing to do now: the requalification is running and this page shows how far it has come. When it passes, its results wait for you here."}
    if state == fr.ACTIVATING:
        return {"state": state, "sentence": " The new qualification is being activated.", "action": "Nothing to do now: the activation is running and this page updates when it ends."}
    if state == fr.READY_TO_ACTIVATE:
        return {"state": state, "sentence": " A requalification has finished and passed.", "action": READY_ACTION}
    if state in (fr.FAILED, fr.NEEDS_PERSON, fr.INTERRUPTED):
        why = str(job.get("message") or "").strip()
        why = (why[:297] + "...") if len(why) > 300 else why
        head = {fr.FAILED: "The last requalification failed", fr.INTERRUPTED: "The last requalification was interrupted", fr.NEEDS_PERSON: "The last requalification could not finish on its own"}[state]
        return {"state": state, "sentence": f" {head}" + (f": {why.rstrip('.')}." if why else "."),
                "action": ("Open the Fleet and qualification card, read what the requalification reports, fix what it names, then start the requalification again there."
                           if state != fr.NEEDS_PERSON else "Open the Fleet and qualification card and renew the qualification there.")}
    return None


def _active_fleet_capabilities(connection: Any) -> tuple[str | None, set[str] | None, set[str]]:
    """(active Fleet id, capability ids of its endpoints, endpoint ids of its endpoints), or (None, None, empty) when no Fleet is active or
    its evidence cannot be read.  A worker capability belongs to the Fleet by either id (a plain dispatch capability is ``adapter:endpoint``)."""
    from .qualification_gate import load_active_fleet
    try:
        fleet, _reason = load_active_fleet(connection)
        if fleet is None:
            return None, None, set()
        endpoints = fleet.manifest.envelope.payload["endpoints"]
        return str(fleet.activation["fleet_id"]), {str(item["capability_id"]) for item in endpoints}, {str(item["endpoint_id"]) for item in endpoints}
    except Exception:  # noqa: BLE001 - unreadable Fleet evidence is reported as no active Fleet, never as a narrower healthy scope
        return None, None, set()


def _ceiling_facts(settings: Any) -> dict[str, Any]:
    """The signed-in Controller row's reader-ceiling facts: ``input_reader_ceiling_reached_at`` (X2, kept for compatibility) and ``input_reader_ceiling`` (P4 S4)."""
    event = input_reader_ceiling_event(getattr(settings, "database", None) if settings is not None else None)
    return {"input_reader_ceiling_reached_at": None if event is None else event["at"], "input_reader_ceiling": event}


def worker_is_quiet(worker: Mapping[str, Any]) -> bool:
    """The one rule for a worker that may be stuck (the Status page's Workers card applies the same): its quiet time (last activity, else its running time) is past its stale limit
    and its lease is not suspended (paused on purpose).  A worker the reader may not read carries no activity and is never passed here."""
    quiet = worker.get("last_activity_seconds") if worker.get("last_activity_seconds") is not None else worker.get("elapsed_seconds")
    from .queue_reason import ACTIVITY_STALE_SECONDS      # (queue_reason imports this module)
    limit = worker.get("stale_after_seconds") or ACTIVITY_STALE_SECONDS
    return isinstance(quiet, (int, float)) and not isinstance(quiet, bool) and quiet > limit and worker.get("state") != "SUSPENDED"


def _worker_activity_row(workers: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """ECO-D-309 A: the "Worker activity" row.  ``workers`` are the running workers this reader may read, so a worker they may not read adds nothing and is not hinted at."""
    from .queue_reason import ACTIVITY_STALE_SECONDS      # (queue_reason imports this module)
    stuck = sum(1 for worker in workers if worker_is_quiet(worker))
    minutes = ACTIVITY_STALE_SECONDS // 60
    if not stuck:
        return _row("worker_activity", "Worker activity", HEALTHY, f"No running worker has been quiet for more than {minutes} minutes.", stuck_count=0, stale_after_seconds=ACTIVITY_STALE_SECONDS)
    return _row("worker_activity", "Worker activity", DEGRADED,
                f"{stuck} running {'worker' if stuck == 1 else 'workers'} may be stuck: no activity for more than {minutes} minutes.",
                "Open the Workers card on the Status page, find the quiet task, and choose Cancel on its page if it is not coming back.", None,
                stuck_count=stuck, stale_after_seconds=ACTIVITY_STALE_SECONDS)


def status_summary(connection: Any, settings: Any, *, host: Mapping[str, Any], servers: list[dict[str, Any]], listener: Mapping[str, Any] | None,
                   controller: Mapping[str, Any], now: datetime | None = None, signed_in: bool = False, workers: list[dict[str, Any]] | None = None,
                   reading: Any = None) -> dict[str, Any]:
    """The Status page's health summary: one row per area, each with a state in words, a level (ok, amber, red), one plain sentence and,
    when not healthy, the action.  Read-only: SELECTs and facts already gathered by the caller.

    ``signed_in`` (PX-11 X2, D-126): the caller is a signed-in reader.  Only then does the Controller row carry ``input_reader_ceiling_reached_at`` and (P4 S4) ``input_reader_ceiling``;
    a caller without sign-in gets the facts it already had and nothing more (the default leaves it out).

    ``workers`` (ECO-D-309 A): the running workers the reader may read, as the capacity view lists them.  Given, the summary has a "Worker activity" row counting those that may be stuck; a caller that
    has no worker list (the default) gets no such row, never a healthy one it did not check.

    ``servers`` are the persisted model-server readiness rows (no live probe), ``listener`` the authenticated listener record, ``host`` the
    ``doctor.host_facts`` result, ``controller`` the version, schema, integrity and rollout mode.  Anything missing or unreadable is a row
    in state UNKNOWN (amber), never healthy."""
    current = (now or datetime.now(UTC)).astimezone(UTC)
    facts = facts_from_connection(connection, now=current, settings=settings)
    items = {item["subject"]: item for item in classify(facts, now=current)}
    health = facts["health"]
    maintenance_task = None
    if "health:maintenance" in items:      # ECO-D-232: the line names a task only to a reader who may read it; no reader given is a reader who may read none
        from . import visibility
        seen = visibility.operator_item(items["health:maintenance"], reading or visibility.Reading(False, False, lambda task_id, repository_id: False))
        items["health:maintenance"], maintenance_task = seen, seen.get("task")
    rows: list[dict[str, Any]] = []

    # controller: version, schema, integrity, rollout mode, then the switches and unacknowledged runtime failures
    integrity = str(controller.get("integrity") or "unknown")
    # (state, sentence, action, workstation command, guide link): P10-05, every action that needs the workstation names its command
    candidates: list[tuple[str, str, str | None, str | None, str | None]] = []
    failed_candidate: tuple[str, str, str | None, str | None, str | None] | None = None
    if integrity != "ok":
        candidates.append((FAILED if integrity == "failed" else UNKNOWN,
                           "The database failed its integrity check; do not trust controller state." if integrity == "failed" else "The database integrity check has not been read.",
                           ("Do not start new work. Check the controller with the command below, then restore from a verified backup (see the guide: Restore a backup)."
                            if integrity == "failed" else "Select Refresh; if it persists, check the controller with the command below on the workstation."),
                           "forgecommand doctor", RESTORE_GUIDE_LINK if integrity == "failed" else None))
    for fact, action in (("maintenance", "Check the controller with the command below on the workstation; if the fault stays, restart the ForgeCommand service."),
                         ("emergency_stop", "Clear the emergency stop from the safety bar once the cause is understood."),
                         ("paused", "Use Resume on the safety bar when you want new work to start."),
                         ("workers_drain", "Use Resume workers on the safety bar when workers should take work again."),
                         ("failed_runtimes", "Check the failed worker runs (their results were kept), then acknowledge them so they stop counting.")):
        item = items.get(f"health:{fact}")
        if item is not None and item["state"] != HEALTHY:
            candidates.append((item["state"], item["reason"], action, item.get("next_action") if fact in {"failed_runtimes", "maintenance"} else None, None))
            if fact == "failed_runtimes":
                failed_candidate = candidates[-1]
    mode = str(controller.get("rollout_mode") or "unknown")
    summary_line = (f"Controller version {controller.get('version', 'unknown')}, database schema {controller.get('schema', 'unknown')}, integrity check "
                    f"{'passed' if integrity == 'ok' else 'not passed'}, rollout mode {mode}" + (" (SHADOW means nothing is pushed or published)." if mode == "SHADOW" else "."))
    state, sentence, action, command, guide = HEALTHY, summary_line, None, None, None
    top_failures: dict[str, Any] = {}
    if candidates:
        top = max(candidates, key=lambda entry: _ROW_SEVERITY[entry[0]])
        if top is failed_candidate and isinstance(health["failed_runtimes"], int) and not isinstance(health["failed_runtimes"], bool) and health["failed_runtimes"] > 0:
            top_failures = {"unacknowledged_failures": health["failed_runtimes"]}      # the page offers its acknowledge button only when this is the top reason
        state, sentence, action, command, guide = top[0], f"{top[1]} {summary_line}", top[2], top[3], top[4]
    rows.append(_row("controller", "Controller", state, sentence, action, command, version=controller.get("version"), schema=controller.get("schema"),
                     guide=None if state == HEALTHY else guide, integrity=integrity, rollout_mode=mode, paused=health["paused"], workers_drain=health["workers_drain"], emergency_stop=health["emergency_stop"],
                     **(_ceiling_facts(settings) if signed_in else {}), **top_failures, **({"maintenance_task": maintenance_task} if maintenance_task else {})))

    # model servers: the persisted health checks, never a live probe from a read route.  Only the active Fleet's endpoints are judged
    # (D-026): a configured endpoint that no active Fleet uses is listed apart and never changes the level.  With no active Fleet
    # every configured endpoint is judged, as before, and the sentence says there is no active Fleet.
    fleet_id, fleet_capabilities, fleet_endpoints = _active_fleet_capabilities(connection)

    def in_fleet(server: Mapping[str, Any]) -> bool:
        return server.get("capability_id") in (fleet_capabilities or set()) or server.get("endpoint_id") in fleet_endpoints

    judged = servers if fleet_capabilities is None else [server for server in servers if in_fleet(server)]
    outside = [] if fleet_capabilities is None else [server for server in servers if not in_fleet(server)]
    scope = {"active_fleet": fleet_id, "not_in_active_fleet": outside}
    if fleet_capabilities is None:
        note = " There is no active Fleet, so every configured model server is counted."
    else:
        note = f" Only the model servers in the active Fleet ({fleet_id}) are counted."
    if not judged and settings is not None and not getattr(settings, "inference_primary_configured", True):
        rows.append(_row("model_servers", "Model servers", UNKNOWN, "No model is configured yet, so there is no model server to check and nothing can be planned or run by a local model.",
                         oc.NO_MODEL_NEXT_STEP, "forgecommand doctor", servers=[], configured=False, **scope))
    elif not judged:
        none_recorded = ("No model server health check has been recorded yet. There is no active Fleet." if fleet_capabilities is None
                         else f"No model server health check has been recorded for the active Fleet ({fleet_id}) yet.")
        rows.append(_row("model_servers", "Model servers", UNKNOWN, none_recorded,
                         "Run the doctor on the workstation to see the model server check. The controller also re-checks every minute and before it dispatches.", "forgecommand doctor", servers=[], **scope))
    else:
        ready = sum(1 for server in judged if server.get("readiness") == "AVAILABLE")
        stale = sum(1 for server in judged if server.get("readiness") in {"STALE", "UNKNOWN"})
        if ready == len(judged):
            state, sentence = HEALTHY, f"{ready} of {len(judged)} model server(s) answered their last health check."
        elif ready:
            state, sentence = DEGRADED, f"Only {ready} of {len(judged)} model server(s) answered their last health check."
        elif stale == len(judged):
            state, sentence = DEGRADED, "Every model server's last health check is out of date, so whether they are up is not known."
        else:
            state, sentence = BLOCKED, "No model server answered its last health check, so no new work can start."
        sentence += note
        down = [server for server in judged if server.get("readiness") == "UNAVAILABLE"]
        if down:
            causes = sorted({str(server["not_dispatchable_reason"]).strip().rstrip(".") for server in down if isinstance(server.get("not_dispatchable_reason"), str) and str(server["not_dispatchable_reason"]).strip()})
            if causes:
                sentence += " The recorded cause: " + "; ".join(causes) + "."
            sentence += " A busy one-slot model server can miss a check and answers again at the next one."
        if outside:
            sentence += f" {len(outside)} other configured model server(s) are not in the active Fleet and are listed separately."
        rows.append(_row("model_servers", "Model servers", state, sentence,
                         ("A running controller re-checks every model server every minute, so this clears by itself. If it stays out of date, "
                          "the controller is probably not running: start it (command line guide, 'Check the machine'); the command below shows the model server check by hand."
                          if stale == len(judged) else
                          "Check that the model server is running and reachable (command line guide, 'Check the machine'). The controller re-checks every minute."),
                         "forgecommand doctor", servers=judged, **scope))

    # qualification
    qualification = items.get("health:qualification")
    summary = healthy_summary(connection, settings, now=current) if settings is not None else {"fleet": None, "qualifications": [], "suite_note": None}
    suite_note = summary.get("suite_note")   # F-075: a plain note on an older still-supported suite; it never changes the state
    if qualification is None:
        rows.append(_row("qualification", "Qualification", UNKNOWN, "Qualification could not be read on this connection.", "Run the doctor on the workstation.", "forgecommand status",
                         qualifications=[], fleet=summary["fleet"]))
    else:
        words = qualification_job_words(requalify_job_for_words(connection, current), current)
        action, command = "Requalify the model, then activate the new qualification in the Fleet (fleet qualification guide, 'Requalify the Fleet').", qualification["next_action"]
        extra = ""
        if words is not None:
            extra, action, command = words["sentence"], words["action"], None
        rows.append(_row("qualification", "Qualification", qualification["state"], qualification["reason"] + (f" Note: {suite_note}" if suite_note else "") + extra,
                         action, command, qualifications=summary["qualifications"], fleet=summary["fleet"],
                         **({} if words is None else {"requalify_job_state": words["state"]})))

    # gateway and listener
    if listener is None:
        rows.append(_row("listener", "Gateway and listener", UNKNOWN, "The authenticated listener record could not be read.", "Run the doctor on the workstation.", "forgecommand doctor"))
    else:
        origins = list(listener.get("allowed_origins") or [])
        shown = ", ".join(origins) or "none (same-origin only)"
        if listener.get("enabled"):
            state, sentence, action = HEALTHY, f"The authenticated dashboard listener is enabled at {listener.get('address')}; allowed origins: {shown}.", None
        elif listener.get("stale"):
            state, sentence, action = DEGRADED, "The authenticated listener record is left over from a controller that stopped, so it is not running.", "Restart the controller with the dashboard listener, or ignore this if you do not use remote devices."
        else:
            state, sentence, action = HEALTHY, "The authenticated dashboard listener is not enabled; only local access exists.", None
        rows.append(_row("listener", "Gateway and listener", state, sentence, action, None, enabled=bool(listener.get("enabled")), address=listener.get("address"), allowed_origins=origins))

    # access tokens
    token_item = items.get("health:access_tokens")
    detail = health.get("access_tokens_detail") or {}
    if token_item is None:
        rows.append(_row("access_tokens", "Access tokens", UNKNOWN, "Access tokens could not be read on this connection.", "Run the doctor on the workstation.", "forgecommand token list"))
    else:
        nearest = None
        try:
            from .intents import token_metadata
            expiries = sorted(str(token["expires_at"]) for token in token_metadata(connection, current) if token["status"] == "ACTIVE")
            nearest = expiries[0] if expiries else None
        except Exception:  # noqa: BLE001 - an unknown nearest expiry is simply not shown
            nearest = None
        # FC-31.6m: Admin re-issues only a person's device token; the page offers its link only when the warning is about one (never for automation, never when healthy)
        warned = [detail["last_read"]] if detail.get("listener") and not detail.get("active_read_tokens") and detail.get("last_read") else list(detail.get("expiring") or [])
        admin_reissue = token_item["state"] != HEALTHY and any(str(token.get("principal_kind")) != "automation" for token in warned)
        rows.append(_row("access_tokens", "Access tokens", token_item["state"], token_item["reason"],
                         "Issue a replacement token, switch the device to it, then revoke the old one (command line guide, 'Issue access to a device').", token_item["next_action"],
                         active_tokens=detail.get("active_tokens"), active_read_tokens=detail.get("active_read_tokens"), warning_days=TOKEN_EXPIRY_WARNING_DAYS,
                         expiring_count=len(detail.get("expiring") or []), nearest_expiry=nearest, admin_reissue=admin_reissue))

    # machine telemetry grants (P5-01)
    grant_item = items.get("health:telemetry_grants")
    if grant_item is not None:
        grant_detail = health.get("telemetry_grants_detail") or {}
        rows.append(_row("telemetry_grants", "Machine telemetry grants", grant_item["state"], grant_item["reason"],
                         "Give the grant again before it ends (machines guide, 'Keep a model host's telemetry grant running').", grant_item["next_action"],
                         ending_count=len(grant_detail.get("ending") or []), warning_days=TELEMETRY_GRANT_WARNING_DAYS))

    # machine certificates (P5-06)
    cert_item = items.get("health:machine_certificates")
    if cert_item is not None:
        cert_detail = health.get("machine_certificates_detail") or {}
        rows.append(_row("machine_certificates", "Machine certificates", cert_item["state"], cert_item["reason"],
                         "Start the machine so it renews, or enroll it again (machines guide, 'Renew a certificate').", cert_item["next_action"],
                         ending_count=len(cert_detail.get("ending") or []), warning_days=MACHINE_CERTIFICATE_WARNING_DAYS))

    # the emergency administrator (Stage 17a.2): a red notice, for everyone, from the moment it is used until an administrator acknowledges it.  It names no secret.
    try:
        used = connection.execute("SELECT last_used_at FROM emergency_admin WHERE slot=1 AND used_unacknowledged=1").fetchone()
    except Exception:  # noqa: BLE001 - an older database has no such table: there is nothing to warn about
        used = None
    if used is not None:
        used_text = time_words.words(str(used[0]), exact=True)      # (FC-31.6g3, D-129; row 79) the one text the sentence prints, also given as ``sentence_time`` for the page to show in the viewer's zone
        rows.append(_row("emergency_admin", "Emergency administrator", NEEDS_OPERATOR_ACTION,
                         f"The emergency administrator signed in at the workstation ({used_text}). It exists for when no administrator can sign in any other way, "
                         "so every use has to be looked at. Its passphrase is spent until a new one is set.",
                         "If that was you, an administrator acknowledges it on the Admin page (from their own account) or on the workstation. If it was not you, treat it as a break-in: replace the "
                         "passphrase on the workstation, which ends that session at once, restart the controller if in doubt, then read the sign-in activity in the audit trail.",
                         "forgecommand admin emergency acknowledge", sentence_time={"at": str(used[0]), "text": used_text}))
    try:
        link_used = connection.execute("SELECT value FROM controller_metadata WHERE key='emergency_link_used'").fetchone()
    except Exception:  # noqa: BLE001
        link_used = None
    if link_used is not None and used is None:
        try:
            link_at = str(json.loads(link_used[0]).get("used_at") or "")
        except (TypeError, ValueError, AttributeError):
            link_at = ""
        link_text = time_words.words(link_at, exact=True) if link_at else "a moment ago"
        rows.append(_row("emergency_admin", "Emergency administrator", NEEDS_OPERATOR_ACTION,
                         f"The emergency administrator signed in with a one-time emergency link ({link_text}). It exists for when no administrator can sign in any other way, so every use has to be looked at.",
                         "If that was you, an administrator acknowledges it on the Admin page (from their own account) or on the command line. If it was not you, treat it as a break-in: look at the sign-in "
                         "activity in the audit trail, and who can run commands in the controller's container or pod.",
                         "forgecommand admin emergency acknowledge", **({"sentence_time": {"at": link_at, "text": link_text}} if link_at else {})))

    # project adds that ended without a project (FC-M2P2-PX1h-2a): the Admin notice a start-up recovery stored, until an administrator acknowledges it
    from . import project_adds
    waiting = project_adds.unacknowledged_notices(connection)
    if waiting:
        rows.append(_row("project_adds", "Project adds", NEEDS_OPERATOR_ACTION, " ".join(str(item["notice"]) for item in waiting[:3]) + (f" ({len(waiting) - 3} more.)" if len(waiting) > 3 else ""),
                         "Look at what the notice names, then acknowledge it. A project the controller's list lost has to be added again.", None,
                         notices=[{"add_id": item["add_id"], "project": item["repository_id"], "state": item["state"]} for item in waiting[:20]]))

    # a folder location that stopped answering while a project was being added (FC-M2P2-PX1h-2b-ii, F3r5): the Admin notice names it; it clears by itself when the location answers again
    from . import project_discovery
    stuck = project_discovery.notices()
    if stuck:
        rows.append(_row("project_locations", "Project locations", NEEDS_OPERATOR_ACTION, " ".join(stuck[:3]) + (f" ({len(stuck) - 3} more.)" if len(stuck) > 3 else ""),
                         "Check the disk or network mount the notice names. Adding projects from that location resumes by itself once it answers.", None,
                         locations=project_discovery.stuck_locations()[:20]))

    # cloud connections (Stage 17a.3): one line for everyone, read from the stored settings; an unreadable record is shown as off, never guessed
    rows.append(_cloud_row(connection))
    planner = _planner_row(connection, settings)
    if planner is not None:
        rows.append(planner)
    rows.extend(_job_rows(connection, settings))
    rows.extend(_key_rows(connection, settings))

    # disk and memory, runner directories
    disk, memory, runners = host.get("disk", {}), host.get("memory", {}), host.get("runner_directories", {})
    stalls = host.get("compaction_stalls_since_boot")
    disk_state, memory_state = str(disk.get("state") or UNKNOWN), str(memory.get("state") or UNKNOWN)
    state = max((disk_state, memory_state), key=lambda value: _ROW_SEVERITY[value])
    text = (f"{_gib(disk.get('free_bytes'))} free of {_gib(disk.get('total_bytes'))} on the state volume; "
            f"{_gib(memory.get('headroom_bytes') if memory.get('headroom_bytes') is not None else memory.get('available_bytes'))} of {_gib(memory.get('total_bytes'))} host memory available.")
    if isinstance(memory.get("headroom_note"), str) and memory["headroom_note"]:
        text += " " + memory["headroom_note"]
    if isinstance(stalls, int) and not isinstance(stalls, bool) and stalls > 0:
        text += f" The kernel has recorded {stalls} memory-compaction stalls since the machine started (a rising number can stop the model server from answering)."
    actions = []
    if disk_state != HEALTHY:
        actions.append("Free disk space on the state volume before starting more work.")
    if memory_state != HEALTHY:
        actions.append("Free host memory: stop programs you do not need, or restart the model server; low memory can stop it from answering.")
    rows.append(_row("disk_memory", "Disk and memory", state, text, " ".join(actions) or "Run the doctor on the workstation.", "forgecommand doctor",
                     disk=dict(disk), memory=dict(memory), compaction_stalls_since_boot=stalls))
    runner_state = str(runners.get("state") or UNKNOWN)
    if runner_state == HEALTHY:
        text = f"{runners.get('directory_count')} worker runner directories use {(runners.get('bytes') or 0) / 1048576:.1f} MiB ({runners.get('live_count')} with a live worker)."
    elif runner_state == DEGRADED:
        text = (f"{runners.get('directory_count')} worker runner directories use {(runners.get('bytes') or 0) / 1048576:.1f} MiB and {runners.get('no_live_runner_count')} have no live worker. "
                "They live in memory-backed storage, so leftovers take memory from the model server.")
    else:
        text = "The worker runner directories could not be read."
    from .runner_cleanup import CLEAN_COMMAND
    rows.append(_row("runner_directories", "Runner directories", runner_state, text, "Preview the cleanup, then run it; it removes only directories whose worker is proven gone.", CLEAN_COMMAND,
                     **{key: runners.get(key) for key in ("directory_count", "bytes", "live_count", "no_live_runner_count")}))

    if workers is not None:
        rows.append(_worker_activity_row(workers))

    worst = max(rows, key=lambda row: _ROW_SEVERITY[row["state"]])
    red = [row for row in rows if row["level"] == "red"]
    amber = [row for row in rows if row["level"] == "amber"]
    level = "red" if red else "amber" if amber else "ok"
    flagged = red + amber
    headline = ("Everything is healthy." if not flagged else
                f"{len(flagged)} area{'s' if len(flagged) != 1 else ''} need{'' if len(flagged) != 1 else 's'} attention: {', '.join(row['label'] for row in flagged[:3])}{' and more' if len(flagged) > 3 else ''}.")
    return {"level": level, "state": worst["state"], "state_word": worst["state_word"], "headline": headline, "rows": rows,
            "lead": None if level == "ok" else {"area": worst["area"], "label": worst["label"], "sentence": worst["sentence"], "action": worst["action"]},
            "switches": {"paused": bool(health["paused"]), "workers_drain": bool(health["workers_drain"]), "emergency_stop": bool(health["emergency_stop"])}}


class _ConnectionReader:
    """Just enough of the controller database for the cloud stores to read through a plain SQLite connection (the Status snapshot's)."""

    def __init__(self, connection: Any) -> None:
        self._connection = connection

    def transaction(self, immediate: bool = True) -> Any:   # (a read: the Status snapshot is already one transaction)
        import contextlib
        return contextlib.nullcontext(self._connection)

    def query(self, sql: str, parameters: tuple[Any, ...] = (), *, connection: Any | None = None) -> list[Any]:
        import sqlite3
        cursor = self._connection.cursor()
        cursor.row_factory = sqlite3.Row
        try:
            return list(cursor.execute(sql, parameters))
        finally:
            cursor.close()


def _planner_row(connection: Any, settings: Any) -> dict[str, Any] | None:
    """F-065: one plain warning (never an error) when the planner list names no local model, so a request for a project without cloud access cannot be planned.  Nothing when a local
    model is on the list, when the list is empty (the planner job row says that) and nothing when the configuration cannot be read (it is never guessed)."""
    if settings is None:
        return None
    try:
        from .cloud_access import CloudAccess
        from .connections import LOCAL_MODEL, by_id, entries_of
        from .settings_store import SettingsStore
        record = SettingsStore(_ConnectionReader(connection)).current()
        listed = entries_of(record.assignments, "planner")
        known = by_id(record.connections)
        if not record.readable or not listed or any(known.get(item, {}).get("kind") == LOCAL_MODEL for item in listed):
            return None
        state = CloudAccess(_ConnectionReader(connection)).summary()["state"]
    except Exception:  # noqa: BLE001
        return None
    if state == "on":
        return _row("planner", "Planning", DEGRADED,
                    "No local planner is on the planner list: requests for projects without cloud access cannot be planned. Allow cloud access for the project, or add a local planner.",
                    "Name a project that has cloud access when you ask for the work, or add a local model to the planner list (forgecommand jobs assign planner).",
                    None, cloud_state=state, local_planner=False)
    why = "the air-gapped lock is on" if state == "locked" else "the cloud settings could not be read" if state == "unreadable" else "cloud connections are off"
    return _row("planner", "Planning", DEGRADED,
                f"No request can be planned: the planner list names no local model and {why}.",
                "Turn cloud connections on (Admin page, or forgecommand settings set cloud.connections on) and allow cloud access for the project, or add a local model to the planner list (forgecommand jobs assign planner)."
                if state == "off" else
                "Add a local model to the planner list (forgecommand jobs assign planner), or have an administrator fix the cloud settings.",
                None, cloud_state=state, local_planner=False)


_STATUS_VERSIONS: Any = None
_JOB_CONSEQUENCE = {"planner": "requests wait until a planner can plan them", "reviewer": "changed work goes to human review", "approval_recommender": "approvals show no advice",
                    "answerer": "a person is asked to choose question or work"}


def _status_versions() -> Any:
    """One shared reader of the versions the agent command-line tools report, so the Status page does not start a program on every refresh (it caches for a short time)."""
    global _STATUS_VERSIONS
    if _STATUS_VERSIONS is None:
        from .agent_tools import VersionReader
        _STATUS_VERSIONS = VersionReader()
    return _STATUS_VERSIONS


def _qualify_menu(jobs: list[dict[str, Any]], entry: dict[str, Any]) -> dict[str, Any] | None:
    """What the Status page's "Qualify…" menu needs for the connection named in a job's fix (FC-31.4): one choice for each job whose list holds it, and which of them need it now (not
    qualified, changed, expired or expiring).  ``None`` for anything but an agent command-line connection (a local model keeps its Fleet fix; a hosted API keeps its command)."""
    from . import agent_tools
    from .connections import JOB_WORDS, LOCAL_MODEL
    if entry.get("kind") in {LOCAL_MODEL, "unknown", "hosted-api"} or agent_tools.unsupported_reason(str(entry.get("kind"))) is not None:
        return None
    choices = []
    for job in jobs:
        for other in job["entries"]:
            if other["connection_id"] == entry["connection_id"]:
                choices.append({"job": job["job"], "title": JOB_WORDS[job["job"]], "state": other["state"], "needs": needs_qualifying(other["state"], other.get("expiring"))})
                break
    return {"connection_id": entry["connection_id"], "label": entry["label"], "jobs": choices} if choices else None


def _job_rows(connection: Any, settings: Any) -> list[dict[str, Any]]:
    """One item per job (Stage 17b.1, D-038): the entries on its list, which one is in use, and when each qualification ends.  A job with work waiting and nothing usable needs the
    operator; a job nothing needs is a plain note (an empty approval-advice list is "not assigned", never a warning).  Unreadable settings give no job items (the cloud row says so)."""
    if settings is None:
        return []
    try:
        import types

        from .connections import JOB_WORDS
        from .job_routes import FLEET_FIX, JobRoutes, work_waiting
        reader = _ConnectionReader(connection)
        routes = JobRoutes(lambda: types.SimpleNamespace(db=reader, settings=settings), versions=_status_versions())
        overview = routes.overview(work_waiting=work_waiting(reader))
    except Exception:  # noqa: BLE001 - status is advisory; never guess
        return []
    if not overview["readable"]:
        return []
    out = []
    for job in overview["jobs"]:
        name, entries, waiting = job["job"], job["entries"], job["work_waiting"]
        label = JOB_WORDS[name]
        fixes = []
        for item in entries:
            if needs_qualifying(item["state"], item.get("expiring")):
                fix = FLEET_FIX if item["kind"] == "local-model" else f"forgecommand jobs qualify {item['connection_id']} {name}"
                fixes.append((item, fix))
            elif item["state"] == "KEY_REFUSED":      # a hosted API whose stored key the provider refused (Stage 17b.2)
                fixes.append((item, f"forgecommand secrets rotate {item.get('key')}"))
            elif item["state"] in {"KEY_NOT_USABLE", "KEY_UNREADABLE"}:
                fixes.append((item, f"forgecommand secrets show {item.get('key')}"))
        facts = {"job": name, "work_waiting": waiting, "entries": [{key: item[key] for key in ("position", "connection_id", "label", "kind", "cloud", "state", "usable", "in_use", "expires_at", "days_left")}
                                                                 for item in entries]}
        for shown, item in zip(facts["entries"], entries):
            if item.get("key"):
                shown["key"] = item["key"]
        menus = []                         # FC-31.4: the Status page's "Qualify…" button, one menu for each agent command-line connection the fixes name (a local model keeps its Fleet fix)
        for item, _fix in fixes:
            menu = _qualify_menu(overview["jobs"], item)
            if menu is not None and menu["connection_id"] not in [seen["connection_id"] for seen in menus]:
                menus.append(menu)
        if menus:
            facts["qualify"] = menus[0]
            if menus[1:]:
                facts["qualify_more"] = menus[1:]
        if not entries:
            end = _JOB_CONSEQUENCE[name]
            if waiting and name != "approval_recommender":   # advice is optional: an empty list is a plain note, never a warning
                out.append(_row(f"job_{name}", f"{label} job", NEEDS_OPERATOR_ACTION, f"{label}: work is waiting but nobody is assigned, so {end}.",
                                f"Assign a model connection to the {label.lower()} job (under \"Jobs and their model lists\" on this page, or the command).", "forgecommand jobs show", **facts))
            elif waiting:                                    # FC-31.6h2a: approvals are waiting; they still work without advice, so a note that says so
                out.append(_row(f"job_{name}", f"{label} job", HEALTHY, f"{label}: nobody is assigned, so {end}. Work is waiting for approval; a person can still approve it without advice.", None, None, **facts))
            else:
                out.append(_row(f"job_{name}", f"{label} job", HEALTHY, f"{label}: nobody is assigned, so {end}. Nothing is waiting for it.", None, None, **facts))
            continue
        used = job["in_use"]
        if used is None:
            reasons = "; ".join(f"{item['connection_id']}: {item['words']}" for item in entries[:3])
            state = NEEDS_OPERATOR_ACTION if waiting else DEGRADED
            out.append(_row(f"job_{name}", f"{label} job", state,
                            f"{label}: no entry on the list can be used now ({reasons}). " + (f"Work is waiting, so {_JOB_CONSEQUENCE[name]}." if waiting else "Nothing is waiting for it yet."),
                            "Requalify the entry or assign another: " + ("; ".join(fix for _item, fix in fixes[:2]) or "forgecommand jobs show"), fixes[0][1] if fixes else "forgecommand jobs show", **facts))
            continue
        chosen = entries[used]
        if fixes:
            item, fix = fixes[0]
            ending = (f" Its qualification ends {str(item['expires_at'])[:10]} ({item['days_left']} days)." if item.get("expiring") and item.get("expires_at") else "")
            word = ("cannot be used until its stored key is replaced" if item["state"] in {"KEY_REFUSED", "KEY_NOT_USABLE", "KEY_UNREADABLE"} else
                    "needs to be qualified again" if item["state"] in NEEDS_QUALIFYING else "will need to be qualified again soon")
            out.append(_row(f"job_{name}", f"{label} job", DEGRADED, f"{label}: {chosen['label']} is in use, but {item['label']} {word}.{ending}",
                            f"Requalify it before it stops being used: {fix}", fix, **facts))
            continue
        out.append(_row(f"job_{name}", f"{label} job", HEALTHY, f"{label}: {chosen['label']} is in use (entry {used + 1} of {len(entries)}).", None, None, **facts))
    return out


def _key_rows(connection: Any, settings: Any) -> list[dict[str, Any]]:
    """One item for each stored API key that needs attention (Stage 17b.2, D-040): the provider refused it, it is at or past its stated expiry (warned 14 days before), or it is encrypted
    under a controller key this machine does not have and must be entered again.  A key that is in order has no item.  Nothing is read from a provider and no value is read for the page."""
    if settings is None:
        return []
    try:
        from pathlib import Path

        from .key_service import KeyService
        service = KeyService(_ConnectionReader(connection), state_dir=Path(settings.database).parent)
        items = service.status_items()
    except Exception:  # noqa: BLE001 - status is advisory; never guess
        return []
    out = []
    for item in items:
        state = DEGRADED if item["state"] == "expiring" else NEEDS_OPERATOR_ACTION
        users = f" It is used by {', '.join(item['users'])}." if item.get("users") else " Nothing uses it yet."
        sentence = item["words"][:1].upper() + item["words"][1:] + "." + users
        out.append(_row(f"key_{item['key']}", f"Key {item['key']}", state, sentence, f"Replace the key: {item['fix']}", item["fix"],
                        key=item["key"], key_state=item["state"], days_left=item.get("days_left"), users=list(item.get("users") or [])))
    return out


def _cloud_row(connection: Any) -> dict[str, Any]:
    from .cloud_access import CloudAccess
    try:
        summary = CloudAccess(_ConnectionReader(connection)).summary()
    except Exception:  # noqa: BLE001 - never guess: an unreadable record is off
        summary = {"state": "unreadable", "granted_repositories": 0, "line": "Cloud connections: off (the cloud settings could not be read)", "version": 0}
    state = DEGRADED if summary["state"] == "unreadable" else HEALTHY
    return _row("cloud", "Cloud connections", state, summary["line"] + ".",
                "Restore the controller database from a backup (forgecommand backup verify, then forgecommand restore); until then nothing uses a cloud connection.",
                "forgecommand settings show", cloud_state=summary["state"], granted_repositories=summary["granted_repositories"], settings_version=summary["version"])


def with_sign_in_warnings(summary: dict[str, Any], warnings: list[Mapping[str, Any]]) -> dict[str, Any]:
    """The health summary plus a "Sign-ins" row that names every address (and, for password sign-in, every account) that keeps failing to sign in (D-028 addendum, D-035), for administrators.

    Five failed attempts from one address within ten minutes make it amber; the address then waits a little longer between attempts and
    nothing is blocked for good.  The headline and the lead are worked out again so the safety bar reflects it."""
    if not warnings:
        return summary
    shown = [str(item["address"]) for item in warnings[:3]]
    names = ", ".join(shown) + (f" and {len(warnings) - 3} more" if len(warnings) > 3 else "")
    worst = max(warnings, key=lambda item: item.get("failures", 0))
    sentence = (f"Sign-in attempts from {names} keep failing ({worst.get('failures')} failed attempts in the last 10 minutes from {worst['address']}). "
                "That address now has to wait a little longer between attempts; nothing is blocked for good.")
    row = _row("sign_ins", "Sign-ins", DEGRADED, sentence,
               "If these are your own devices, check that each one uses a valid, unexpired access token, and that people type their own password. If you do not recognize the address "
               "(or the account is yours and you were not signing in), someone else is guessing: nothing was accepted, and the address or account waits longer after each failure.",
               None, addresses=[dict(item) for item in warnings[:10]])
    rows = [*summary["rows"], row]
    worst_row = max(rows, key=lambda entry: _ROW_SEVERITY[entry["state"]])
    flagged = [entry for entry in rows if entry["level"] in {"red", "amber"}]
    level = "red" if any(entry["level"] == "red" for entry in flagged) else "amber" if flagged else "ok"
    headline = (f"{len(flagged)} area{'s' if len(flagged) != 1 else ''} need{'' if len(flagged) != 1 else 's'} attention: "
                f"{', '.join(entry['label'] for entry in flagged[:3])}{' and more' if len(flagged) > 3 else ''}.")
    return {**summary, "level": level, "state": worst_row["state"], "state_word": worst_row["state_word"], "headline": headline, "rows": rows,
            "lead": {"area": worst_row["area"], "label": worst_row["label"], "sentence": worst_row["sentence"], "action": worst_row["action"]}}
