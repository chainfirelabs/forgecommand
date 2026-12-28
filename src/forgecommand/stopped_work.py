"""Stopped work you can see and act on (Stage 16g, D-031, finding F-052), and the controller's own repair of plans that cannot run (F-051).

When a task stops and needs a person, the dashboard, the review page and ``attention`` all say the same thing, from this one place:
what happened, why, what the controller already tried and what will help, with the details (the task's event timeline, the failing
check, attempts used, where partial work is kept) one step away.  A retry that cannot succeed is never offered.

Authority and safety:

* Everything here is read from the controller's own durable records (audit events, task and attempt rows, retry decisions).  Worker,
  model and terminal output are never treated as the cause.  The one thing read from a worker is its own blocker note when the controller
  recorded that the worker reported a blocker (F-077): it is shown quoted, bounded and redacted, as the worker's unverified words, so a person
  can see why the work stopped.  A stop whose cause the records do not prove is ``UNKNOWN`` and says so.
* ``describe`` and ``facts`` only SELECT.  The two writers are ``StoppedWork.retry_with_directions`` (a person's decision, through the
  intent pipeline with a precondition digest) and ``StoppedWork.recover`` (the bounded automatic repair of a plan that cannot run).
* A person's directions are advice for a worker or the planner.  They never change a task's required checks or write scope: the only
  automatic change to a check is the recorded mechanical normalisation in ``plan_checks``.
* A corrected plan is never started automatically.  A re-plan goes to the person to confirm, exactly like a new plan (D-023).
* No schema change: the evidence and the records of what was tried are audit events.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Mapping

from . import __version__, attempt_binding, dependency_state, plan_checks, task_names, timeline
from .environment_contracts import payload_sha256
from .errors import ConductorError, ConfigurationError
from .evidence import bounded_redacted
from .profiles import INVALID_CODE, EffectivePolicy, OperatingPolicyRefusal
from .project_cache import SPACE_GUARD_RAN_WORDS, UNCHARGED_ATTEMPT_STATUS, UNCHARGED_LIMIT

LOG = logging.getLogger("forgecommand")

PLAN_DEFECT, WORKER_OUTCOME, TEMPORARY, UNKNOWN = "PLAN_DEFECT", "WORKER_OUTCOME", "TEMPORARY", "UNKNOWN"
SENT_BACK = "SENT_BACK"                                  # a person rejected the work and it could not be queued again (attempts spent, or a policy that cannot be trusted)
CAPABILITY_UNAVAILABLE = "CAPABILITY_UNAVAILABLE"        # FC-20.4a: a skill assigned to the step could not be provided, so the step was not started
RUNTIME_SESSION_REUSED = "RUNTIME_SESSION_REUSED"      # FUN-01: the agent program gave a session id already used on this machine (invalid runtime output)
RUNTIME_WRITE_OUTSIDE_SCOPE = "RUNTIME_WRITE_OUTSIDE_SCOPE"      # FUN-10: the worker asked to write outside its file scope and the runtime refused
CAUSE_LABELS = {PLAN_DEFECT: "The plan cannot run", WORKER_OUTCOME: "The worker's result was not accepted",
                TEMPORARY: "A temporary problem", SENT_BACK: "You sent it back", CAPABILITY_UNAVAILABLE: "An assigned capability is unavailable",
                RUNTIME_SESSION_REUSED: "The agent program reused a session id", RUNTIME_WRITE_OUTSIDE_SCOPE: "The worker wrote outside its file scope",
                UNKNOWN: "The cause is not recorded"}
STOPPED_STATES = frozenset({"STALLED", "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "REWORK", "POLICY_BLOCKED", "FAILED", "REMOTE_DIVERGENCE"})
# The states the task state machine lets a retry re-queue; from any other stopped state only a new plan can help.
SAME_PLAN_RETRY_STATES = frozenset({"STALLED", "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "REWORK"})
# A replacement plan cancels the old plan's unfinished tasks, so it is only offered while none of them has produced something to keep.
_DELIVERED_STATES = frozenset({"ACCEPTED", "READY_FOR_MANUAL_PUBLICATION", "HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED", "CODE_VALID",
                               "VERIFYING_CODE", "DOC_IMPACT_CHECK", "DOCUMENTING", "VERIFYING_DOCS", "READY_FOR_INTEGRATION", "AUTOMATED_REVIEW",
                               "INTEGRATING", "RESULT_PENDING"})
MAX_DIRECTIONS = 1000
MAX_TIMELINE = 14
DISK_SPACE_WORDS = "insufficient disk space"      # (the words the controller's own stall reason carries when a machine refused the step for want of disk space)

_WORKER_CLASSES = frozenset({"WORKER_BLOCKED", "MALFORMED_RESULT", "MISSING_RESULT", "FAILED_DETERMINISTIC_CHECK", "WRITE_SCOPE_VIOLATION", "VALIDATION_FAILURE",
                             "STALE_BASE", "MERGE_CONFLICT"})
_TEMPORARY_CLASSES = frozenset({"UNAVAILABLE_RUNTIME", "UNAVAILABLE_INFERENCE_ENDPOINT", "CAPACITY_EXHAUSTION", "TIMEOUT", "PROVIDER_RATE_LIMIT",
                                "NETWORK_UNAVAILABLE", "AUTHENTICATION_UNAVAILABLE"})
_CLASS_WORDS = {
    "WORKER_BLOCKED": "The worker reported that it could not finish this task and stopped.",
    "MALFORMED_RESULT": "The worker finished, but its result was not in the form the controller can read.",
    "MISSING_RESULT": "The worker stopped without leaving a result.",
    "FAILED_DETERMINISTIC_CHECK": "The controller ran the required checks on the worker's change and they did not pass.",
    "WRITE_SCOPE_VIOLATION": "The worker changed files outside the area this task may change.",
    "VALIDATION_FAILURE": "The worker's result did not pass the controller's validation.",
    "STALE_BASE": "The repository moved on while the worker was working, so the change no longer applies cleanly.",
    "MERGE_CONFLICT": "The worker's change conflicts with other work in the repository.",
    "UNAVAILABLE_RUNTIME": "The worker runtime was not available.",
    "UNAVAILABLE_INFERENCE_ENDPOINT": "The model that does this work was not available.",
    "CAPACITY_EXHAUSTION": "There was no free capacity to run the worker.",
    "TIMEOUT": "The worker ran out of time.",
    "PROVIDER_RATE_LIMIT": "The model provider asked the controller to slow down.",
    "NETWORK_UNAVAILABLE": "The network the work needs was not reachable.",
    "AUTHENTICATION_UNAVAILABLE": "The credentials the work needs were not available.",
    "CHECK_SANDBOX_UNAVAILABLE": "The required checks could not run, because the check sandbox is unavailable on this controller. The work itself was not judged.",
    "DISPATCH_START_FAILED": "The step could not be started: the controller failed to prepare it before any worker existed, several times in a row, so it stopped trying.",
}


def _text(value: Any, limit: int = 300) -> str:
    return " ".join(str(bounded_redacted(str(value if value is not None else ""), maximum_string=limit)).split())


def _json(text: Any) -> dict[str, Any]:
    try:
        value = json.loads(text) if isinstance(text, str) and text else None
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def clean_directions(value: Any) -> str:
    """A person's directions: required, plain text, at most ``MAX_DIRECTIONS`` characters."""
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > MAX_DIRECTIONS or any(ord(ch) < 32 and ch not in "\n\t" for ch in value):
        raise ConductorError(f"Directions are required: say in plain words what the next attempt should do differently (up to {MAX_DIRECTIONS} characters).")
    return value.strip()


# ---- the cause, from the controller's own records ------------------------------------------------------------------------------
def _events(connection: Any, task_id: str, limit: int = 120) -> list[Mapping[str, Any]]:
    rows = connection.execute(
        "SELECT audit_id,occurred_at,actor,event_type,reason,details_json,attempt_id,task_id,repository_id FROM audit_events WHERE task_id=? "
        "ORDER BY audit_id DESC LIMIT ?", (task_id, limit)).fetchall()
    return [dict(row) for row in rows]


def _window(events: list[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The events since the task was last queued again: older ones belong to an attempt a person or the controller already moved past."""
    out: list[Mapping[str, Any]] = []
    for event in events:
        if event["event_type"] == "TASK_STATE_CHANGED" and _json(event["details_json"]).get("to") == "QUEUED":
            break
        out.append(event)
    return out


def _cause(window: list[Mapping[str, Any]], state: str) -> tuple[str, dict[str, Any]]:
    """``(cause, evidence)``; the evidence names the event (and failure class) the cause was read from."""
    for event in window:  # newest first: the most recent proof of a plan defect wins over a generic failure recorded after it
        details = _json(event["details_json"])
        if event["event_type"] == "PLAN_DEFECT_FOUND":
            return PLAN_DEFECT, {"kind": details.get("kind") or "check", "command": details.get("command") or "", "audit_id": event["audit_id"]}
        if event["event_type"] == "CAPABILITY_UNAVAILABLE":
            capability = details.get("capability") if isinstance(details.get("capability"), dict) else {}
            return CAPABILITY_UNAVAILABLE, {"kind": details.get("kind") or "package", "capability_type": _text(capability.get("type"), 20), "capability_id": _text(capability.get("id"), 80), "detail": _text(details.get("detail"), 300), "audit_id": event["audit_id"]}
        if event["event_type"] == "CHECK_SANDBOX_UNAVAILABLE":
            return TEMPORARY, {"failure_class": "CHECK_SANDBOX_UNAVAILABLE", "audit_id": event["audit_id"]}
        if event["event_type"] == "DISPATCH_START_STOPPED":      # (REL-02: its start failed before any worker existed, until the limit)
            return TEMPORARY, {"failure_class": "DISPATCH_START_FAILED", "detail": _text(details.get("cause"), 600), "audit_id": event["audit_id"]}
        if event["event_type"] in {"MISSING_RESULT", "STALLED"} and details.get("cause") == RUNTIME_WRITE_OUTSIDE_SCOPE:
            return RUNTIME_WRITE_OUTSIDE_SCOPE, {"failure_class": "WRITE_SCOPE_VIOLATION", "audit_id": event["audit_id"]}
        if event["event_type"] == "DISPATCH_FAILED" and details.get("cause") == RUNTIME_SESSION_REUSED:
            return RUNTIME_SESSION_REUSED, {"failure_class": "MALFORMED_RESULT", "audit_id": event["audit_id"]}
        if event["event_type"] == "DISPATCH_FAILED" and (details.get("cause") == "PLAN_DEFECT" or plan_checks.is_policy_refusal(str(event["reason"] or ""))):
            return PLAN_DEFECT, {"kind": "check", "command": "", "audit_id": event["audit_id"]}
    for event in window:
        if event["event_type"] != "RETRY_DECISION_RECORDED":
            continue
        failure_class = str(_json(event["details_json"]).get("failure_class") or "")
        if failure_class in _WORKER_CLASSES:
            return WORKER_OUTCOME, {"failure_class": failure_class, "audit_id": event["audit_id"]}
        if failure_class in _TEMPORARY_CLASSES:
            return TEMPORARY, {"failure_class": failure_class, "audit_id": event["audit_id"]}
        if failure_class == "POLICY_DENIAL":
            return PLAN_DEFECT, {"kind": "policy", "command": "", "audit_id": event["audit_id"]}
    if state == "BLOCKED":
        for event in window:   # the controller's own record that the worker's result said BLOCKED (verification_flow)
            if event["event_type"] == "TASK_STATE_CHANGED" and _json(event["details_json"]).get("to") == "BLOCKED" and str(event["reason"] or "").startswith("worker reported structured blocker"):
                return WORKER_OUTCOME, {"failure_class": "WORKER_BLOCKED", "audit_id": event["audit_id"]}
    for event in window:
        if event["event_type"] in {"RESULT_REJECTED", "RESULT_TRANSFER_REJECTED", "REPAIR_EXHAUSTED"}:
            return WORKER_OUTCOME, {"failure_class": "VALIDATION_FAILURE", "audit_id": event["audit_id"]}
    if state == "POLICY_BLOCKED":
        return PLAN_DEFECT, {"kind": "policy", "command": "", "audit_id": None}
    return UNKNOWN, {"audit_id": window[0]["audit_id"] if window else None}


STRANDED_BUDGET, STRANDED_REJECTED = "BUDGET", "REJECTED"
CHECK_TAIL_LIMIT = 500
# The same condition as the controller's own recovery of a review rework in flight (review_pipeline._recover_stranded_review_rework): that task is about to be queued, so it is not stranded.
_REVIEW_REWORK_IN_FLIGHT = """SELECT 1 FROM attempts a JOIN automated_reviews r ON r.attempt_id=a.attempt_id
    WHERE a.task_id=? AND r.status='REWORK' AND r.decision='REWORK' AND a.status<>'RESULT_REJECTED'
      AND a.attempt_number=(SELECT MAX(attempt_number) FROM attempts WHERE task_id=a.task_id)
      AND NOT EXISTS(SELECT 1 FROM retry_decisions d WHERE d.attempt_id=a.attempt_id AND d.status IN ('PENDING','WAITING_APPROVAL'))"""


def stranded_rework(connection: Any, task_id: str) -> str | None:
    """The one rule for "in REWORK with nothing queued to move it": ``BUDGET`` (the retry budget is spent), ``REJECTED`` (a person sent it back and it could not be queued again: its
    attempts are spent or its policy cannot be trusted, see ``lifecycle_ops._requeue_after_reject``; or it was sent back before a reject queued the next attempt) or ``None``.

    The task must be in REWORK, with no retry decision waiting (``PENDING``: a deferred retry that is due; ``WAITING_APPROVAL``: a person already has it) and no controller review rework in flight.
    Such a task waits for ever unless a person acts, so `attention`, `status`, the request card and the conversation all say so from this rule."""
    task = connection.execute("SELECT state FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if task is None or str(task[0]) != "REWORK":
        return None
    if connection.execute("SELECT 1 FROM retry_decisions WHERE task_id=? AND status IN ('PENDING','WAITING_APPROVAL') LIMIT 1", (task_id,)).fetchone():
        return None
    if connection.execute(_REVIEW_REWORK_IN_FLIGHT, (task_id,)).fetchone():
        return None
    moved = connection.execute("SELECT actor FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' ORDER BY audit_id DESC LIMIT 1", (task_id,)).fetchone()
    if moved is not None and str(moved[0]) != "controller":
        return STRANDED_REJECTED
    latest = connection.execute("SELECT status,action FROM retry_decisions WHERE task_id=? ORDER BY created_at DESC,rowid DESC,decision_id DESC LIMIT 1", (task_id,)).fetchone()
    if latest is not None and str(latest[0]) == "FINAL" and str(latest[1]) == "FAIL":
        return STRANDED_BUDGET
    return None


def _failed_check(connection: Any, task_id: str) -> tuple[str | None, str | None]:
    """``(failing required check, bounded redacted tail of its output)`` from the latest attempt's verification evidence; ``(None, None)`` when it holds none."""
    row = connection.execute("SELECT verification_json FROM attempts WHERE task_id=? AND verification_json IS NOT NULL ORDER BY attempt_number DESC LIMIT 1", (task_id,)).fetchone()
    return _check_in(row[0] if row is not None else None)


def _check_in(verification_json: Any) -> tuple[str | None, str | None]:
    for check in (_json(verification_json).get("checks") if verification_json else None) or []:
        if isinstance(check, dict) and check.get("passed") is False and isinstance(check.get("command"), str):
            output = str(check.get("output") or "").strip()
            tail = " ".join(str(bounded_redacted(output[-CHECK_TAIL_LIMIT:], maximum_string=CHECK_TAIL_LIMIT)).split())
            return _text(check["command"], 300), (tail or None)
    return None, None


SAME_PLAN_REFUSED_WORDS = ("A required check failed on this plan, so trying the same plan again would fail the same way. "
                           "Use 'Plan again with directions' instead: the planner makes a corrected plan and you confirm it. Or cancel the task.")


def same_plan_refusal(connection: Any, task_id: str) -> dict[str, Any] | None:
    """The one rule that refuses a retry of the same plan: the task's latest final retry decision is a failed required check.  ``None`` when it does not apply.

    ``review_task`` refuses with it (and keeps its audit row), and ``describe`` uses it so the page and the command never offer a retry this rule refuses."""
    row = connection.execute(
        """SELECT rd.decision_id,pn.execution_profile_id FROM retry_decisions rd
           LEFT JOIN plan_nodes pn ON pn.task_id=rd.task_id
           WHERE rd.task_id=? AND rd.failure_class='FAILED_DETERMINISTIC_CHECK'
             AND rd.action='FAIL' AND rd.status='FINAL'
           ORDER BY rd.created_at DESC,rd.decision_id DESC LIMIT 1""", (task_id,)).fetchone()
    if row is None:
        return None
    return {"decision_id": row[0], "execution_profile_id": row[1], "words": SAME_PLAN_REFUSED_WORDS}


def check_direction(check: str | None) -> str:
    """One suggested direction for a failed required check, from fixed text (the check's name is the only recorded fact in it)."""
    return (f"Make the required check `{check}` pass. Say what it needs, and what in its output is wrong." if check
            else "Make the failing required check pass. Say what it needs, and what in its output is wrong.")


_CAUSE_DIRECTIONS = {
    "WORKER_BLOCKED": "Say what the worker was missing when it stopped, and how it can get past that.",
    "MALFORMED_RESULT": "Ask for the result in the form the controller reads, and say what the worker should hand back.",
    "MISSING_RESULT": "Say what the worker should leave as its result, and keep the work small enough to finish.",
    "WRITE_SCOPE_VIOLATION": "Keep every change inside the files this task may change, and say which files the work belongs in.",
    "VALIDATION_FAILURE": "Say what the controller's validation rejected, and what the result must look like to pass.",
    "STALE_BASE": "Start again from the latest state of the repository, and say what changed since the last attempt.",
    "MERGE_CONFLICT": "Say which files conflict with other work, and how to keep this change out of their way.",
    "TIMEOUT": "Do less in one attempt: say which part to do first so that it finishes in time.",
}
_GENERIC_DIRECTION = "Say what the last attempt got wrong and what the next one should do differently."
_CLASS_LABELS = {
    "WORKER_BLOCKED": "The worker reported it could not finish", "MALFORMED_RESULT": "The result could not be read",
    "MISSING_RESULT": "No result was left", "FAILED_DETERMINISTIC_CHECK": "A required check did not pass",
    "WRITE_SCOPE_VIOLATION": "Wrote outside its file scope", "VALIDATION_FAILURE": "The result failed validation",
    "STALE_BASE": "The repository moved on", "MERGE_CONFLICT": "Conflicts with other work", "TIMEOUT": "Ran out of time",
}
MAX_ATTEMPT_ROWS = 6


def suggested_direction(cause: str, evidence: Mapping[str, Any], check: str | None) -> str | None:
    """One suggested direction from fixed text, for every known cause (never from worker or model words); ``None`` when the cause is unknown."""
    if cause == UNKNOWN:
        return None
    failure_class = str(evidence.get("failure_class") or "")
    if failure_class == "FAILED_DETERMINISTIC_CHECK":
        return check_direction(check)
    return _CAUSE_DIRECTIONS.get(failure_class, _GENERIC_DIRECTION)


def _recorded_policy(connection: Any, attempt_id: str) -> Any:
    """The policy an attempt was prepared under, read from the ledger only (describe never writes)."""
    row = connection.execute("SELECT effective_policy_digest FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    digest = str(row[0] or "") if row is not None else ""
    payload_row = connection.execute("SELECT payload_json FROM effective_policies WHERE digest=?", (digest,)).fetchone() if digest else None
    if payload_row is None:
        raise OperatingPolicyRefusal(INVALID_CODE, "the policy recorded for this attempt is not available")
    payload = json.loads(payload_row[0])
    if payload_sha256(payload) != digest:
        raise ValueError("digest mismatch")
    return EffectivePolicy.from_payload(payload)


def extra_round_limit(connection: Any, task_id: str, policy_of: Callable[[Any, str], Any] | None = None) -> int | None:
    """The attempt limit one more round would give: the limit now plus the size of the first round (the attempts the task was planned with), clipped by the cap of the latest
    attempt's effective policy.  ``None`` when the policy cannot be trusted or the cap leaves no room.  ``policy_of(connection, attempt_id)`` is the controller's own
    ``_attempt_effective_policy`` when a person confirms the round (the ledger read below is the read-only form ``describe`` uses)."""
    task = connection.execute("SELECT attempt_limit FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    latest = connection.execute("SELECT attempt_id FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (task_id,)).fetchone()
    if task is None or latest is None or int(task[0] or 0) < 1:
        return None
    limit = int(task[0])
    try:
        found = policy_of(connection, str(latest[0])) if policy_of is not None else _recorded_policy(connection, str(latest[0]))
        effective = found[0] if isinstance(found, tuple) else found
        new_limit = int(effective.limit("attempt_limit", limit + limit))
    except (OperatingPolicyRefusal, ConfigurationError, ValueError, TypeError, KeyError):
        return None
    used = int(connection.execute("SELECT COUNT(*) FROM attempts WHERE task_id=? AND NOT (status='CANCELED' AND started_at IS NULL) AND status<>?",
                                  (task_id, UNCHARGED_ATTEMPT_STATUS)).fetchone()[0])
    return new_limit if new_limit > used and new_limit > limit else None


def attempt_rows(connection: Any, task_id: str) -> list[dict[str, Any]]:
    """One row per attempt (at most ``MAX_ATTEMPT_ROWS``, newest last) from the controller's own records: the cause class, the failing check and the end of its output.  Only the latest
    row may carry the worker's own blocker note (quoted, bounded and redacted, as ``_worker_said`` does)."""
    rows = connection.execute("SELECT attempt_id,attempt_number,verification_json FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT ?", (task_id, MAX_ATTEMPT_ROWS)).fetchall()
    out: list[dict[str, Any]] = []
    for index, row in enumerate(rows):
        decision = connection.execute("SELECT failure_class FROM retry_decisions WHERE attempt_id=? ORDER BY created_at DESC,rowid DESC LIMIT 1", (row[0],)).fetchone()
        failure_class = str(decision[0]) if decision is not None else None
        check, tail = _check_in(row[2])
        said = _worker_said(connection, task_id) if index == 0 and failure_class == "WORKER_BLOCKED" else None
        out.append({"number": int(row[1]), "cause": _CLASS_LABELS.get(failure_class or "", "Not recorded"), "failure_class": failure_class,
                    "failing_check": check, "output_tail": tail, "worker_said": said})
    out.reverse()
    return out


def _repeated(rows: list[Mapping[str, Any]]) -> bool:
    return len(rows) >= 2 and bool(rows[-1]["failure_class"]) and rows[-1]["failure_class"] == rows[-2]["failure_class"]


def request_for_task(connection: Any, task_id: str) -> tuple[str | None, str | None]:
    """``(request id, objective plan id)`` of the request whose confirmed plan holds this task, from the audit trail; ``None`` when there is none."""
    plan = connection.execute("SELECT plan_id FROM plan_nodes WHERE task_id=? LIMIT 1", (task_id,)).fetchone()
    if plan is None:
        return None, None
    plan_id = str(plan[0])
    row = connection.execute(
        "SELECT json_extract(details_json,'$.request_id') FROM audit_events WHERE event_type='REQUEST_CONFIRMED' "
        "AND json_extract(details_json,'$.objective_plan_id')=? ORDER BY audit_id DESC LIMIT 1", (plan_id,)).fetchone()
    return (str(row[0]) if row is not None and row[0] else None), plan_id


def request_step_name(connection: Any, task_id: str, *, projects: list[Any], set_id: Any, request_id: Any) -> str | None:
    """The shown name of a step a request has had (any of its plans, replaced ones too) in the request's own ``projects`` (its repository, or its group's members), so whoever reads the request
    reads the step (ECO-D-224, D-033).  ``None`` for any other task, which a sentence then names by id."""
    row = connection.execute("SELECT repository_id,display_name,objective FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if row is None or row[0] not in projects:
        return None
    member = dependency_state.set_member(connection, task_id) if set_id else None
    if not ((member is not None and member["set_id"] == set_id) or (request_id and request_for_task(connection, task_id)[0] == request_id)):
        return None
    return task_names.shown(row[1], row[2])


def _replan_blocker(connection: Any, plan_id: str | None, this_task: str) -> tuple[str | None, str | None]:
    """Plain words for why a replacement plan cannot be offered, or ``(None, None)`` when it can: ``(the words a person reads, the same words for the audit row)``.

    A person reads the other steps by name (ECO-D-224) when they are in this step's repository (one plan has one asker, so whoever reads this step reads them); the audit row keeps the ids."""
    if plan_id is None:
        return None, None
    rows = connection.execute("SELECT t.task_id,t.state,t.repository_id,t.display_name,t.objective FROM plan_nodes pn JOIN tasks t ON t.task_id=pn.task_id WHERE pn.plan_id=?", (plan_id,)).fetchall()
    delivered = [row for row in rows if row[0] != this_task and str(row[1]) in _DELIVERED_STATES][:3]
    if not delivered:
        return None, None
    own = next((row[2] for row in rows if row[0] == this_task), None)
    named = [task_names.in_sentence(row[0], task_names.shown(row[3], row[4])) if row[2] == own else str(row[0]) for row in delivered]
    read, recorded = (f"{_OTHERS_IN_PLAN} ({', '.join(listed)}) already have work waiting for checks or your review, and a new plan would replace them. "
                      "Cancel just this task, or finish those first." for listed in (named, [str(row[0]) for row in delivered]))
    return read, recorded


_OTHERS_IN_PLAN = "Other tasks in this plan"


def _without_task_ids(why: str) -> str:
    """The audit row's ``why`` keeps the ids of the plan's other steps; the stopped step's page is read by someone who may not read those steps (ECO-D-232), so its sentence leaves them out."""
    return re.sub(re.escape(_OTHERS_IN_PLAN) + r" \([^)]*\)", _OTHERS_IN_PLAN, why)


def _failing_check(task: Mapping[str, Any], evidence: Mapping[str, Any]) -> str | None:
    command = str(evidence.get("command") or "")
    if command:
        return command
    try:
        checks = json.loads(task["required_checks_json"])
    except (TypeError, ValueError):
        return None
    for verdict in plan_checks.assess_all(item for item in checks if isinstance(item, str)):
        if not verdict.runnable:
            return verdict.original[:300]
    return None


def attempts_words(used: Any, allowed: Any, stranded: str | None = None, refused: bool = False, extra_limit: int | None = None) -> str:
    """"2 of 3", plus a note when the automatic retries (a separate budget from the attempt limit) are spent.

    ``refused`` (the same-plan rule refuses a retry) says the retries ended because a required check failed; ``extra_limit`` (what ``extra_round_limit`` gives) says one more round is offered."""
    count = 0 if used is None else used
    text = f"{count} of {0 if allowed is None else allowed}"
    if stranded != STRANDED_BUDGET:
        return text
    if refused and extra_limit is None and int(count) < int(allowed or 0):
        spent = {0: "no attempt", 1: "one attempt"}.get(int(count), f"{count} attempts")
        return text + f" (the automatic retries ended after {spent} because a required check failed)"
    if extra_limit is not None:
        return text + f" (the automatic retries are spent; one more round, up to {extra_limit} attempts, can be added)"
    return text + " (the automatic retries are spent)"


def _tried(connection: Any, task_id: str, events: list[Mapping[str, Any]], window: list[Mapping[str, Any]], task: Mapping[str, Any],
           refused: bool = False, extra_limit: int | None = None) -> list[str]:
    tried: list[str] = []
    for event in reversed(window):
        details = _json(event["details_json"])
        if event["event_type"] == "TASK_CHECKS_NORMALISED":
            for change in (details.get("changes") or [])[:3]:
                tried.append(f"Changed the check `{_text(change.get('from'), 120)}` to `{_text(change.get('to'), 120)}`, the form the sandbox runs.")
        elif event["event_type"] == "PLAN_RECOVERY_STARTED":
            mode = details.get("mode")
            tried.append({"mechanical": "Fixed the check automatically and queued the task again.",
                          "replan": "Asked the planner for a corrected plan; it is waiting for you to confirm it.",
                          "none": f"Looked for an automatic repair but found none ({_text(_without_task_ids(str(details.get('why') or '')), 160)})."}.get(str(mode), "Started an automatic repair."))
        elif event["event_type"] == "TASK_DIRECTIONS_RECORDED":
            tried.append("A corrected plan was requested with directions from a person." if details.get("mode") == "REPLAN"
                         else "A new attempt was started with directions from a person.")
    automatic = sum(1 for event in events if event["event_type"] == "RETRY_DECISION_RECORDED"
                    and _json(event["details_json"]).get("action") in {"RETRY", "DEFER"})
    if automatic:
        tried.append(f"Retried automatically {automatic} time(s) under the retry policy.")
    tried.append(f"Attempts used: {attempts_words(task['current_attempt'], task['attempt_limit'], stranded_rework(connection, task_id) if str(task['state']) == 'REWORK' else None, refused, extra_limit)}.")
    return tried


def _timeline(events: list[Mapping[str, Any]]) -> list[dict[str, str]]:
    """The task's own events in plain words, oldest first, at most ``MAX_TIMELINE`` (the timeline module never copies free text).  A sentence names the task by its id, never its title
    (ECO-D-247 applying ECO-D-231); ``task`` is that id on the lines whose sentence carries it, so a page can link it for an administrator."""
    shown = [timeline.describe(event) for event in events[:MAX_TIMELINE]]
    return [{"at": item["occurred_at"], "text": item["sentence"], **({"task": item["sentence_task"]} if item.get("sentence_task") else {})} for item in reversed(shown)]


def _partial_work(connection: Any, task_id: str) -> str:
    """Where the partial work is kept, without a workstation path (a remote reader sees decisions, not where files live)."""
    row = connection.execute(
        "SELECT w.branch_name FROM worktrees w JOIN attempts a ON a.attempt_id=w.attempt_id WHERE a.task_id=? "
        "ORDER BY a.attempt_number DESC LIMIT 1", (task_id,)).fetchone()
    recovered = _recovered_work(connection, task_id)
    if row is None:
        return "Nothing was started for this task, so there is no partial work to keep." + recovered
    return (f"Kept, never deleted: branch {_text(row[0], 120)} in the task's worktree. "
            f"At the workstation, `forgecommand task show {task_id}` shows where." + recovered)


def _recovered_work(connection: Any, task_id: str) -> str:
    """Work that a machine handed over after the controller had moved on: kept as evidence for a person to look at, never applied to the task."""
    rows = connection.execute(
        "SELECT r.machine_id,r.state FROM recovered_work r JOIN attempts a ON a.attempt_id=r.attempt_id WHERE a.task_id=? ORDER BY r.received_at DESC LIMIT 5", (task_id,)).fetchall()
    if not rows:
        return ""
    held = ", ".join(f"from {_text(row[0], 63)} ({'imported for inspection' if row[1] == 'IMPORTED' else 'not accepted' if row[1] == 'REJECTED' else 'received, not yet imported'})" for row in rows)
    return f" Work that a machine handed over after the controller had moved on is also kept as evidence only, never applied: {held}."


def _worker_said(connection: Any, task_id: str) -> str | None:
    """The blocker note of the task's latest worker result, quoted: the worker's unverified words, redacted and bounded (never a cause)."""
    row = connection.execute("SELECT result_packet_json FROM attempts WHERE task_id=? AND result_packet_json IS NOT NULL ORDER BY attempt_number DESC LIMIT 1", (task_id,)).fetchone()
    result = _json(row[0]) if row is not None else {}
    parts = [_text(result.get("summary"), 300)]
    blockers = result.get("blockers")
    if isinstance(blockers, list):
        parts += [_text(item, 200) for item in blockers[:3] if isinstance(item, str) and item.strip()]
    said = " | ".join(part for part in parts if part)
    return said[:600] or None


_CANCEL_KEPT = "Or cancel the task; its work is kept."
_PLAN_AGAIN_HELP = "Plan again with directions: a corrected plan with fresh attempts, which you confirm before anything starts."


def _words(cause: str, state: str, evidence: Mapping[str, Any], failing: str | None) -> tuple[str, str]:
    """``(what happened, why it matters)`` in plain words for one cause."""
    if cause == PLAN_DEFECT:
        if evidence.get("kind") == "scope":
            return ("The plan did not say which files the worker may read, so the controller would not start it.",
                    "The task cannot start as planned, and starting it again would stop in the same place.")
        if evidence.get("kind") == "policy":
            return ("The plan asks for something the controller's safety policy does not allow.",
                    "The policy cannot be argued with by retrying; the same plan would be refused the same way.")
        if evidence.get("kind") == "group":
            return ("This step belongs to work across a repository group, and its repository is no longer part of that group (or is no longer registered), so the controller would not start it.",
                    "A repository that left the group after the work was asked for must not keep taking part silently; the other repositories' steps are unaffected.")
        if evidence.get("kind") == "line":
            return ("This step was planned on top of the approved work this project already holds, and that work changed since the plan was made (an approval was withdrawn, replaced or added, or the main branch moved), so the controller would not start it.",
                    "Starting from different work than the plan was made for could build on changes nobody looked at, so the step does not start; nothing was run.")
        if evidence.get("kind") == "merge":
            return ("This step builds on changes from earlier steps that touch the same files in ways that cannot be combined, so the controller would not start it.",
                    "Starting it again would stop in the same place; the steps have to be planned again so they do not overlap.")
        what = (f"The plan needed to run `{failing}`, which the sandbox does not provide." if failing else
                "The plan needed to run a check that the sandbox does not provide.")
        return (what, "Nothing was started, and starting it again would fail in the same place, so a plain retry is not offered.")
    if cause == SENT_BACK:
        # A reject with attempts left is queued again at once (lifecycle_ops._requeue_after_reject), so a rejected step waits here only when that could not happen.
        what = {"ATTEMPTS_SPENT": "You sent it back with direction, but it has used all of its attempts, so no new attempt starts by itself.",
                "POLICY_UNTRUSTED": "You sent it back with direction, but the policy for this work cannot be trusted, so no new attempt starts by itself."}.get(
                    str(evidence.get("not_requeued") or ""), "You sent it back with direction and no new attempt was started for it.")
        return (what, "It waits here for a person to decide: retry it with directions, or cancel it.")
    if cause == WORKER_OUTCOME:
        what = _CLASS_WORDS.get(str(evidence.get("failure_class")), "The worker's result was not accepted by the controller.")
        if evidence.get("worker_said"):
            what += f" The worker's own words (not verified): \"{evidence['worker_said']}\"."
        return (what, "The controller never accepts a worker's own word that it is done, so the task stops here until a person decides.")
    if cause == CAPABILITY_UNAVAILABLE:
        name = evidence.get("capability_id") or "a skill"
        recorded = str(evidence.get("detail") or "")
        thing = {"connection": "a tool connection", "directory_grant": "a shared folder"}.get(str(evidence.get("capability_type")), "a skill")
        if evidence.get("kind") == "remote" or (evidence.get("kind") == "runtime" and recorded.startswith("The step would run on ")):
            # The recorded reason already names the machine and the skill, connection or folder; older records have none and keep the fixed words.
            what = (f"The step was not started. {recorded}" if recorded.startswith("The step would run on ") else
                    f"The step was not started: assigned capability unavailable: {name}. The step would run on another machine, and skills are loaded only into work that runs on this machine.")
            return (what, f"A step is never started without {thing} it was assigned, and it is never started with it quietly left out.")
        if evidence.get("kind") == "lint":
            found = f" What the checks found: {evidence['detail'].split(': ', 1)[-1]}" if evidence.get("detail") else ""
            return (f"The step was not started: assigned capability unavailable: {name}. The skill did not pass its checks for this agent tool.{found}",
                    "A skill is placed only after it passes its checks for the agent tool that will use it, and the controller never starts the step with the skill quietly left out.")
        if evidence.get("kind") == "unchecked":
            return (f"The step was not started: assigned capability unavailable: {name}. The skill could not be checked for this agent tool, because the controller could not tell which version of the "
                    "agent program will run the step.",
                    "A skill is placed only after it passes its checks for the agent tool that will use it, so with an agent tool the controller cannot identify nothing is placed and the step does not start.")
        if evidence.get("kind") == "incompatible":
            declared = str(evidence.get("detail") or "")
            declared = declared if declared.startswith("The skill is declared for other agent tools (") else "The skill is declared for other agent tools, not the one this step uses."
            return (f"The step was not started: assigned capability unavailable: {name}. {declared}",
                    "A skill is placed only for the agent tools it is declared for, and the controller never starts the step with the skill quietly left out.")
        if evidence.get("kind") == "adapter":
            prefix = "No format adapter can prepare this skill for the agent tool this step uses."
            reason = str(evidence.get("detail") or "")
            reason = reason[len(prefix):].strip() if reason.startswith(prefix) else ""
            return (f"The step was not started: assigned capability unavailable: {name}. {prefix}" + (f" {reason}" if reason else ""),
                    "A skill reaches an agent tool only through a format adapter that checks what it hands over, and the controller never starts the step with the skill quietly left out.")
        return (f"The step was not started: assigned capability unavailable: {name}. The stored package of that skill is missing or damaged.",
                "A step is never started without a skill it was assigned, and the controller will not use a package whose contents it cannot verify.")
    if cause == TEMPORARY:
        what = _CLASS_WORDS.get(str(evidence.get("failure_class")), "A temporary problem stopped the work.")
        if evidence.get("failure_class") == "CHECK_SANDBOX_UNAVAILABLE":
            return (what, "A change is never accepted without its checks, and the checks run only inside the controller's sandbox, so the task waits here; trying again before the sandbox is fixed stops in the same place.")
        if evidence.get("failure_class") == "DISPATCH_START_FAILED":
            cause = f" The last cause: {evidence['detail']}" if evidence.get("detail") else ""
            return (what + cause, "Nothing was started and no attempt was used. Trying again by itself would most likely fail the same way, so the step waits for a person.")
        return (what, "This is usually not a problem with the work itself, so trying again may well succeed once the cause has passed.")
    if cause == RUNTIME_SESSION_REUSED:
        return ("The agent program gave a session id that was already used on this machine, so the controller did not trust the run.",
                "Nothing the agent did in that run was kept or judged. A retry starts a new session, and it works only if the agent program gives that session a new id.")
    if cause == RUNTIME_WRITE_OUTSIDE_SCOPE:
        return ("The worker had a file scope, and the runtime refused a write outside it and ended the run.",
                "Nothing outside the scope was accepted, and nothing from that run was judged. The same request would ask for the same write, so a plain retry would stop the same way.")
    return ("This task stopped, and the controller's records do not say why.",
            "Without a recorded cause the controller will not guess how to fix it or what a retry would do.")


def _help(cause: str, evidence: Mapping[str, Any], mode: str | None, directions: bool, plain_retry: bool, unknown_retry: bool) -> list[str]:
    """What will help, following what the task can really do now: a choice that is not available is never described as one."""
    if cause == UNKNOWN:
        return ["Read the details below.", "A plain retry is possible if you believe the cause was temporary; otherwise cancel the task." if unknown_retry
                else "A retry is not possible (the task has used all of its attempts); cancel the task."]
    if cause == CAPABILITY_UNAVAILABLE:
        name = evidence.get("capability_id") or "this-skill"
        repository = evidence.get("repository_id") or "this-project"
        unassign = f"Or take the skill away with `forgecommand skill unassign {name} --to` followed by the target it was assigned to (`forgecommand skill inspect {name}` lists them)."
        on_machine = evidence.get("kind") == "runtime" and str(evidence.get("detail") or "").startswith("The step would run on ")
        if on_machine and evidence.get("capability_type") == "connection":
            return ["Run the step on this machine, or remove the tool connection from the step by unassigning it for this project.",
                    "Then retry." if plain_retry else "This task has used all of its attempts, so it cannot be tried again as it is.", _CANCEL_KEPT]
        if on_machine and evidence.get("capability_type") == "directory_grant":
            return ["Run the step on this machine, or ask the project's owner to revoke the shared folder so the step no longer needs it.",
                    "Then retry." if plain_retry else "This task has used all of its attempts, so it cannot be tried again as it is.", _CANCEL_KEPT]
        if evidence.get("kind") == "lint":
            return [f"See each finding and fix what it names: `forgecommand skill validate {name}` checks the skill again and lists them. A change to the skill's package or to the tools and programs it declares "
                    f"(`forgecommand skill edit {name}`) is checked again. {unassign}",
                    "Then retry." if plain_retry else "This task has used all of its attempts, so it cannot be tried again as it is.", _CANCEL_KEPT]
        if evidence.get("kind") == "unchecked":
            return ["Check that the agent program is installed and reports its version (`forgecommand doctor`). Once it does, the skill is checked for it at the next start.",
                    "Then retry." if plain_retry else "This task has used all of its attempts, so it cannot be tried again as it is.", f"{unassign} {_CANCEL_KEPT}"]
        if evidence.get("kind") == "incompatible":
            return [f"Declare the skill for this agent tool (`forgecommand skill edit {name} --adapter-kind` followed by its kind; naming none means any), or use an agent tool the skill is declared for "
                    f"(`forgecommand skill inspect {name}` shows both). {unassign}",
                    "Then retry." if plain_retry else "This task has used all of its attempts, so it cannot be tried again as it is.", _CANCEL_KEPT]
        if evidence.get("kind") == "adapter":
            return [f"Read the reason above: `forgecommand skill inspect {name}` shows which format adapter prepares the skill for each agent tool. Change the skill's package (`forgecommand skill edit {name} --package` "
                    f"followed by the folder that holds it) so the adapter can prepare it, or declare it for an agent tool that has an adapter. {unassign}",
                    "Then retry." if plain_retry else "This task has used all of its attempts, so it cannot be tried again as it is.", _CANCEL_KEPT]
        fix = (f"Run the step on this machine, or take the skill away for this project (`forgecommand skill unassign {name} --to project:{repository}`)." if evidence.get("kind") == "remote"
               else f"Put the skill's package back: disable the skill (`forgecommand skill disable {name}`), add the package again with `forgecommand skill edit {name} --package` followed by the folder "
                    f"that holds it, and enable it again (`forgecommand skill enable {name}`). Or take the skill away with `forgecommand skill unassign {name} --to` followed by the target it was assigned "
                    f"to (`forgecommand skill inspect {name}` lists them).")
        return [fix, ("Then retry: the next attempt looks at the assignments again, so a package you restored or a skill you took away is taken into account." if plain_retry
                      else "This task has used all of its attempts, so it cannot be tried again as it is."), _CANCEL_KEPT]
    if cause == RUNTIME_SESSION_REUSED:
        return ["Check the agent tool with `forgecommand agent-tool status`: each new session must get its own id."
                + (" Once it does, choose Retry; the next attempt starts a new session." if plain_retry else " This task has used all of its attempts, so it cannot be tried again as it is."),
                _CANCEL_KEPT]
    if cause == RUNTIME_WRITE_OUTSIDE_SCOPE:
        return ["Narrow the request so the work stays inside its file scope, or widen the scope with a corrected plan that you confirm."
                + (" Plan again with directions to do either." if directions else ""),
                _CANCEL_KEPT]
    if cause == PLAN_DEFECT:
        if evidence.get("kind") == "group":
            return ["Cancel the step; its work is kept. If you still want it done, ask for the work again for the group as it is now.", "Or reject the whole set to send the other steps back."]
        if not directions:
            return ["A corrected plan cannot be prepared right now (the reason is shown below).", "Cancel the task."]
        if evidence.get("kind") == "scope":
            return ["Plan again with directions: the planner makes a corrected plan, and you confirm it before anything starts.", "Or cancel the task."]
        if evidence.get("kind") == "policy":
            return ["Plan again with directions: the planner makes a new plan within the policy, and you confirm it.", "Or cancel the task."]
        if evidence.get("kind") == "line":
            return ["Plan again with directions: the planner makes a new plan on top of what the project holds now, and you confirm it before anything starts.", "Or cancel the task."]
        if evidence.get("kind") == "merge":
            return ["Plan again with directions: ask for steps that change different files, and you confirm the new plan before anything starts.", "Or cancel the task."]
        return ["Plan again with directions: the planner makes a corrected plan, and you confirm it before anything starts. "
                f"Directions such as '{plan_checks.ALLOWED_CHECK_EXAMPLE}' help.", "Or cancel the task."]
    out: list[str] = []
    if cause == TEMPORARY and evidence.get("failure_class") == "CHECK_SANDBOX_UNAVAILABLE":
        out.append("Run `forgecommand doctor` and look at sandbox.controller_checks; it says what to fix for this installation." + (" After fixing it, choose Retry." if plain_retry else ""))
    elif cause == TEMPORARY and evidence.get("failure_class") == "DISPATCH_START_FAILED":
        out.append("Fix what the cause names (`forgecommand doctor` checks this installation)." + (" Then choose Retry; the step is prepared again." if plain_retry else ""))
    elif cause == TEMPORARY and plain_retry:
        out.append("Retry when the model or worker is available again (Status shows whether it is).")
    if directions:
        out.append(_PLAN_AGAIN_HELP if mode == "REPLAN" else "Retry with directions: a new attempt of the same plan, with your directions given to the worker.")
    out.append(_CANCEL_KEPT if out else "Cancel the task; its work is kept.")
    return out


_LATEST_DECISION = "SELECT failure_class,reason,retry_count FROM retry_decisions WHERE task_id=? ORDER BY created_at DESC,rowid DESC,decision_id DESC LIMIT 1"
_SPACE_HELP = "Free disk space on the machine, or choose another machine for this work."


def space_note(connection: Any, task_id: str) -> dict[str, Any] | None:
    """B2 (ECO-D-130/133): the plain disk-space reason, built only from the controller's own cause and counts (the latest retry decision's failure class and the controller's own reason words,
    the uncharged attempts counted), never from operator or worker text; ``None`` when the latest decision is not a disk-space stop.  ``charged`` is the fourth refusal, charged like any failure."""
    row = connection.execute(_LATEST_DECISION, (task_id,)).fetchone()
    reason = str(row[1] or "") if row is not None else ""
    if row is None or str(row[0]) != "MISSING_RESULT" or "disk space" not in reason:
        return None
    charged = DISK_SPACE_WORDS in reason
    ran = SPACE_GUARD_RAN_WORDS in reason
    released = int(connection.execute("SELECT COUNT(*) FROM attempts WHERE task_id=? AND status=?", (task_id, UNCHARGED_ATTEMPT_STATUS)).fetchone()[0])
    where = "on the machine that took the step"      # (no machine id: the task view goes to any task reader; ids stay out of it)
    what = (f"The step was running when disk space ran low {where}, so the machine stopped it." if ran else f"Disk space {where} ran out: the machine refused the step before it ran.")
    if charged:
        words = f"{what} This has happened too often, so this attempt was charged. {_SPACE_HELP}"
    else:
        count = min(max(released, 1), UNCHARGED_LIMIT)
        words = (f"{what} The step will be tried again automatically; this was refusal {count} of {UNCHARGED_LIMIT} and it was not charged as an attempt. "
                 f"{_SPACE_HELP} (From the fourth stop the attempt is charged.)")
    return {"kind": "guard_stop" if ran else "refusal", "charged": charged, "refusal": released, "refusal_limit": UNCHARGED_LIMIT, "words": words, "help": _SPACE_HELP}


def describe(connection: Any, task_id: str) -> dict[str, Any] | None:
    """The plain summary, the details and the available retries for one stopped task, from controller records only; ``None`` when it is not stopped."""
    task = connection.execute("SELECT task_id,state,objective,display_name,repository_id,current_attempt,attempt_limit,required_checks_json FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if task is None or str(task["state"]) not in STOPPED_STATES:
        return None
    state = str(task["state"])
    events = _events(connection, task_id)
    window = _window(events)
    cause, evidence = _cause(window, state)
    stranded = stranded_rework(connection, task_id) if state == "REWORK" else None
    if stranded == STRANDED_REJECTED:
        held = next((event for event in window if event["event_type"] == "TASK_REJECT_NOT_REQUEUED"), None)
        cause, evidence = SENT_BACK, {"audit_id": window[0]["audit_id"] if window else None, "not_requeued": _json(held["details_json"]).get("why") if held is not None else None}
    elif stranded == STRANDED_BUDGET and cause == UNKNOWN:
        cause = WORKER_OUTCOME
    if cause == WORKER_OUTCOME and evidence.get("failure_class") == "WORKER_BLOCKED":
        said = _worker_said(connection, task_id)
        if said:
            evidence = {**evidence, "worker_said": said}
    if cause == CAPABILITY_UNAVAILABLE:
        evidence = {**evidence, "repository_id": _text(task["repository_id"], 200)}      # (the project the help names in a command)
    failing = _failing_check(task, evidence) if cause == PLAN_DEFECT and evidence.get("kind") == "check" else (
        str(evidence.get("command") or "") or None)
    what, why = _words(cause, state, evidence, failing)
    spent_check, spent_tail = _failed_check(connection, task_id) if stranded == STRANDED_BUDGET else (None, None)
    if stranded == STRANDED_BUDGET:
        failing = spent_check or failing
        what = ((f"The required check `{spent_check}` did not pass and the automatic retries are spent, so the controller will not start another attempt by itself." if spent_check
                 else "A required check did not pass and the automatic retries are spent, so the controller will not start another attempt by itself.")
                + (f" The end of its output: \"{spent_tail}\"" if spent_tail else ""))
        why = "The controller stopped retrying, so this task waits here for a person to decide: retry it with directions, or cancel it."
    refused = same_plan_refusal(connection, task_id) is not None and state in SAME_PLAN_RETRY_STATES      # (the same rule review_task applies to a retry)
    suggestion = None
    if refused and stranded == STRANDED_BUDGET:
        why = ("A required check failed, so the same plan would fail the same way and a corrected plan is needed. "
               "This task waits here for a person to decide: plan again with directions, or cancel it.")
    if refused and stranded != STRANDED_BUDGET:
        failed_check, failed_tail = _failed_check(connection, task_id)
        spent_check, spent_tail = failed_check, failed_tail
        failing = failed_check or failing
        what = ((f"The required check `{failed_check}` did not pass." if failed_check else "A required check did not pass.")
                + (f" The end of its output: \"{failed_tail}\"" if failed_tail else "") + " " + what)
    if refused:
        suggestion = check_direction(spent_check or failing)
    request_id, plan_id = request_for_task(connection, task_id)
    used, allowed = int(task["current_attempt"] or 0), int(task["attempt_limit"] or 0)
    note = connection.execute("SELECT reason FROM retry_decisions WHERE task_id=? ORDER BY created_at DESC,rowid DESC,decision_id DESC LIMIT 1", (task_id,)).fetchone()
    # What "retry with directions" would do, and whether it can be done now.
    mode = None
    blocked: str | None = None
    recorded: str | None = None      # ``blocked`` with task ids, for the audit row
    exhausted = False
    if cause != UNKNOWN:
        # A task whose attempts are used up cannot be tried again as it is, so only a corrected plan (fresh attempts, confirmed by a person) can carry on (F-082).
        exhausted = state in SAME_PLAN_RETRY_STATES and cause != PLAN_DEFECT and used >= allowed
        mode = "REPLAN" if cause in {PLAN_DEFECT, RUNTIME_WRITE_OUTSIDE_SCOPE} or state not in SAME_PLAN_RETRY_STATES or exhausted or refused else "SAME_PLAN"
        if mode == "REPLAN":
            if request_id is None:
                blocked = recorded = ("This task did not come from a request on the dashboard, so the controller cannot re-plan it. Cancel it and describe the work "
                                      "again (or run `forgecommand run`) with your directions.")
            else:
                blocked, recorded = _replan_blocker(connection, plan_id, task_id)
            if cause == PLAN_DEFECT and evidence.get("kind") == "group":
                blocked = recorded = ("This step's repository is no longer part of the group the work was planned for, so a corrected plan is not offered for it. "
                                      "Cancel the step and ask for the work again for the group as it is now.")
            if blocked and exhausted:
                blocked, recorded = (f"This task has used all {allowed} of its attempts, so it cannot be tried again. {words}" for words in (blocked, recorded))
    if stranded and exhausted:
        # The attempts are spent: say what works, not a plain "retry it with directions" that could be refused.
        why = ("The attempts are spent, so retrying with directions prepares a corrected plan that you confirm before anything starts." if blocked is None
               else "The attempts are spent, so it cannot be tried again as it is. To carry on, cancel it, then describe the work again (or run `forgecommand run`).")
    words = None
    if mode == "REPLAN" and exhausted:
        words = (f"This task has used all {allowed} of its attempts, so it cannot be tried again. The controller will ask the planner for a new plan using your original "
                 "request, what went wrong and your directions, with fresh attempts. Nothing starts until you confirm the new plan. Files from the earlier attempts stay kept.")
    elif mode == "REPLAN":
        words = ("The controller will ask the planner for a new plan using your original request, what went wrong and your directions. "
                 "Nothing starts until you confirm the new plan." + (" Why: the problem is in the plan, so trying the same plan again would fail the same way."
                                                                      if cause == PLAN_DEFECT else
                                                                      " Why: the same request would ask for the same write outside the file scope, so only a new plan can carry on."
                                                                      if cause == RUNTIME_WRITE_OUTSIDE_SCOPE else
                                                                      " Why: a required check failed on this plan, so the same plan would fail the same way and only a new plan can carry on."
                                                                      if refused else " Why: this task cannot be queued again, so only a new plan can carry on."))
    elif mode == "SAME_PLAN":
        words = ("The controller will queue a new attempt of the same plan and give the worker your directions. The checks and the files the task may "
                 "change stay exactly as planned. Why: the plan itself is fine; the stop came from how the work went.")
    plain_retry = state in SAME_PLAN_RETRY_STATES and cause not in {PLAN_DEFECT, RUNTIME_WRITE_OUTSIDE_SCOPE} and used < allowed and not refused
    helps = _help(cause, evidence, mode, mode is not None and blocked is None, plain_retry, state in SAME_PLAN_RETRY_STATES and used < allowed and not refused)
    shown_attempts = attempt_rows(connection, task_id)
    repeated = _repeated(shown_attempts)
    extra: dict[str, Any] = {"available": False}
    if exhausted and not refused and cause not in {UNKNOWN, PLAN_DEFECT, RUNTIME_WRITE_OUTSIDE_SCOPE}:
        new_limit = extra_round_limit(connection, task_id)
        if new_limit is not None:
            extra = {"available": True, "new_limit": new_limit, "attempts_added": new_limit - allowed}
            if stranded == STRANDED_BUDGET:
                why = (f"The attempts are spent. This task waits here for a person to decide: retry with directions for one more round (up to {new_limit} attempts), "
                       "plan again with directions, or cancel it.")
    if suggestion is None and (extra["available"] or (mode is not None and blocked is None)):
        suggestion = suggested_direction(cause, evidence, spent_check or failing)
    if extra["available"]:
        again = (f"Retry with directions: one more round of attempts on the same plan (up to {extra['new_limit']}), with your directions given to the worker."
                 + (" The last two attempts stopped for the same reason, so a retry is likely to fail the same way." if repeated else ""))
        plan_again = _PLAN_AGAIN_HELP + (" Plan again is the better choice here." if repeated else "")
        pair = [plan_again, again] if repeated else [again, plan_again]
        helps = list(helps)
        at = helps.index(_PLAN_AGAIN_HELP) if _PLAN_AGAIN_HELP in helps else max(len(helps) - 1, 0)
        helps[at:at + (1 if _PLAN_AGAIN_HELP in helps else 0)] = pair
    if suggestion is not None and mode == "REPLAN" and blocked is None:
        helps = list(helps) + [f"A direction you could give: {suggestion}"]
    space = space_note(connection, task_id) if evidence.get("failure_class") == "MISSING_RESULT" and note is not None else None
    if space is not None:
        # PX-R3 S8 / P2 (ECO-D-130/133): the stop for want of disk space is a stop with no result, but the person is told the real cause, not "stopped without a result".
        ran = space["kind"] == "guard_stop"
        if space["charged"]:
            what = ("The step was running when the machine ran low on disk space (insufficient disk space), so the machine stopped it; this has happened too often, so this attempt was charged and the step stopped. "
                    "Its partial work is kept on that machine." if ran else
                    "The machine refused the step for want of disk space (insufficient disk space) and has done so too often, so this attempt was charged and the step stopped.")
            helps = [_SPACE_HELP] + list(helps)
        else:
            what = ("The machine stopped the step while it was running because the machine ran low on disk space; its partial work is kept on that machine. This attempt was not charged." if ran else
                    "The machine refused the step for want of disk space before it ran. This attempt was not charged.")
            helps = ["The step is tried again automatically (refusal %d of %d is free; from the fourth stop the attempt is charged). %s" % (max(space["refusal"], 1), space["refusal_limit"], _SPACE_HELP)] + list(helps)
    runtime = connection.execute(
        "SELECT r.runner_id FROM runtime_runs r WHERE r.task_id=? AND r.state='FAILED' AND NOT EXISTS (SELECT 1 FROM audit_events a WHERE "
        "a.event_type='RUNTIME_FAILURE_ACKNOWLEDGED' AND a.task_id=r.task_id AND a.runner_id=r.runner_id) ORDER BY r.completed_at DESC LIMIT 1", (task_id,)).fetchone()
    latest = events[0]["audit_id"] if events else 0
    return {
        "task_id": task_id, "state": state, "cause": cause,
        "cause_label": "The check sandbox is unavailable" if evidence.get("failure_class") == "CHECK_SANDBOX_UNAVAILABLE"
        else "The step could not be started" if evidence.get("failure_class") == "DISPATCH_START_FAILED" else CAUSE_LABELS[cause], "what": what, "why": why,
        "tried": _tried(connection, task_id, events, window, task, refused, extra.get("new_limit")), "help": helps, "request_id": request_id,
        "retry": {"plain": plain_retry, "directions": mode is not None and blocked is None, "mode": mode, "words": words, "blocked_words": blocked, "refused": refused, "suggested_direction": suggestion,
                  "extra_round": extra, "repeated_cause": repeated},
        "attempt_rows": shown_attempts,
        "blocked_record": recorded,
        "attempts": {"used": used, "allowed": allowed}, "failed_runtime": None if runtime is None else {"runner_id": str(runtime[0])},
        "audit_head": int(latest),
        "details": {"timeline": _timeline(events), "failing": failing, "check_output": spent_tail, "worker_said": evidence.get("worker_said"), "attempts": f"{used} of {allowed}", "partial_work": _partial_work(connection, task_id),
                    "note": _text(note[0], 300) if note is not None else None},
    }


# ---- one fixed line saying why work was sent back (never the recorded reason text, which can hold exception or typed text) -------
_REVIEWER_SENT_BACK = "A reviewer sent this work back."
_REPAIR_WORDS = (
    ("code verification failed:", "The code checks did not pass."),
    ("documentation verification failed:", "The documentation checks did not pass."),
    ("one bounded automated review rework", "An automated review asked for a repair."),
    ("one bounded rework after a security assessment", "A security assessment found issues at or above the severity this project blocks."),
    ("independent environment reviewer requested bounded rework", "An independent environment review asked for a repair."),
    ("The change was rejected after it passed its checks", "The change was rejected after it passed its checks, because ForgeCommand can no longer confirm the checked change is intact."),
    ("controller-owned immutable required check exited nonzero", "A required check did not pass."),
    ("immutable required check cannot be validated", "A required check could not be validated against the project's command rules."),
    ("worker reported structured failure", "The worker reported that it could not finish the work."),
    ("post-integration checks failed:", "The checks run after the change was combined did not pass."),
    ("post-integration checks timed out:", "The checks run after the change was combined timed out."),
)


def repair_why(connection: Any, task_id: str) -> str | None:
    """A fixed sentence for why a REWORK task needs a repair, or ``None`` when the records do not say (the caller shows "Not recorded")."""
    summary = describe(connection, task_id)
    if summary is None:
        return None
    if summary["cause"] not in {UNKNOWN, SENT_BACK}:
        return str(summary["what"])
    for event in _window(_events(connection, task_id)):
        details = _json(event["details_json"])
        sent_back = event["event_type"] == "TASK_STATE_CHANGED" and details.get("to") == "REWORK"
        if not sent_back and not (event["event_type"] == "INTEGRATION_FAILED" and details.get("target") == "REWORK"):
            continue
        if sent_back and str(event["actor"] or "") != "controller":
            return _REVIEWER_SENT_BACK
        reason = str(event["reason"] or "")
        for start, sentence in _REPAIR_WORDS:
            if reason.startswith(start):
                return sentence
        return None
    return None


def cause_facts(connection: Any, task_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(facts, evidence)``: the binding facts of ``facts`` and the evidence the cause was read from, from ONE read of the task's events (the evidence is never part of a binding)."""
    task = connection.execute("SELECT state,current_attempt,attempt_limit FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if task is None:
        return {"task_id": task_id, "state": None, "cause": None, "current_attempt": None, "audit_head": None}, {}
    events = _events(connection, task_id, 80)
    cause, evidence = _cause(_window(events), str(task["state"]))
    return ({"task_id": task_id, "state": str(task["state"]), "cause": cause, "current_attempt": int(task["current_attempt"] or 0),
             "current_attempt_id": attempt_binding.current_attempt_id(connection, task_id),      # FC-22.3: the instance a command aimed at the attempt is bound to
             "attempt_limit": int(task["attempt_limit"] or 0), "audit_head": int(events[0]["audit_id"]) if events else 0}, evidence)


def facts(connection: Any, task_id: str) -> dict[str, Any]:
    """The state an action on a stopped task is bound to: its state, cause, attempt and the newest event about it (any change makes a stale decision)."""
    return cause_facts(connection, task_id)[0]


def unavailable_subject(evidence: Mapping[str, Any]) -> dict[str, str] | None:
    """FC-22.6: ``{"kind": "skill"|"connection"|"folder", "id": ...}`` for the capability a ``CAPABILITY_UNAVAILABLE`` stop names (from the evidence ``cause_facts`` returned), else ``None``.
    Only the id is kept: never a digest, a path, a mount, package content or a program.  A folder is a shared-folder grant, not a registry entry."""
    identifier = str(evidence.get("capability_id") or "")
    if not identifier:
        return None
    return {"kind": {"connection": "connection", "directory_grant": "folder"}.get(str(evidence.get("capability_type")), "skill"), "id": identifier}


def retry_refusal(connection: Any, task_id: str) -> str | None:
    """Plain words when a plain retry of this task cannot succeed because its plan asks for something the sandbox refuses; else None.

    Evidence-based: only a stop the controller itself recorded as a plan defect is refused, and a check is re-assessed first so a task whose
    check has since become runnable (or is only mechanically different) can still be retried."""
    task = connection.execute("SELECT state,required_checks_json,display_name,objective FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if task is None:
        return None
    cause, evidence = _cause(_window(_events(connection, task_id, 80)), str(task["state"]))
    if cause != PLAN_DEFECT:
        return None
    if evidence.get("kind") == "check":
        try:
            checks = [item for item in json.loads(task["required_checks_json"]) if isinstance(item, str)]
        except ValueError:
            checks = []
        if all(item.runnable for item in plan_checks.assess_all(checks)):
            return None
    step = task_names.in_sentence(task_id, task_names.shown(task["display_name"], task["objective"]), start=True)      # (the caller has judged that this person may act on the task)
    return (f"{step} stopped because its plan asks for something the sandbox does not allow, so trying the same plan again would fail the same way. "
            "Use 'plan again with directions' instead: the planner makes a corrected plan and you confirm it. Or cancel the task.")


def choice_specs(summary: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The actions that can help, as plain descriptions (the attention model turns them into choices).  Never a retry that cannot succeed."""
    task_id, retry = str(summary["task_id"]), summary["retry"]
    out: list[dict[str, Any]] = []
    if retry["plain"] or (not retry.get("refused") and summary["cause"] == UNKNOWN and summary["state"] in SAME_PLAN_RETRY_STATES and summary["attempts"]["used"] < summary["attempts"]["allowed"]):
        out.append({"key": "t", "label": "Retry", "intent": "task.retry", "target": task_id, "needs_reason": True,
                    "effect": "Queues a new attempt for this task within its attempt limit. Nothing already produced is deleted."
                              + (" The records do not say why it stopped, so this may stop again." if summary["cause"] == UNKNOWN else "")})
    if retry["directions"]:
        out.append({"key": "d", "label": "Plan again with directions" if retry["mode"] == "REPLAN" else "Retry with directions", "intent": "task.retry_with_directions", "target": task_id, "needs_directions": True,
                    "effect": retry["words"]})
    extra = retry.get("extra_round") or {}
    if extra.get("available"):
        out.append({"key": "r", "label": "Retry with directions", "intent": "task.retry_with_directions", "target": task_id, "needs_directions": True, "extra_round": True,
                    "effect": (f"The controller allows one more round of attempts on the same plan, up to {extra['new_limit']} in all, queues a new attempt and gives the worker your directions. "
                               "The checks and the files the task may change stay exactly as planned."
                               + (" The last two attempts stopped for the same reason, so this is likely to fail the same way; Plan again is the better choice." if retry.get("repeated_cause") else "")),
                    "suggested_direction": retry.get("suggested_direction")})
    out.append({"key": "c", "label": "Cancel the task", "intent": "task.cancel", "target": task_id,
                "effect": "Cancels the task. Its worktree and any result already produced are kept; nothing is deleted."})
    if summary["state"] in {"FAILED"}:
        out = [item for item in out if item["key"] != "c"]  # a failed task has ended; there is nothing left to cancel
    return out


# ---- actions: a person's retry with directions, and the controller's own bounded repair ---------------------------------------
def replan_feedback(summary: Mapping[str, Any], directions: str | None) -> list[str]:
    """Plain text for the planner: why the earlier plan could not be used, what the sandbox can run, and the person's directions."""
    used_up = summary["cause"] != PLAN_DEFECT and summary["attempts"]["used"] >= summary["attempts"]["allowed"]
    lines = [("A step of the earlier plan for this request used all of its attempts without finishing. " if used_up else "The earlier plan for this request could not be used. ")
             + f"{summary['what']} {summary['why']}"]
    if summary["cause"] == PLAN_DEFECT:
        lines.append(f"Plan again so every required check is one of these forms: {plan_checks.allowed_words()}.")
    if directions:
        lines.append(f"Directions from the person who asked: {directions}")
    return [_text(line, 1400) for line in lines]


class StoppedWork:
    """Retry-with-directions and automatic plan repair.  ``controller_provider`` and ``requests_provider`` are called lazily."""

    def __init__(self, *, controller_provider: Callable[[], Any], requests_provider: Callable[[], Any], holds_plans: bool = True) -> None:
        self._controller_provider = controller_provider
        self._requests_provider = requests_provider
        self._holds_plans = holds_plans  # False for a one-shot command: a new plan is held by the running controller, not by a process that exits

    def _summary(self, task_id: str) -> dict[str, Any]:
        controller = self._controller_provider()
        with controller.db.transaction(immediate=False) as connection:
            summary = describe(connection, task_id)
            name = None if summary is not None else task_names.of_task(connection, task_id)
        if summary is None:
            raise ConductorError(f"{task_names.in_sentence(task_id, name, start=True)} is not stopped, so there is nothing to retry. Check its state with `forgecommand task show {task_id}`.")
        return summary

    def retry_with_directions(self, principal_id: str, is_local: bool, task_id: str, directions: Any, *, actor: str, human: bool = False,
                              more_feedback: list[str] | None = None, attempt_id: str | None = None, extra_round: bool = False) -> dict[str, Any]:
        """Retry or re-plan a stopped task with a person's directions.  ``attempt_id`` (FC-22.3, D-064) is the attempt the person aimed at (Respond on the Agent Map): when given, it must still
        be the task's current attempt, judged in a transaction before anything is changed (``AttemptMoved``); without it nothing differs."""
        text = clean_directions(directions)
        if attempt_id is not None:
            with self._controller_provider().db.transaction(immediate=False) as connection:
                attempt_binding.check(connection, task_id, attempt_id)
        summary = self._summary(task_id)
        retry = summary["retry"]
        if summary["cause"] == UNKNOWN:
            raise ConductorError("The controller's records do not say why this task stopped, so it will not guess whether to re-plan it or retry it. "
                                 "Read the details, then cancel it. If you believe the cause was temporary, use Retry on the task's Work page instead (Respond needs a known cause).")
        controller = self._controller_provider()
        if extra_round:
            return self._another_round(controller, summary, text, actor=actor, attempt_id=attempt_id)
        if not retry["directions"]:
            raise ConductorError(retry["blocked_words"] or "Retry with directions is not available for this task right now.")
        if retry["mode"] == "REPLAN":
            if not self._holds_plans:
                raise ConductorError("A new plan is needed here, and the running controller prepares and holds new plans. "
                                     "Open this request on the dashboard and choose Plan again with directions there.")
            result = self._requests_provider().replan(summary["request_id"], principal_id, is_local, task_id, replan_feedback(summary, text) + list(more_feedback or []), actor=actor, automatic=False, human=human)
            with controller.db.transaction() as connection:
                controller.db.audit(
                    connection, actor=actor, event_type="TASK_DIRECTIONS_RECORDED", reason="a person gave directions for a corrected plan",
                    controller_version=__version__, policy_version=controller.policy.version, task_id=task_id,
                    details={"directions": text, "for_attempt": None, "mode": "REPLAN", "cause": summary["cause"], "plan_id": result.get("plan_id")})
            return {"task_id": task_id, "action": "REPLAN", **result,
                    "message": "A new plan is being prepared. Nothing starts until you confirm it."}
        attempt = summary["attempts"]["used"] + 1
        controller.review_task(task_id, "retry", "Retried with directions from a person", actor=actor, **({"attempt_id": attempt_id} if attempt_id is not None else {}))      # (the attempt is judged again inside the re-queue)
        with controller.db.transaction() as connection:
            controller.db.audit(
                connection, actor=actor, event_type="TASK_DIRECTIONS_RECORDED", reason="a person gave directions for the next attempt",
                controller_version=__version__, policy_version=controller.policy.version, task_id=task_id,
                details={"directions": text, "for_attempt": attempt, "cause": summary["cause"], "checks_and_scope_unchanged": True})
        return {"task_id": task_id, "action": "SAME_PLAN", "for_attempt": attempt,
                "message": "A new attempt is queued with your directions. The checks and the files it may change are exactly as planned."}

    def _another_round(self, controller: Any, summary: Mapping[str, Any], text: str, *, actor: str, attempt_id: str | None) -> dict[str, Any]:
        """A person's confirmed extra round: the attempt limit goes up by one round (only here), then the same retry as a same-plan retry with directions."""
        task_id = str(summary["task_id"])
        if not summary["retry"].get("extra_round", {}).get("available"):
            raise ConductorError("This step cannot have another round of attempts: the policy allows no more, or a required check failed on this plan. Use Plan again with directions.")
        with controller.db.transaction() as connection:
            if attempt_id is not None:
                attempt_binding.check(connection, task_id, attempt_id)
            row = connection.execute("SELECT attempt_limit,state FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            new_limit = extra_round_limit(connection, task_id, controller._attempt_effective_policy)
            if row is None or str(row["state"]) not in SAME_PLAN_RETRY_STATES or same_plan_refusal(connection, task_id) is not None or new_limit is None:
                raise ConductorError("This step cannot have another round of attempts: the policy allows no more, or it changed while you were deciding. Use Plan again with directions.")
            old_limit = int(row["attempt_limit"] or 0)
            connection.execute("UPDATE tasks SET attempt_limit=? WHERE task_id=?", (new_limit, task_id))
            controller.db.audit(
                connection, actor=actor, event_type="TASK_ATTEMPT_ROUND_ADDED", reason="a person allowed one more round of attempts on the same plan",
                controller_version=__version__, policy_version=controller.policy.version, task_id=task_id,
                details={"from": old_limit, "to": new_limit, "directions_length": len(text)})
        attempt = summary["attempts"]["used"] + 1
        try:
            controller.review_task(task_id, "retry", "Retried with directions from a person", actor=actor, **({"attempt_id": attempt_id} if attempt_id is not None else {}))
        except Exception:
            with controller.db.transaction() as connection:      # (nothing was queued, so the limit goes back to what it was)
                connection.execute("UPDATE tasks SET attempt_limit=? WHERE task_id=? AND attempt_limit=?", (old_limit, task_id, new_limit))
            raise
        with controller.db.transaction() as connection:
            controller.db.audit(
                connection, actor=actor, event_type="TASK_DIRECTIONS_RECORDED", reason="a person gave directions for the next attempt",
                controller_version=__version__, policy_version=controller.policy.version, task_id=task_id,
                details={"directions": text, "for_attempt": attempt, "cause": summary["cause"], "checks_and_scope_unchanged": True, "extra_round": True})
        return {"task_id": task_id, "action": "SAME_PLAN", "for_attempt": attempt, "attempt_limit": new_limit,
                "message": f"One more round of attempts is allowed (up to {new_limit}) and a new attempt is queued with your directions. The checks and the files it may change are exactly as planned."}

    def recover(self, *, limit: int = 20) -> list[dict[str, Any]]:
        """The bounded automatic repair of confirmed tasks that stopped on a plan defect: one recovery per task, recorded.

        A mechanical difference is fixed in the task and the task is queued again.  Otherwise the request is re-planned with the failure as
        feedback and the corrected plan waits for a person to confirm it.  Anything else is recorded as "no automatic repair", so it is not
        looked at again, and a person decides.
        """
        controller = self._controller_provider()
        with controller.db.transaction(immediate=False) as connection:
            rows = connection.execute(
                "SELECT t.task_id FROM tasks t WHERE t.state IN ('STALLED','POLICY_BLOCKED') AND NOT EXISTS (SELECT 1 FROM audit_events a WHERE "
                "a.task_id=t.task_id AND a.event_type='PLAN_RECOVERY_STARTED') ORDER BY t.updated_at LIMIT ?", (limit,)).fetchall()
            candidates = []
            for row in rows:
                summary = describe(connection, str(row[0]))
                if summary is not None and summary["cause"] == PLAN_DEFECT:
                    candidates.append((summary, connection.execute("SELECT required_checks_json,repository_id FROM tasks WHERE task_id=?", (row[0],)).fetchone()))
        done: list[dict[str, Any]] = []
        for summary, task in candidates:
            try:
                done.append(self._recover_one(controller, summary, task))
            except Exception:  # noqa: BLE001 - one task's repair must never stop the others, or the controller loop
                LOG.warning("automatic repair of task %s failed", summary["task_id"])
        return done

    def _recover_one(self, controller: Any, summary: Mapping[str, Any], task: Any) -> dict[str, Any]:
        task_id = str(summary["task_id"])
        try:
            checks = [item for item in json.loads(task["required_checks_json"]) if isinstance(item, str)]
        except ValueError:
            checks = []
        verdicts = plan_checks.assess_all(checks)
        mode, why = "none", "the problem is not one the controller may change by itself"
        if summary["state"] in SAME_PLAN_RETRY_STATES and verdicts and all(item.runnable for item in verdicts) and any(item.normalised for item in verdicts):
            mode = "mechanical"
        elif summary["retry"]["mode"] == "REPLAN" and summary["retry"]["directions"] and summary["request_id"]:
            mode = "replan"
        elif summary["retry"]["blocked_words"]:
            why = str(summary["blocked_record"])[:200]
        with controller.db.transaction() as connection:
            controller.db.audit(
                connection, actor="controller", event_type="PLAN_RECOVERY_STARTED", reason="automatic repair of a plan that could not run",
                controller_version=__version__, policy_version=controller.policy.version, repository_id=task["repository_id"], task_id=task_id,
                details={"mode": mode, "why": why})
        if mode == "mechanical":
            updated = plan_checks.rewrite(checks, {item.original: item for item in verdicts})
            with controller.db.transaction() as connection:
                connection.execute("UPDATE tasks SET required_checks_json=? WHERE task_id=?", (json.dumps(updated), task_id))
                controller.db.audit(
                    connection, actor="controller", event_type="TASK_CHECKS_NORMALISED",
                    reason="a required check was changed to the form the sandbox runs after dispatch refused it",
                    controller_version=__version__, policy_version=controller.policy.version, repository_id=task["repository_id"], task_id=task_id,
                    details={"checks_before": [item[:300] for item in checks][:16], "checks_after": [item[:300] for item in updated][:16],
                             "changes": plan_checks.normalisation_notes({item.original: item for item in verdicts})[:16]})
            controller.review_task(task_id, "retry", "Retried automatically after the controller fixed the check", actor="controller")
        elif mode == "replan":
            self._requests_provider().replan(summary["request_id"], "controller", True, task_id, replan_feedback(summary, None), actor="controller", automatic=True)
        return {"task_id": task_id, "mode": mode}
