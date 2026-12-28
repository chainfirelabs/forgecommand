from __future__ import annotations

from enum import StrEnum

from .errors import StateTransitionError


class TaskState(StrEnum):
    QUEUED = "QUEUED"
    READY = "READY"
    LEASED = "LEASED"
    RUNNING = "RUNNING"
    RESULT_PENDING = "RESULT_PENDING"
    VERIFYING_CODE = "VERIFYING_CODE"
    CODE_VALID = "CODE_VALID"
    DOC_IMPACT_CHECK = "DOC_IMPACT_CHECK"
    DOCUMENTING = "DOCUMENTING"
    VERIFYING_DOCS = "VERIFYING_DOCS"
    READY_FOR_INTEGRATION = "READY_FOR_INTEGRATION"
    AUTOMATED_REVIEW = "AUTOMATED_REVIEW"
    INTEGRATING = "INTEGRATING"
    ACCEPTED = "ACCEPTED"
    BLOCKED = "BLOCKED"
    BLOCKED_REMOTE_CONNECTIVITY = "BLOCKED_REMOTE_CONNECTIVITY"
    STALLED = "STALLED"
    FAILED = "FAILED"
    REWORK = "REWORK"
    CANCEL_REQUESTED = "CANCEL_REQUESTED"
    CANCELED = "CANCELED"
    REMOTE_DIVERGENCE = "REMOTE_DIVERGENCE"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    HUMAN_APPROVAL_REQUIRED = "HUMAN_APPROVAL_REQUIRED"
    RECONCILE_PENDING = "RECONCILE_PENDING"
    READY_FOR_MANUAL_PUBLICATION = "READY_FOR_MANUAL_PUBLICATION"
    PUBLICATION_REVIEW_REQUIRED = "PUBLICATION_REVIEW_REQUIRED"


TERMINAL_STATES = {TaskState.ACCEPTED, TaskState.FAILED, TaskState.CANCELED, TaskState.READY_FOR_MANUAL_PUBLICATION}

_NORMAL = {
    TaskState.QUEUED: {TaskState.READY},
    TaskState.READY: {TaskState.LEASED, TaskState.QUEUED},   # QUEUED: the controller withdraws a step whose dependencies no longer hold, before anything was claimed
    TaskState.LEASED: {TaskState.RUNNING},
    TaskState.RUNNING: {TaskState.RESULT_PENDING},
    TaskState.RESULT_PENDING: {TaskState.VERIFYING_CODE},
    TaskState.VERIFYING_CODE: {TaskState.CODE_VALID},
    TaskState.CODE_VALID: {TaskState.DOC_IMPACT_CHECK},
    TaskState.DOC_IMPACT_CHECK: {
        TaskState.DOCUMENTING,
        TaskState.READY_FOR_INTEGRATION,
        TaskState.AUTOMATED_REVIEW,
    },
    TaskState.DOCUMENTING: {
        TaskState.VERIFYING_DOCS,
        TaskState.AUTOMATED_REVIEW,       # P8-01 residual: a queued documentation job no runtime can run is skipped and the task continues
        TaskState.READY_FOR_INTEGRATION,
    },
    TaskState.VERIFYING_DOCS: {TaskState.READY_FOR_INTEGRATION},
    TaskState.READY_FOR_INTEGRATION: {TaskState.INTEGRATING, TaskState.AUTOMATED_REVIEW},
    TaskState.AUTOMATED_REVIEW: {TaskState.READY_FOR_INTEGRATION},
    TaskState.INTEGRATING: {
        TaskState.READY_FOR_INTEGRATION,  # P7-04: a controller fault (not the candidate's fault) returns the task for a later pass
        TaskState.ACCEPTED,
        TaskState.HUMAN_APPROVAL_REQUIRED,
        TaskState.PUBLICATION_REVIEW_REQUIRED,
    },
    TaskState.HUMAN_APPROVAL_REQUIRED: {
        TaskState.READY_FOR_INTEGRATION,
        TaskState.READY_FOR_MANUAL_PUBLICATION,
        TaskState.PUBLICATION_REVIEW_REQUIRED,
    },
    TaskState.PUBLICATION_REVIEW_REQUIRED: {TaskState.READY_FOR_INTEGRATION},
}

_FAILURE_TARGETS = {
    TaskState.BLOCKED,
    TaskState.BLOCKED_REMOTE_CONNECTIVITY,
    TaskState.STALLED,
    TaskState.FAILED,
    TaskState.REWORK,
    TaskState.REMOTE_DIVERGENCE,
    TaskState.POLICY_BLOCKED,
    TaskState.HUMAN_APPROVAL_REQUIRED,
}


# Remote contact was lost while work may still be running.  The task waits for
# adapter evidence; it is never READY (no redispatch) and never failed by
# silence.  STALLED requires proof of absence and then follows the normal retry
# path.
_RECONCILE_SOURCES = {TaskState.LEASED, TaskState.RUNNING, TaskState.RESULT_PENDING}
_RECONCILE_TARGETS = {
    TaskState.RUNNING, TaskState.RESULT_PENDING, TaskState.STALLED,
    TaskState.CANCEL_REQUESTED, TaskState.HUMAN_APPROVAL_REQUIRED,
}


def can_transition(source: TaskState | str, target: TaskState | str) -> bool:
    source, target = TaskState(source), TaskState(target)
    if source in TERMINAL_STATES or source == target:
        return False
    if target == TaskState.CANCEL_REQUESTED:
        return source not in TERMINAL_STATES and source != TaskState.CANCEL_REQUESTED
    if source == TaskState.CANCEL_REQUESTED:
        return target == TaskState.CANCELED
    if source == TaskState.RECONCILE_PENDING:
        return target in _RECONCILE_TARGETS
    if target == TaskState.RECONCILE_PENDING:
        return source in _RECONCILE_SOURCES
    if source == TaskState.STALLED and target == TaskState.RESULT_PENDING:
        return True
    if source in {TaskState.BLOCKED, TaskState.BLOCKED_REMOTE_CONNECTIVITY, TaskState.STALLED, TaskState.REWORK}:
        return target in {TaskState.QUEUED, TaskState.READY, TaskState.CANCEL_REQUESTED, TaskState.FAILED, TaskState.HUMAN_APPROVAL_REQUIRED}
    if target in _FAILURE_TARGETS:
        return True
    return target in _NORMAL.get(source, set())


def validate_transition(source: TaskState | str, target: TaskState | str) -> None:
    if not can_transition(source, target):
        raise StateTransitionError(f"illegal task transition: {source} -> {target}")


def legal_operator_actions(state: TaskState | str, rollout_mode: str) -> list[dict[str, object]]:
    """Return presentation-safe actions from the canonical task-state vocabulary.

    This is intentionally descriptive: callers still route an approved action
    through controller methods, which retain the authority to validate it.
    """
    current = TaskState(state)
    if current in TERMINAL_STATES:
        return [{"action": "none", "command": None, "effect": "task is terminal", "requires_human": True}]
    if current == TaskState.HUMAN_APPROVAL_REQUIRED:
        effect = (
            "records an audit decision while preserving the candidate; SHADOW does not merge or publish"
            if rollout_mode == "SHADOW" else "routes the candidate through the controller integration policy"
        )
        return [
            {"action": "human_approve", "command": None, "effect": effect, "requires_human": True},
            {"action": "human_reject", "command": None, "effect": "returns the task to rework", "requires_human": True},
        ]
    if current == TaskState.POLICY_BLOCKED:
        # The state machine has no edge from POLICY_BLOCKED back to QUEUED: a policy refusal is never
        # retried in place (FR-28), so only cancellation is offered.
        return [{"action": "cancel", "command": None, "effect": "preserves partial work and ends the task", "requires_human": True}]
    if current in {TaskState.REWORK, TaskState.BLOCKED, TaskState.STALLED, TaskState.BLOCKED_REMOTE_CONNECTIVITY}:
        return [
            {"action": "retry", "command": None, "effect": "queues a bounded retry through the controller", "requires_human": True},
            {"action": "cancel", "command": None, "effect": "preserves partial work and ends the task", "requires_human": True},
        ]
    if current == TaskState.RECONCILE_PENDING:
        return [
            {"action": "wait", "command": None, "effect": "the controller is waiting to re-establish contact with the machine and will reconcile without redispatching", "requires_human": False},
            {"action": "cancel", "command": None, "effect": "requests a stop and preserves partial work; capacity stays held until the machine proves it stopped", "requires_human": True},
        ]
    return [{"action": "wait", "command": None, "effect": "controller-owned gates are still in progress", "requires_human": False}]
