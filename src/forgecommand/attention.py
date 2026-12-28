"""Everything that waits on a human, as one decision model (Stage 14, D-019).

``forgecommand attention`` lists what needs a person and walks through it item by item; the direct commands
(``task approve|reject|retry|cancel``, ``acknowledge-failures``, ``publication publish``) reach the same guided handling, and
the Stage 16 dashboard reuses these items and choices.

Authority.  Items are built read-only from durable controller state (SELECTs over a read-only connection).  Worker and model
output is never a decision fact: the worker's own summary and the reviewer's own words are carried as labelled *evidence*;
files, line counts, checks, risk and the diff come from controller records and the controller's own Git evidence.  A choice
maps to an existing intent type (or the guided publication flow); this module decides nothing by itself.  Every decision is
submitted with the precondition digest captured when its item was shown, and the controller re-verifies it.  No answer is
ever assumed: end of input, an unknown key, or an empty answer to a yes/no question decides nothing.

Words name a step by its name (``task_names.in_sentence``, ECO-D-224); commands, targets, subjects and ``task_id`` keep the id.

Pure of the command line: the command line hands in the terminal seams (``Seams``) and the one write door (``Decider``).
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from . import time_words
from .approval_advice import card_advice
from . import operator_commands as oc
from . import operator_state as ops
from . import stopped_work
from . import task_names, task_refusals, work_where
from .errors import ConductorError
from .evidence import bounded_redacted

APPROVAL, REWORK_DECISION, FAILED_RUNTIME, PUBLICATION = "APPROVAL", "REWORK_DECISION", "FAILED_RUNTIME", "PUBLICATION"
EMERGENCY_STOP, QUALIFICATION, CONFIGURATION_BLOCKED, OTHER = "EMERGENCY_STOP", "QUALIFICATION", "CONFIGURATION_BLOCKED", "OTHER"
TOKEN_EXPIRY = "TOKEN_EXPIRY"
FINALIZE_RESULT = "FINALIZE_RESULT"   # PX-1i-2: a changed result stopped at RESULT_PENDING until the controller records it as a candidate commit (the controller finalizes LOW/MEDIUM itself)
WORK_PLAN = "WORK_PLAN"
REQUEST_CHOICE = "REQUEST_CHOICE"
ASSESSMENT = "ASSESSMENT"   # FC-27.2 (D-077): a security-assessment step that ended without a result holds a task out of integration (the policy profile's gate is on)
CHANGE_SET = "CHANGE_SET"   # Stage 17b.3b: one decision for the changes of a set of work across a group's repositories
FOLDER_COPY_UNCONFIRMED = "FOLDER_COPY_UNCONFIRMED"   # RC-F2b: a copy of a shared folder that may still be on a machine the controller cannot reach (contract item 8)
KINDS = (APPROVAL, REWORK_DECISION, FAILED_RUNTIME, PUBLICATION, EMERGENCY_STOP, QUALIFICATION, TOKEN_EXPIRY, WORK_PLAN, REQUEST_CHOICE, ASSESSMENT, CHANGE_SET, FINALIZE_RESULT, CONFIGURATION_BLOCKED,
         FOLDER_COPY_UNCONFIRMED, OTHER)
# Most urgent first: a stop that blocks everything, then decisions only a person can make, then the rest.
URGENCY = {EMERGENCY_STOP: 10, APPROVAL: 20, CHANGE_SET: 20, PUBLICATION: 30, WORK_PLAN: 35, REQUEST_CHOICE: 36, ASSESSMENT: 38, FINALIZE_RESULT: 39, REWORK_DECISION: 40, FAILED_RUNTIME: 50, CONFIGURATION_BLOCKED: 60, FOLDER_COPY_UNCONFIRMED: 65, QUALIFICATION: 70, TOKEN_EXPIRY: 75, OTHER: 80}

MAX_ITEMS_PER_KIND = 50
MAX_FILES_SHOWN = 20
MAX_REASONS = 5
MAX_STALE_REPRESENTATIONS = 3
DIFF_PREVIEW_LINES = 200
DEFAULT_REASONS = {
    "approve": "Approved after reviewing the summary", "reject": "Rejected after reviewing the summary",
    "retry": "Retried after review", "acknowledge": "Failure reviewed; the preserved result was handled",
    "clear": "Emergency stop cleared after checking the cause", "publish": "Published manually; confirmed at the terminal",
    "waive": "Set aside after reviewing why the assessment ended without a result",
    "approve_with_direction": "Approved after reviewing the summary, with a direction for the rest of the work",
}
_REVIEW_APPROVAL_STATES = ("HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED")
_ACTION_STATES = {ops.NEEDS_OPERATOR_ACTION, ops.BLOCKED, ops.FAILED}


# ---- the decision model --------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Choice:
    """One thing the operator can do with an item: a key, what it does in words, and the existing path it maps to."""

    key: str
    label: str
    effect: str
    intent: str | None = None          # the existing intent type this submits (None for a guided flow)
    action: str | None = None          # "publish" for the guided publication flow
    target: str | None = None
    command: str = ""                  # the equivalent direct command, shown exactly
    human_only: bool = False
    params: Mapping[str, Any] = field(default_factory=dict)
    needs_reason: bool = False
    default_reason: str = ""
    confirm: str | None = None         # a y/N question asked before this choice is submitted
    precondition_digest: str | None = None
    needs_directions: bool = False     # Stage 16g: the person types directions (plain text) that travel with the intent
    with_direction: bool = False       # FC-33.2: "Approve with direction": the approval, then the same words as a direction to the request's remaining steps (or a queued instruction); offered only to a person who may approve AND steer
    suggested_direction: str = ""      # RC-RETRY-197: words the directions box starts with (the server's suggestion for this cause)

    def to_object(self) -> dict[str, Any]:
        out = {"key": self.key, "label": self.label, "effect": self.effect, "intent": self.intent, "action": self.action,
               "target": self.target, "params": dict(self.params), "command": self.command, "human_only": self.human_only,
               "needs_reason": self.needs_reason, "default_reason": self.default_reason, "confirm": self.confirm,
               "precondition_digest": self.precondition_digest}
        if self.needs_directions:
            out["needs_directions"] = True
        if self.with_direction:
            out["with_direction"] = True
        if self.suggested_direction:
            out["suggested_direction"] = self.suggested_direction
        return out


@dataclass(frozen=True)
class AttentionItem:
    kind: str
    subject: str                       # task / attempt / runner / intent id the item is about
    title: str
    state: str                         # the operator-state word (NEEDS_OPERATOR_ACTION, BLOCKED, FAILED, DEGRADED)
    facts: tuple[tuple[str, str], ...] = ()
    evidence: tuple[tuple[str, str], ...] = ()
    choices: tuple[Choice, ...] = ()
    command: str = ""                  # the exact command that handles it
    summary: Mapping[str, Any] | None = None
    precondition_digest: str | None = None
    urgency: int = 0
    details: Mapping[str, Any] | None = None   # Stage 16g: for stopped work, the cause, what was tried and the bounded timeline ("Show details")
    task: str | None = None            # the task the item is about (``task_id`` in the object): who may read the item is decided from it, never from the words (ECO-D-224)
    step_name: str | None = None       # the name the item's words use for that task; None when there is no row for it
    guide: str | None = None           # the Docs page section a page links under "What this means"; set only for a ready task that no model server can take
    tasks: tuple[str, ...] = ()        # ECO-D-315 G1: the tasks an item every reader gets is about (the running steps of the blocked-configuration notice), so a page can link them; set only for a reader of everything
    interrupted: bool = False          # a request the controller recorded as interrupted: the page knows it by this marker, not by the words

    def choice(self, key: str) -> Choice | None:
        return next((choice for choice in self.choices if choice.key == key), None)

    def to_object(self) -> dict[str, Any]:
        return {"kind": self.kind, "subject": self.subject, "title": self.title, "state": self.state, "urgency": self.urgency,
                "facts": [{"label": a, "value": b} for a, b in self.facts], "evidence": [{"label": a, "value": b} for a, b in self.evidence],
                "choices": [choice.to_object() for choice in self.choices], "command": self.command,
                "precondition_digest": self.precondition_digest, "summary": None if self.summary is None else dict(self.summary),
                **({} if self.task is None else {"task_id": self.task}),
                **({} if self.details is None else {"details": dict(self.details)}),
                **({} if self.guide is None else {"guide": self.guide}),
                **({"tasks": list(self.tasks)} if self.tasks else {}),
                **({"interrupted": True} if self.interrupted else {})}


def goal_text(value: Any, limit: int = 400) -> str:
    """The goal as one bounded, redacted line.  A goal that is too long is cut at a word and ends in an ellipsis, never in the middle of a word."""
    shown = _text(value, limit)
    mark = "[truncated]"
    if not shown.endswith(mark):
        return shown
    kept = shown[:-len(mark)]
    return (kept.rsplit(" ", 1)[0] if " " in kept else kept).rstrip() + "…"


def _text(value: Any, limit: int = 300) -> str:
    """One line of untrusted text for the approval view: bounded, redacted, whitespace collapsed, hidden characters shown as ``<U+XXXX>``."""
    from .render import visible_marks
    return visible_marks(" ".join(str(bounded_redacted(str(value if value is not None else ""), maximum_string=limit)).split()))


def _json(text: Any) -> dict[str, Any]:
    try:
        value = json.loads(text) if isinstance(text, str) and text else None
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _row(connection: Any, sql: str, params: tuple = ()) -> Any:
    return connection.execute(sql, params).fetchone()


def _short(sha: Any) -> str:
    return str(sha)[:12] if sha else "none"


# ---- the controller-derived approval summary ------------------------------------------------------------------------------
def _approving_words(rollout_mode: str, folder: str | None = None, last_attempt: bool = False) -> tuple[str, str]:
    """``folder`` is None for any step that is not a person's own folder's; otherwise the folder's path (empty when it could not be read), and one more sentence says what approving does not do there."""
    if rollout_mode == "SHADOW":
        approving = ("Approving records your decision only. ForgeCommand is in SHADOW mode, so nothing is integrated, pushed or published; "
                     "publishing stays a manual step you run yourself.")
    else:
        approving = ("Approving lets the controller integrate this change as a local commit for manual publication; "
                     "nothing is pushed or published, and publishing stays a manual step you run yourself.")
    if folder is not None:
        where = f"the folder {folder}" if folder else "the folder"
        if rollout_mode == "SHADOW":
            approving += f" Approving writes nothing to {where}. Writing the result there is a separate step you choose afterward, and a copy of each file it changes is kept first."
        else:
            approving += f" Approving writes nothing to {where}, and writing there is available only in SHADOW mode."
    rejecting = ("Rejecting sends the step back with your direction. It does not cancel anything. The step goes back for rework: a new attempt is queued with your direction. "
                 "Nothing is merged or pushed, and the candidate and its evidence are kept.")
    if last_attempt:
        rejecting = (f"Rejecting sends the step back with your direction. {LAST_ATTEMPT_REJECT_WARNING} "
                     "Nothing is merged or pushed, and the candidate and its evidence are kept.")
    return approving, rejecting


LAST_ATTEMPT_REJECT_WARNING = ("This is the last attempt, so no new attempt will start and the step waits for you. "
                               "To carry on, cancel the step and describe the work again, or approve the change instead.")


def _folder_path(connection: Any, repository_id: str) -> str | None:
    """None for a step that is not a person's own folder's; else the folder's path as recorded, or "" when it cannot be read (the approval is never hidden)."""
    from .folder_import import is_folder_repository
    if not is_folder_repository(repository_id):
        return None
    try:
        row = connection.execute("SELECT path FROM folder_bindings WHERE repository_id=?", (repository_id,)).fetchone()
        return _text(row[0], 400) if row is not None and row[0] else ""
    except Exception:  # noqa: BLE001 - a missing path never hides the approval
        return ""


def _approving_with_direction_words(summary: Mapping[str, Any]) -> str:
    """The effect of "Approve with direction" (FC-33.2): the approval exactly as Approve does it, then the person's words as a direction."""
    return (f"{summary['approving']} Your words then go, in the same action, to the rest of this request's work as a direction (it picks the direction up at its next checkpoint); "
            "if nothing is left to run, they are queued as the project's next instruction. If the direction cannot be sent, the approval still stands and you are told why.")


def _built_on_words(connection: Any, task_id: str) -> str | None:
    """D-042: the note for a step that was started from earlier steps' approved (or reviewed) change - what the review shows and what else its branch holds."""
    from . import dependency_state
    from .request_flow import built_on_words
    try:
        return built_on_words(dependency_state.built_on(connection, task_id))
    except Exception:  # noqa: BLE001 - a missing note never hides the approval
        return None


_RISK_NAMES = {"LOW": "Low", "MEDIUM": "Medium", "HIGH": "High", "CRITICAL": "Critical"}
MAX_RISK_PATHS = 10


def risk_facts(declared: str, files_all: list[str], verified: bool) -> dict[str, Any]:
    """The risk the person chose, the risk the review pipeline works with, and which files raised it (never lowered).

    The rule is the pipeline's own (``_derived_risk``: the higher of the declared risk and the risk of the changed files)."""
    from .policy import RISK_ORDER, classify_risk
    from .review_pipeline import ReviewPipelineMixin
    effective = declared
    raised_by: list[str] = []
    if verified and declared in RISK_ORDER:
        effective = ReviewPipelineMixin._derived_risk(declared, files_all)  # noqa: SLF001 -- the pipeline's own rule, so the page and the pipeline agree
        if effective != declared:
            raised_by = [name for name in files_all if RISK_ORDER[classify_risk([name], "")] > RISK_ORDER[declared]][:MAX_RISK_PATHS]
    words = None
    if effective != declared:
        chosen, now = _RISK_NAMES.get(declared, declared), _RISK_NAMES.get(effective, effective)
        named = ", ".join(_text(name, 200) for name in raised_by)
        because = f" because of the files it changed: {named}" if named else " because of the files it changed"
        rule = ("High and Critical work is never reviewed automatically, so a person must review this step." if RISK_ORDER[effective] >= RISK_ORDER["HIGH"]
                else "A reviewer model can check Medium work when the review rules allow it. Otherwise it waits for a person.")
        words = f"You chose {chosen} risk. The controller raised this step to {now}{because}. {rule}"
    return {"declared_risk": declared, "effective_risk": effective, "risk_raised_by": raised_by, "risk_words": words}


def approval_summary(connection: Any, settings: Any, task_id: str, *, registry: Any = None, git: Any = None) -> dict[str, Any]:
    """What a person needs to decide one task, from controller records only.

    Files, checks and the candidate come from the controller's own verification evidence; line counts and the diff come from
    the controller's Git over those recorded commits.  The worker's own summary and the reviewer's words are included only
    under labels that say they are claims.
    """
    task = _row(connection, "SELECT task_id,repository_id,state,objective,risk_class,current_attempt,attempt_limit,display_name FROM tasks WHERE task_id=?", (task_id,))
    if task is None:
        raise ConductorError(f"task {task_id!r} is not known to this controller; nothing was shown")
    attempt = _row(connection, "SELECT attempt_id,attempt_number,base_sha,result_commit_sha,result_packet_json,verification_json FROM attempts "
                   "WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (task_id,))
    notes: list[str] = []
    verification = _json(attempt["verification_json"]) if attempt is not None else {}
    verified = verification.get("status") == "VERIFIED" and isinstance(verification.get("candidate_sha"), str)
    candidate = verification.get("candidate_sha") if verified else None
    base = attempt["base_sha"] if attempt is not None else None
    files_all = [str(name) for name in (verification.get("changed_files") or []) if isinstance(name, str)] if verified else []
    checks = [{"command": _text(check.get("command"), 200), "passed": bool(check.get("passed"))}
              for check in (verification.get("checks") or []) if isinstance(check, dict)][:MAX_FILES_SHOWN] if verified else []
    if not verified:
        notes.append("The controller has not recorded a verified candidate for this task, so no files, checks or diff can be shown.")
    skipped = _row(connection, "SELECT impact FROM documentation_jobs WHERE attempt_id=? AND status='SKIPPED'", (attempt["attempt_id"],)) if attempt is not None else None
    if skipped is not None:   # P8-01: the documentation step was skipped because nothing here can run it
        notes.append(f"Documentation may need updating: this change touches {_text(skipped['impact'], 40)} files and no documentation worker can run on this installation, so the task continued without a documentation step.")
    worktree = _row(connection, "SELECT branch_name,worktree_path FROM worktrees WHERE attempt_id=?", (attempt["attempt_id"],)) if attempt is not None else None
    checkout = None
    counts: dict[str, tuple[int | None, int | None]] = {}
    counts_available = False
    if verified and registry is not None:
        try:
            checkout = str(registry.get(str(task["repository_id"])).local_checkout)
        except Exception:  # noqa: BLE001 - an unknown repository only removes the Git-derived facts
            notes.append("The repository is not registered here, so line counts and the diff are unavailable.")
    if verified and checkout is not None and git is not None and base and candidate:
        try:
            counts = git.numstat(checkout, str(base), str(candidate))
            counts_available = True
        except Exception:  # noqa: BLE001
            notes.append("The controller could not count the changed lines safely; the file list is still from its verification record.")
    files = [{"path": _text(name, 200), "added": counts.get(name, (None, None))[0], "removed": counts.get(name, (None, None))[1]}
             for name in files_all[:MAX_FILES_SHOWN]]
    added = sum(value[0] or 0 for value in counts.values()) if counts_available else None
    removed = sum(value[1] or 0 for value in counts.values()) if counts_available else None
    review = _row(connection, "SELECT decision,failure_class,mode,independence_basis,reviewer_served_model_id,findings_json,human_gated,created_at "
                  "FROM review_decisions WHERE attempt_id=?", (attempt["attempt_id"],)) if attempt is not None else None
    review_object = None
    if review is not None:
        try:
            findings = [_text(item) for item in (json.loads(review["findings_json"]) or [])][:MAX_REASONS]
        except (TypeError, ValueError):
            findings = []
        review_object = {"decision": str(review["decision"]), "failure_class": review["failure_class"], "mode": review["mode"],
                         "independence": review["independence_basis"], "reviewer_model": _text(review["reviewer_served_model_id"], 120) or None,
                         "reasons": findings, "recorded_at": review["created_at"]}
    claim = _json(attempt["result_packet_json"]).get("summary") if attempt is not None else None
    # Stage 18b (D-045): where the step ran, and the lower trust level of a pod that had no user namespace - said on the approval view, the review card and everywhere the step is shown
    # (a pod that has not reported yet, or whose report was refused, has no measured isolation: the configuration its Job was made from says what it was meant to run as)
    ran = _row(connection, "SELECT j.machine_id,COALESCE(j.isolation,(SELECT json_extract(c.config_json,'$.isolation') FROM pod_job_tokens t JOIN cluster_configs c ON c.cluster_id=t.cluster_id "
                           "AND c.version=t.config_version WHERE t.job_id=j.job_id)) isolation,i.kind FROM worker_jobs j JOIN machine_identities i ON i.machine_id=j.machine_id WHERE j.attempt_id=?",
               (attempt["attempt_id"],)) if attempt is not None else None
    execution = None if ran is None else {"machine_id": str(ran["machine_id"]), "cluster": ran["kind"] == "KUBERNETES", "isolation": ran["isolation"],
                                          "lower_trust": ran["isolation"] == "pod-only", "words": "lower trust: no user namespace" if ran["isolation"] == "pod-only" else None}
    if execution is not None and execution["lower_trust"]:
        notes.append("This step ran in a Kubernetes pod without a user namespace of its own, so its agent ran without the worker's sandbox (lower trust: no user namespace). Read the change with extra care.")
    approving, rejecting = _approving_words(str(getattr(settings, "rollout_mode", "SHADOW")), _folder_path(connection, str(task["repository_id"])),
                                         last_attempt=ops.attempts_spent_of(task) is True)
    return {
        "task_id": str(task["task_id"]), "step_name": task_names.shown(task["display_name"], task["objective"]), "state": str(task["state"]), "goal": goal_text(task["objective"]), "repository_id": str(task["repository_id"]),
        "branch": None if worktree is None else _text(worktree["branch_name"], 200), "risk": str(task["risk_class"]),
        **risk_facts(str(task["risk_class"]), files_all, verified),
        "attempt": None if attempt is None else int(attempt["attempt_number"]), "attempts_allowed": int(task["attempt_limit"]),
        "base_sha": base, "candidate_sha": candidate, "verified": verified,
        "files": files, "files_total": len(files_all), "files_truncated": len(files_all) > MAX_FILES_SHOWN,
        "lines_available": counts_available, "lines_added": added, "lines_removed": removed,
        "checks": checks, "checks_total": len(verification.get("checks") or []) if verified else 0,
        "review": review_object,
        "advice": card_advice(connection, str(task["task_id"]), None if attempt is None else str(attempt["attempt_id"]), base, candidate, str(task["risk_class"])),
        "worker_claim": None if not claim else _text(claim, 300), "execution": execution,
        "worker_claim_full": None if not claim else _text(claim, 4000), "worker_claim_length": None if not claim else len(str(claim)),
        "built_on_words": _built_on_words(connection, str(task["task_id"])),
        "rollout_mode": str(getattr(settings, "rollout_mode", "SHADOW")),
        "approving": approving, "rejecting": rejecting,
        "candidate_worktree": None if worktree is None else _text(worktree["worktree_path"], 300),
        "diff": {"checkout": checkout, "base_sha": base, "candidate_sha": candidate} if verified and checkout is not None and base else None,
        "notes": notes,
    }


def full_diff(git: Any, summary: Mapping[str, Any]) -> tuple[str, str]:
    """(diff text, pointer) from the controller's own Git over the recorded base and verified candidate commits."""
    ref = summary.get("diff")
    if not isinstance(ref, Mapping) or not ref.get("checkout"):
        raise ConductorError("The controller has no verified candidate for this task, so there is no diff to show. Nothing was changed.")
    pointer = f"{oc.git_in_checkout(ref['checkout'])} diff {shlex.quote(str(ref['base_sha']) + '..' + str(ref['candidate_sha']))}"   # (quoted; no host path in an API answer)
    try:
        data = git.review_diff_bytes(ref["checkout"], str(ref["base_sha"]), str(ref["candidate_sha"]))
    except ConductorError as exc:
        raise ConductorError(f"{exc}. To read the whole diff yourself, run: {pointer}") from exc
    return data.decode("utf-8", errors="replace"), pointer


def _approval_item(summary: Mapping[str, Any]) -> AttentionItem:
    task_id = str(summary["task_id"])
    name = summary.get("step_name")
    lines = ""
    if summary.get("lines_available"):
        lines = f" (+{summary['lines_added']} -{summary['lines_removed']})"
    review = summary.get("review")
    words = {"PASS": "passed", "REWORK": "asked for rework", "ESCALATE": "could not decide and left it to you"}
    verdict = f"independent review {words.get(review['decision'], str(review['decision']).lower())}" if review else "no independent review recorded"
    facts = (("Task", name or task_id), ("Goal", str(summary["goal"])), ("Repository", str(summary["repository_id"])), ("Risk", str(summary["risk"]).lower()),
             ("Files changed", f"{summary['files_total']}{lines}"), ("Reviewer", verdict))
    evidence = []
    if summary.get("worker_claim"):
        evidence.append(("Worker's own summary (the worker's claim, not verified)", str(summary["worker_claim"])))
    if review and review.get("reasons"):
        evidence.append(("Reviewer's reasons (the reviewer's words)", " | ".join(review["reasons"])))
    if summary.get("built_on_words"):
        evidence.insert(0, ("Builds on earlier steps", str(summary["built_on_words"])))
    if summary.get("candidate_worktree"):
        evidence.append(("Candidate worktree", str(summary["candidate_worktree"])))
    approve_command = f"forgecommand task approve {task_id}"
    choices = (
        Choice("a", "Approve", str(summary["approving"]), intent="task.approve", target=task_id, human_only=True, needs_reason=True,
               default_reason=DEFAULT_REASONS["approve"], command=f"{approve_command} {oc.reason_argument('approve')}"),
        Choice("w", "Approve with direction", _approving_with_direction_words(summary), intent="task.approve", target=task_id, human_only=True, needs_directions=True, with_direction=True,
               params={"reason": DEFAULT_REASONS["approve_with_direction"]}, command=f"{approve_command} {oc.reason_argument('approve')} --directions \"What the rest of the work should do\""),
        Choice("r", "Reject with direction", str(summary["rejecting"]), intent="task.reject", target=task_id, needs_reason=True,
               default_reason=DEFAULT_REASONS["reject"], command=f"forgecommand task reject {task_id} {oc.reason_argument('reject')}"),
        _cancel_choice(task_id, name),
    )
    return AttentionItem(APPROVAL, task_id, f"{task_names.in_sentence(task_id, name, start=True)} is waiting for your decision: approve or reject the change", ops.NEEDS_OPERATOR_ACTION,
                         facts, tuple(evidence), choices, approve_command, summary=summary, urgency=URGENCY[APPROVAL], task=task_id, step_name=name)


def _cancel_choice(task_id: str, name: str | None = None) -> Choice:
    return Choice("c", "Cancel the task", "Cancels the task. Its worktree and any result already produced are kept; nothing is deleted.",
                  intent="task.cancel", target=task_id, needs_reason=True, default_reason="",      # (FC-31.2: a person types why; there is no default to accept with Enter)
                  command=f"forgecommand task cancel {task_id} {oc.reason_argument('cancel')}",
                  confirm=f"Cancel {task_names.in_sentence(task_id, name)}? Its worktree and results are kept. [y/N]")


# ---- collecting items -----------------------------------------------------------------------------------------------------
def _approval_recorded(connection: Any, task_id: str) -> bool:
    """True when a person already approved this task since it last entered a human-decision state (the rule is shared with `status`)."""
    return ops.approval_recorded(connection, task_id)


def _emergency_items(connection: Any) -> list[AttentionItem]:
    row = _row(connection, "SELECT value FROM controller_metadata WHERE key='emergency_stop'")
    if row is None or row[0] != "true":
        return []
    why = _row(connection, "SELECT occurred_at,actor,reason FROM audit_events WHERE event_type='KILL_SWITCH_CHANGED' "
               "AND json_extract(details_json,'$.switch')='emergency_stop' AND json_extract(details_json,'$.enabled')=1 ORDER BY audit_id DESC LIMIT 1")
    facts = [("State", "The emergency stop is on, so no new work is dispatched.")]
    evidence: list[tuple[str, str]] = []
    if why is not None:
        facts.append(("Set", f"{time_words.words(why['occurred_at'], exact=True)} by {_text(why['actor'], 80)}"))
        evidence.append(("Reason recorded when it was set", _text(why["reason"])))
    else:
        facts.append(("Set", "No record of who set it or why was found."))
    command = f"forgecommand clear-emergency-stop {oc.reason_argument('clear')}"
    choice = Choice("x", "Clear the emergency stop", "Lets the controller dispatch new work again. It does not restart anything that was stopped.",
                    intent="controller.clear_emergency_stop", target="controller", human_only=True, needs_reason=True,
                    default_reason=DEFAULT_REASONS["clear"], command=command)
    return [AttentionItem(EMERGENCY_STOP, "emergency_stop", "The emergency stop is on", ops.BLOCKED, tuple(facts), tuple(evidence), (choice,), command, urgency=URGENCY[EMERGENCY_STOP])]


def _failed_runtime_items(connection: Any) -> list[AttentionItem]:
    from .runtime_failures import list_unacknowledged
    items = []
    for failure in list_unacknowledged(connection, limit=MAX_ITEMS_PER_KIND):
        runner, task = str(failure["runner_id"]), str(failure["task_id"])
        command = f"forgecommand acknowledge-failures --runner-id {runner} {oc.reason_argument('acknowledge')}"
        choice = Choice("k", "Acknowledge the failure", "Marks this failure as seen so it stops counting. The runtime record and its preserved result are not changed.",
                        intent="runtime.acknowledge_failure", target=runner, needs_reason=True, default_reason=DEFAULT_REASONS["acknowledge"], command=command)
        name = task_names.of_task(connection, task)
        items.append(AttentionItem(
            FAILED_RUNTIME, runner, f"A worker runtime for {task_names.in_sentence(task, name)} failed and has not been acknowledged", ops.NEEDS_OPERATOR_ACTION,
            (("Runtime", runner), ("Task", name or task), ("Attempt", str(failure["attempt_id"])), ("Failed", str(failure["completed_at"] or "time not recorded")),
             ("Its result", "Preserved. Nothing was deleted.")), (), (choice,), command, urgency=URGENCY[FAILED_RUNTIME], task=task, step_name=name))
    return items


def choices_from_specs(specs: list[Mapping[str, Any]], name: str | None = None) -> tuple[Choice, ...]:
    """The actions ``stopped_work`` says can help, as attention choices on the existing intents (and their direct commands).  ``name`` is the step's name, for the words of the cancel question."""
    out: list[Choice] = []
    for spec in specs:
        task_id = str(spec["target"])
        if spec["intent"] == "task.retry":
            out.append(Choice("t", "Retry", str(spec["effect"]), intent="task.retry", target=task_id, needs_reason=True, default_reason=DEFAULT_REASONS["retry"],
                              command=f"forgecommand task retry {task_id} {oc.reason_argument('retry')}"))
        elif spec["intent"] == "task.retry_with_directions":
            more = bool(spec.get("extra_round"))
            out.append(Choice(str(spec.get("key") or "d"), str(spec.get("label") or "Retry with directions"), str(spec["effect"]), intent="task.retry_with_directions", target=task_id, human_only=True, needs_directions=True,
                              params={"extra_round": True} if more else {}, suggested_direction=str(spec.get("suggested_direction") or ""),
                              command=f'forgecommand task retry-with-directions {task_id} --directions "Use the existing helper instead of adding a new one"' + (" --another-round" if more else "")
                              + " (example directions: replace them with your own)"))
        elif spec["intent"] == "task.cancel":
            out.append(_cancel_choice(task_id, name))
    return tuple(out)


def stopped_facts(summary: Mapping[str, Any]) -> list[tuple[str, str]]:
    """What happened, why it matters, what the controller already tried and what will help, as plain labelled facts."""
    return [("What happened", str(summary["what"])), ("Why it matters", str(summary["why"])),
            ("What the controller already tried", " ".join(summary["tried"])), ("What will help", " ".join(summary["help"]))]


def stopped_details(summary: Mapping[str, Any]) -> dict[str, Any]:
    """The collapsed "Show details" block: bounded, plain, no secrets, no worker transcript."""
    shown = {"cause": summary["cause"], "cause_label": summary["cause_label"], **summary["details"]}
    rows = summary.get("attempt_rows")
    if rows:      # RC-RETRY-197: each attempt side by side, as describe gives them (already bounded and redacted)
        shown["attempt_rows"] = [dict(row) for row in rows]
    if (summary.get("retry") or {}).get("repeated_cause") is True:
        shown["repeated_cause"] = True
    return shown


def _rework_items(connection: Any, show_branch: bool = False) -> list[AttentionItem]:
    rows = connection.execute(
        "SELECT t.task_id,t.state,t.objective,t.display_name,t.current_attempt,t.attempt_limit,"
        "(SELECT rd.status FROM retry_decisions rd WHERE rd.task_id=t.task_id ORDER BY rd.created_at DESC,rd.rowid DESC,rd.decision_id DESC LIMIT 1) latest,"
        "(SELECT rd.failure_class FROM retry_decisions rd WHERE rd.task_id=t.task_id ORDER BY rd.created_at DESC,rd.rowid DESC,rd.decision_id DESC LIMIT 1) failure_class,"
        "(SELECT rd.reason FROM retry_decisions rd WHERE rd.task_id=t.task_id ORDER BY rd.created_at DESC,rd.rowid DESC,rd.decision_id DESC LIMIT 1) note "
        "FROM tasks t WHERE t.state IN ('STALLED','REWORK') "
        "ORDER BY t.updated_at,t.task_id").fetchall()
    items = []
    for row in rows:
        task_id = str(row["task_id"])
        if row["state"] == "REWORK" and row["latest"] != "WAITING_APPROVAL" and stopped_work.stranded_rework(connection, task_id) is None:
            continue      # (REWORK with a retry decision waiting, or a rework the controller is about to queue: something is already moving it)
        if len(items) >= MAX_ITEMS_PER_KIND:
            break
        summary = stopped_work.describe(connection, task_id)
        name = task_names.shown(row["display_name"], row["objective"])
        facts = [("Task", name), ("Goal", _text(row["objective"], 300))]
        if summary is None:  # cannot happen for these states; fail closed with the old plain wording rather than hide the task
            facts += [("What happened", "The work stopped making progress and the controller will not decide what happens next.")]
            choices: tuple[Choice, ...] = (_cancel_choice(task_id, name),)
            details = None
        else:
            facts += stopped_facts(summary)
            choices = choices_from_specs(stopped_work.choice_specs(summary), name)
            details = stopped_details(summary)
        facts.append(("Attempts used", stopped_work.attempts_words(row["current_attempt"], row["attempt_limit"],
                                                                   stopped_work.stranded_rework(connection, task_id) if row["state"] == "REWORK" else None)))
        facts += work_where.card_facts(connection, task_id, show_branch)      # RC-WORK-WHERE: where the newest work is kept
        evidence = [("The controller's note", _text(row['note']))] if row["failure_class"] else []
        cancel_command = f"forgecommand task cancel {task_id} {oc.reason_argument('cancel')}"
        if row["state"] == "REWORK" and stopped_work.stranded_rework(connection, task_id) is not None:
            # FUN-14: a stranded rework (a check failed and the attempts are spent) prints the same next step as `task show`: directions, never the plain retry.
            command = next((choice.command for choice in choices if choice.key == "d"), cancel_command)
        else:
            command = choices[0].command if choices else cancel_command
        step = task_names.in_sentence(task_id, name, start=True)
        title = (f"{step} stopped and needs a decision" if summary is None or summary["cause"] != stopped_work.PLAN_DEFECT
                 else f"{step} cannot run as planned and needs a decision")
        items.append(AttentionItem(REWORK_DECISION, task_id, title, ops.NEEDS_OPERATOR_ACTION, tuple(facts), tuple(evidence), choices, command,
                                   urgency=URGENCY[REWORK_DECISION], details=details, task=task_id, step_name=name))
    return items


def _assessment_items(connection: Any) -> list[AttentionItem]:
    """A task that waits for integration because a security-assessment step ended without a result (only where the policy profile's gate is on): the first such step, with Retry and Set aside.  Read-only, from
    the stored records alone; the same rule as the integration hold, so what is listed is exactly what is held."""
    from . import assessment_runs
    from .operator_state import _ConnectionReader
    reader = _ConnectionReader(connection)
    items: list[AttentionItem] = []
    rows = connection.execute("SELECT DISTINCT t.task_id,t.objective,t.display_name,t.repository_id FROM tasks t JOIN task_assessment_steps s ON s.task_id=t.task_id WHERE t.state='READY_FOR_INTEGRATION' "
                              "ORDER BY t.updated_at,t.task_id LIMIT ?", (MAX_ITEMS_PER_KIND,)).fetchall()
    for row in rows:
        task_id = str(row["task_id"])
        gate = assessment_runs.gate_on(reader.query, str(row["repository_id"]))
        if not gate.enabled:
            continue
        failed = [view for view in assessment_runs.task_steps(reader, task_id, gate) if view["state"] == "error"]
        if not failed:
            continue
        view = failed[0]
        number = int(view["position"]) + 1
        what = f"{view['connection']}/{view['profile']} against {view['target']}"
        name = task_names.shown(row["display_name"], row["objective"])
        facts = (("Task", name), ("Goal", _text(row["objective"], 300)), ("Assessment step", f"{number} of {len(assessment_runs.steps_of(reader, task_id))}: {what}"),
                 ("What happened", f"It ended without a result: {assessment_runs._words_of(view['outcome'])}"),
                 ("Why it matters", "The policy for this project holds the change until its security assessment finishes, so the change is not integrated. Nothing was rejected or lost."))
        retry_command = f"forgecommand assessments retry {task_id} {number}"
        waive_command = f'forgecommand assessments waive {task_id} {number} --reason "Reviewed the error; this change does not touch what the scan covers" (example reason: replace it with your own)'
        choices = (
            Choice("r", "Try the step again", "Starts the step again with a new request to the assessment service (it is recorded). The change waits for the new result.", intent="assessments.retry", target=task_id,
                   human_only=True, params={"position": number}, command=retry_command),
            Choice("w", "Set the step aside", "Records your reason and stops holding the change for this step. The change still goes on to integration and to your approval as usual; the missing assessment stays on record.",
                   intent="assessments.waive", target=task_id, human_only=True, needs_reason=True, default_reason=DEFAULT_REASONS["waive"], params={"position": number}, command=waive_command),
            _cancel_choice(task_id, name))
        items.append(AttentionItem(ASSESSMENT, task_id, f"{task_names.in_sentence(task_id, name, start=True)} is waiting for a security assessment that ended without a result", ops.NEEDS_OPERATOR_ACTION,
                                   facts, (), choices, retry_command, urgency=URGENCY[ASSESSMENT], task=task_id, step_name=name))
    return items


def _finalize_items(connection: Any) -> list[AttentionItem]:
    """PX-1i-2: a task whose changed result waits for the controller's explicit candidate commit.  Eligibility is the controller's own check (ResultsMixin._awaits_controller_candidate_finalization), never a copy;
    a task the controller finalizes itself, or one already finalized, does not match.  Read-only.  The button opens the controller's preview; the controller judges the proof and the files again."""
    from .results import ResultsMixin
    rows = connection.execute(
        "SELECT t.task_id,t.objective,t.display_name,t.risk_class,a.base_sha,a.result_commit_sha,a.result_packet_json FROM tasks t JOIN attempts a ON a.task_id=t.task_id AND a.attempt_number=t.current_attempt "
        "WHERE t.state='RESULT_PENDING' ORDER BY t.updated_at,t.task_id LIMIT ?", (MAX_ITEMS_PER_KIND * 4,)).fetchall()
    items: list[AttentionItem] = []
    for row in rows:
        if len(items) >= MAX_ITEMS_PER_KIND:
            break
        if not ResultsMixin._awaits_controller_candidate_finalization(row):
            continue
        task_id = str(row["task_id"])
        risk = str(row["risk_class"])
        command = f"forgecommand task finalize-candidate {task_id}"
        name = task_names.shown(row["display_name"], row["objective"])
        facts = (("Task", name), ("Goal", _text(row["objective"], 300)), ("Risk", risk.lower()),
                 ("Where it stands", "The worker finished and reported changed files. The controller has not yet recorded them as a commit, so checks and review have not started."),
                 ("What finalizing does", "It records the files the worker changed as one commit so checks and review can run. Finalizing is not approval: review and your approval still decide whether the change is kept."))
        choice = Choice("f", "Finalize this result", "Records the files the worker changed as one commit so checks and review can run. It is not approval: review still decides. You will see the file list first"
                        + (" and confirm with your password or code." if risk not in {"LOW", "MEDIUM"} else "."),
                        intent="task.finalize_candidate", target=task_id, human_only=True, command=command)
        items.append(AttentionItem(FINALIZE_RESULT, task_id, f"{task_names.in_sentence(task_id, name, start=True)} finished its work and is waiting for you to finalize the result", ops.NEEDS_OPERATOR_ACTION,
                                   facts, (), (choice, _cancel_choice(task_id, name)), command, urgency=URGENCY[FINALIZE_RESULT], task=task_id, step_name=name))
    return items


def _publication_head(connection: Any, publication_id: str) -> tuple[str, list[str]]:
    """The newest receipt state and the chain of publication ids, following predecessors from the intent's root record."""
    chain, current, state = [publication_id], publication_id, "PENDING"
    for _ in range(50):
        row = _row(connection, "SELECT receipt_state FROM manual_publication_records WHERE publication_id=?", (current,))
        if row is not None:
            state = str(row["receipt_state"])
        child = _row(connection, "SELECT publication_id FROM manual_publication_records WHERE predecessor_publication_id=?", (current,))
        if child is None:
            break
        current = str(child["publication_id"])
        chain.append(current)
    return state, chain


def _publication_items(connection: Any, now: datetime) -> tuple[list[AttentionItem], set[str]]:
    rows = connection.execute(
        "SELECT intent_id,publication_id,task_id,repository_id,expected_remote,expected_ref,integration_sha,expires_at FROM environment_publication_intents "
        "ORDER BY sequence_id DESC LIMIT ?", (MAX_ITEMS_PER_KIND,)).fetchall()
    items, tasks = [], set()
    for row in rows:
        state, chain = _publication_head(connection, str(row["publication_id"]))
        if state == "VERIFIED":
            continue
        intent = str(row["intent_id"])
        tasks.add(str(row["task_id"]))
        try:
            expired = now > datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00"))
        except ValueError:
            expired = True
        words = {"PENDING": "Complete locally; not published yet. Publishing is a manual step.",
                 "RECORDED": "You attested that it was published, but the controller has not verified it yet.",
                 "UNKNOWN": "The controller could not verify the publication.",
                 "DIVERGED": "The remote shows a different commit than the one approved."}.get(state, f"Receipt state {state.lower()}.")
        task = str(row["task_id"])
        name = task_names.of_task(connection, task)
        facts = [("Publication", intent), ("Task", name or task), ("Repository", str(row["repository_id"])),
                 ("Remote and branch", f"{row['expected_remote']} {row['expected_ref']}"), ("Commit", _short(row["integration_sha"])),
                 ("Where it stands", words)]
        if expired:
            facts.append(("Commands", "The publication commands have expired; they cannot be shown until the publication is planned again."))
        command = f"forgecommand publication publish {intent}"
        choices: tuple[Choice, ...] = ()
        if state in {"PENDING", "RECORDED", "UNKNOWN"} and not expired:
            label = "Publish" if state == "PENDING" else "Verify the publication"
            effect = ("Shows the exact git commands for you to run (ForgeCommand never pushes), then records and verifies your confirmation."
                      if state == "PENDING" else "Asks the controller to check the remote again. Nothing is pushed.")
            choices = (Choice("p", label, effect, action="publish", target=intent, command=command),)
        items.append(AttentionItem(PUBLICATION, intent, f"Publication {intent} is waiting for you", ops.FAILED if state == "DIVERGED" else ops.NEEDS_OPERATOR_ACTION,
                                   tuple(facts), (), choices, command if choices else f"forgecommand publication status {intent}", urgency=URGENCY[PUBLICATION], task=task, step_name=name))
    return items, tasks


def _expiry_words(value: Any) -> str:
    """A plan's expiry with its date, time and zone (:mod:`time_words`); text that is not a time is shown as it is."""
    return time_words.words(value or "unknown", exact=True)


def _work_plan_items(plans: list[Mapping[str, Any]]) -> list[AttentionItem]:
    """Plans a person described and the controller prepared but nobody has confirmed yet (D-022); they expire after 30 minutes."""
    items = []
    for plan in plans[:MAX_ITEMS_PER_KIND]:
        plan_id, view = str(plan["plan_id"]), plan.get("view") or {}
        facts = [("Plan", plan_id), ("Asked for", _text(plan.get("request"), 300)), ("Repository", ", ".join(str(r) for r in view.get("repositories") or []) or "unknown"),
                 ("Risk", str(plan.get("risk", "")).lower()), ("Tasks", str(view.get("task_count", "unknown"))),
                 ("Expires", f"{_expiry_words(plan.get('expires_at'))} (plans last {view.get('expires_in_minutes', 30)} minutes)")]
        evidence = [("What confirming does", _text(view.get("dispatch"), 500))] if view.get("dispatch") else []
        command = "forgecommand attention"
        confirm = Choice("y", "Confirm the plan", str(view.get("dispatch") or "Starts the plan's first tasks."), intent="work.confirm", target=plan_id,
                         human_only=True, params={"plan_digest": plan.get("plan_digest")}, command=command)
        discard = Choice("d", "Discard the plan", "Throws the plan away. Nothing was started and nothing is deleted from your repositories.",
                         intent="work.discard", target=plan_id, human_only=True, command=command,
                         confirm=f"Discard plan {plan_id}? [y/N]")
        items.append(AttentionItem(WORK_PLAN, plan_id, f"Plan {plan_id} is waiting for you to confirm it", ops.NEEDS_OPERATOR_ACTION,
                                   tuple(facts), tuple(evidence), (confirm, discard), command, summary={"plan": dict(plan)}, urgency=URGENCY[WORK_PLAN]))
    return items


def _request_choice_items(requests: list[Mapping[str, Any]]) -> list[AttentionItem]:
    """HO-WEB-09: a request the controller could not sort waits for a person to choose whether it is a question or work.  The choice is made on the request itself (the conversation
    of its project, or Your requests on New project), so the item names it and says where, and has its own button for answering it as a question (planning it as work needs a repository or a new project name, which only the conversation asks for)."""
    items = []
    for request in requests[:MAX_ITEMS_PER_KIND]:
        request_id = str(request["request_id"])
        facts = [("Request", request_id), ("Asked for", _text(request.get("text"), 300))]
        if request.get("repository_id"):
            facts.append(("Repository", str(request["repository_id"])))
        command = "Open the Work page and choose how to handle it: answer it as a question or plan it as work."
        answer = Choice("q", "Answer as a question", "The model answers in words. A question never creates tasks and never touches your files.", intent="request.switch_kind", target=request_id,
                        human_only=True, params={"kind": "QUESTION"}, command=command)
        items.append(AttentionItem(REQUEST_CHOICE, request_id, f"Request {request_id} waits for you to choose: a question or work", ops.NEEDS_OPERATOR_ACTION,
                                   tuple(facts), (), (answer,), command, urgency=URGENCY[REQUEST_CHOICE]))
    return items


def _change_set_items(connection: Any, set_ids: list[str], settings: Any, registry: Any = None) -> list[AttentionItem]:
    """One item for each set of work across a group that waits for the person: approve or reject every repository's change together (Stage 17b.3b, D-041).

    A set that is ready offers both decisions; a set with a stopped step offers the rejection only (the stopped step has its own item for retrying, planning again or cancelling)."""
    from . import change_sets
    out: list[AttentionItem] = []
    for set_id in set_ids[:MAX_ITEMS_PER_KIND]:
        try:
            view = change_sets.derive(connection, set_id, registered=None if registry is None else registry.repositories)
        except ConductorError:
            continue
        if view["state"] not in {change_sets.READY, change_sets.BLOCKED}:
            continue
        mode = str(getattr(settings, "rollout_mode", "SHADOW"))
        waiting = [step for step in view["steps"] if step["task_id"] in view["waiting"]]
        repositories = sorted({step["repository_id"] for step in view["steps"]})
        facts = (("Set", set_id), ("Group", view["group_id"]), ("Repositories", ", ".join(repositories)),
                 ("Steps", f"{len(waiting)} of {len(view['steps'])} waiting for your decision"), ("State", view["state_words"]))
        evidence = [("What this means", change_sets.words_for(view, mode))]
        for step in waiting[:12]:
            evidence.append((f"{step['repository_id']}", task_names.in_sentence(step["task_id"], task_names.shown(step["title"], ""), start=True)))
        approve = Choice("a", "Approve the whole set", ("Approving records your approval of every step together. ForgeCommand is in SHADOW mode, so nothing is merged: you take each branch yourself."
                                                        if mode == "SHADOW" else "Approving hands every step to the controller together; if any repository's policy forbids it, nothing is approved."),
                         intent="changeset.approve", target=set_id, human_only=True, params={"set_digest": view["set_digest"]},
                         command=f"forgecommand changeset approve {set_id}")
        reject = Choice("r", "Reject the whole set", "Sends every step that changed files back for another attempt with your directions; steps that finished with no change stay.",
                        intent="changeset.reject", target=set_id, human_only=True, params={"set_digest": view["set_digest"]}, needs_directions=True,
                        command=f"forgecommand changeset reject {set_id} --directions \"What the next attempt should do differently\"")
        approve_directed = Choice("w", "Approve the whole set with direction", approve.effect + " Your words then go, in the same action, to the rest of this request's work as a direction "
                                  "(or are queued as the project's next instruction when nothing is left to run); if they cannot be sent, the approval still stands and you are told why.",
                                  intent="changeset.approve", target=set_id, human_only=True, params={"set_digest": view["set_digest"]}, needs_directions=True, with_direction=True,
                                  command=f"forgecommand changeset approve {set_id} --directions \"What the rest of the work should do\"")
        choices = (approve, approve_directed, reject) if view["state"] == change_sets.READY else (reject,)
        out.append(AttentionItem(CHANGE_SET, set_id, f"Set {set_id} across {view['group_id']} is waiting for your decision: approve or reject {len(repositories)} repositories' changes together",
                                 ops.NEEDS_OPERATOR_ACTION, facts, tuple(evidence), choices, f"forgecommand changeset show {set_id}",
                                 summary={"set": {"set_id": set_id, "group_id": view["group_id"], "state": view["state"], "round": view["round"], "repositories": repositories,
                                                  "steps": [{"task_id": step["task_id"], "repository_id": step["repository_id"], "title": step["title"], "state": step["state"]}
                                                            for step in view["steps"]]}}, urgency=URGENCY[CHANGE_SET]))
    return out


_CONFIGURATION_STEP_LIMIT = 10


def _configuration_item(connection: Any, may_name: Callable[[str], bool] | None = None) -> list[AttentionItem]:
    """The blocked-configuration notice.  Every signed-in reader sees it whatever work it may read, so a running step is named only where ``may_name`` allows it (None: a reader of everything)."""
    row = _row(connection, "SELECT value FROM controller_metadata WHERE key='dispatch_configuration_reload_blocked'")
    if row is None or row[0] != "true":
        return []
    why = _row(connection, "SELECT occurred_at,reason,details_json FROM audit_events WHERE event_type='DISPATCH_CONFIGURATION_RELOAD_BLOCKED' ORDER BY audit_id DESC LIMIT 1")
    details = _json(why["details_json"]) if why is not None else {}
    evidence = [("Reason recorded", f"{time_words.words(why['occurred_at'], exact=True)}: {_text(why['reason'])}")] if why is not None else []
    changed = details.get("fields")
    if isinstance(changed, list) and changed:
        evidence.append(("Settings changed (names only)", _text(", ".join(str(name) for name in changed[:20]))))
    task_ids = [r[0] for r in connection.execute(
        "SELECT DISTINCT task_id FROM leases WHERE state IN ('ACTIVE','SUSPENDED') ORDER BY task_id").fetchall()]
    title = "A configuration change is blocked"
    choices: tuple[Choice, ...] = ()
    command = "forgecommand status"
    linked: tuple[str, ...] = ()
    if details.get("restart_required") or not task_ids:
        facts = [("State", "The saved settings change where the controller keeps its data, so they cannot be applied while the controller runs. New work will not be scheduled until the ForgeCommand controller service is restarted."),
                 ("What to do", "Restart the ForgeCommand service. Work already running is not affected.")]
    else:
        count = len(task_ids)
        title = f"Saved settings wait for {count} running step{'s' if count != 1 else ''} to finish"
        shown = task_ids[:_CONFIGURATION_STEP_LIMIT]
        # ECO-D-315 G1: a step the reader may not read is counted, never named: not its title, not its id, no cancel command for it.
        readable = [task_id for task_id in shown if may_name is None or may_name(task_id)]
        names = {task_id: task_names.of_task(connection, task_id) for task_id in readable}
        parts = [f"{task_names.in_sentence(task_id, names[task_id], start=at == 0) if names.get(task_id) else task_id}: forgecommand task cancel {task_id}" for at, task_id in enumerate(readable)]
        hidden = len(shown) - len(readable)
        if hidden:
            many = "one" if hidden == 1 else str(hidden)
            words = f"{many} {'other ' if parts else ''}running step{'s' if hidden != 1 else ''} in work you cannot read"
            parts.append(f"and {words}" if parts else words[:1].upper() + words[1:])
        steps = "; ".join(parts)
        if count > len(shown):
            steps += f"; and {count - len(shown)} more"
        facts = [("State", "Your saved settings do not take effect while work is running, so new work is paused. It starts again by itself when the running steps finish. Work already running is not affected."),
                 ("Your choice", "Wait for the running steps to finish, or cancel them." if readable else
                  "Wait for the running steps to finish. A person who can read that work can cancel it."),
                 ("Running steps", steps)]
        if count == 1 and readable:
            choices = (_cancel_choice(task_ids[0], names.get(task_ids[0])),)
        linked = tuple(shown) if may_name is None else ()      # (the link field goes to a reader of everything only; a restricted reader's answer never carries it)
    return [AttentionItem(CONFIGURATION_BLOCKED, "dispatch_configuration", title, ops.BLOCKED, tuple(facts), tuple(evidence), choices,
                          command, urgency=URGENCY[CONFIGURATION_BLOCKED], tasks=linked)]


def model_watch_items(connection: Any) -> list[AttentionItem]:
    """FC-43c2a: one item per endpoint the watch holds, and one per source the watch could not read (with how many endpoints share it).  Names and counts only.

    FC-43g3: also one item per machine's hold (``<endpoint>@<machine>``) set by the watch or by an end check; its release needs that machine's next report to match."""
    out: list[AttentionItem] = []
    for row in connection.execute("SELECT endpoint_id,reason_code,set_at FROM endpoint_holds WHERE released_at IS NULL AND (source='watch' OR (source='end_check' AND instr(endpoint_id,'@')>0)) "
                                  "ORDER BY endpoint_id").fetchall():
        endpoint_id = str(row[0])
        if "@" in endpoint_id:
            endpoint, _separator, machine = endpoint_id.partition("@")
            out.append(AttentionItem(CONFIGURATION_BLOCKED, f"model_watch_hold:{endpoint_id}", f"The model on machine {machine} (endpoint {endpoint}) is no longer the qualified one", ops.BLOCKED,
                                     (("State", f"Machine {machine} no longer shows the model the active Fleet qualified for endpoint {endpoint}; new work for that machine's endpoint is held, other machines and the local "
                                                "server are not affected, and any work already running continues. If the change was intended, run the machine's endpoint test again first. "
                                                "The hold is released once the machine's next report, about a minute away, shows the qualified model."),
                                      ("Held since", _text(row[2]))), (), (), f"forgecommand fleet release-hold {endpoint_id}", urgency=URGENCY[CONFIGURATION_BLOCKED]))
            continue
        out.append(AttentionItem(CONFIGURATION_BLOCKED, f"model_watch_hold:{endpoint_id}", f"The model on endpoint {endpoint_id} is no longer the qualified one", ops.BLOCKED,
                                 (("State", f"The model server of endpoint {endpoint_id} no longer matches the active Fleet; new work for it is held, and any work already running continues."),
                                  ("Held since", _text(row[2]))), (), (), f"forgecommand fleet release-hold {endpoint_id}", urgency=URGENCY[CONFIGURATION_BLOCKED]))
    found = _row(connection, "SELECT value FROM controller_metadata WHERE key='model_watch_unreadable'")
    unreadable = _json(found[0]) if found is not None else {}
    for source in sorted(unreadable):
        entry = unreadable[source] if isinstance(unreadable[source], dict) else {}
        count = entry.get("endpoints") if isinstance(entry.get("endpoints"), int) else 0
        out.append(AttentionItem(CONFIGURATION_BLOCKED, f"model_watch_unreadable:{source}", f"The model server's {_text(source, 80)} cannot be read", ops.DEGRADED,
                                 (("State", f"While work runs, the {_text(source, 80)} of {count} endpoint{'s' if count != 1 else ''} could not be read, so it cannot be confirmed that the qualified model is still served. "
                                            "Nothing is held and running work continues."), ("Since", _text(entry.get("since")))), (), (), "forgecommand model observe", urgency=URGENCY[CONFIGURATION_BLOCKED]))
    return out


def _requalify_parts(connection: Any, settings: Any, now: datetime) -> tuple[tuple[tuple[str, str], ...], tuple[Choice, ...]]:
    """The facts and the buttons of the qualification notice on the dashboard (D-029): Requalify and activate when one button can fix it, the
    job's progress and its Cancel while it runs, the results' Activate and Not now while they wait, and otherwise why there is no button."""
    from . import fleet_requalify as fr
    assessment = fr.assess(connection, settings, now=now)
    job = fr.read_active_job(connection)
    if job is not None:
        view = fr.view(job, now=now) or {}
        facts: list[tuple[str, str]] = [("Requalification", f"{view['state_words']}. {view['message']}".strip()),
                                        ("Progress", "Watch each model and cancel on the Status page.")]
        choices: list[Choice] = []
        if job["state"] == fr.READY_TO_ACTIVATE and job["plan_digest"] and not (job["plan_bundle"] or {}).get("needs_workstation"):
            for model in view["ready"]["models"] if view.get("ready") else []:
                qualification = model.get("qualification") or {}
                facts.append((f"Passed: {model['endpoint_id']}", f"roles {', '.join(qualification.get('roles', []))}; valid until {time_words.words(qualification.get('expires_at', 'unknown'), exact=True)}"))
            choices.append(Choice("activate", f"Activate Fleet {job['fleet_id']} now", "Activates the new qualification for the Fleet you just saw pass. "
                                  "Until you decide, new work runs on the current Fleet.", intent="fleet.activate_requalified", target=job["job_id"], human_only=True,
                                  command=oc.requalify_fleet_command(), params={"plan_digest": job["plan_digest"]}))
        if job["state"] in (*fr.RUNNING_STATES, fr.READY_TO_ACTIVATE) and job["cancel_requested_at"] is None:
            choices.append(Choice("not_now" if job["state"] == fr.READY_TO_ACTIVATE else "cancel", "Not now" if job["state"] == fr.READY_TO_ACTIVATE else "Cancel requalification",
                                  ("Stops here. " + fr.NOTHING_ACTIVATED + " Running work is never touched, and new work is allowed again as before." if job["cause"] == fr.FIRST_ACTIVATION else
                                   "Stops here. The previous Fleet stays active, running work is never touched, and new work is allowed again as before."),
                                  intent="fleet.requalify_cancel", target=job["job_id"], human_only=True))
        return tuple(facts), tuple(choices)
    latest = fr.read_latest_job(connection)
    last: tuple[tuple[str, str], ...] = ()
    if latest is not None and latest["state"] in (fr.FAILED, fr.CANCELED, fr.INTERRUPTED, fr.DECLINED, fr.NEEDS_PERSON) and latest["finished_at"] \
            and (now - datetime.fromisoformat(str(latest["finished_at"]))).total_seconds() <= fr.VIEW_RECENT_SECONDS:
        last = (("Last requalification", f"{fr.STATE_WORDS[latest['state']]}. {latest['message']}".strip()),)
    notice = tuple(("After activation", line) for line in assessment.get("adapter_notice") or ())
    if assessment["eligible"] and assessment["fleet_id"]:
        names = ", ".join(entry["endpoint_id"] for entry in assessment["endpoints"])
        first = assessment["code"] == fr.FIRST_ACTIVATION
        return ((*last, ("Why one button can fix it", assessment["reason"]),
                 ("What the button does", f"Pauses new work, lets running work finish (it is never stopped), {'qualifies' if first else 'requalifies'} {names} one at a time, then asks you to confirm "
                  "before activating. If anything fails or you cancel, " + (fr.NOTHING_ACTIVATED[0].lower() + fr.NOTHING_ACTIVATED[1:-1] + ", and" if first else "the previous Fleet stays active and") + " new work is allowed again as before."),
                 *notice),
                (Choice("requalify", "Qualify and activate" if first else "Requalify and activate",
                        f"Starts {'qualifying' if first else 'requalifying'} the models of Fleet {assessment['fleet_id']}. Nothing is activated until you confirm the results.",
                        intent="fleet.requalify", target=str(assessment["fleet_id"]), human_only=True,
                        command=oc.requalify_fleet_command()),))
    if assessment["code"] == fr.NOTHING_TO_DO:
        return last, ()   # a recent failed, canceled or interrupted job is still shown (QF-6e3b): nothing to fix does not mean nothing happened
    return ((*last, ("Why there is no button", assessment["reason"]), ("What to do", " ".join(assessment["steps"])), *notice), ())


def _failed_unattended_item(connection: Any, now: datetime) -> list[AttentionItem]:
    """QF-6e3b: the controller's own requalification failed and the qualification notice does not (or no longer) ask for action: a person still has to hear it, for a day (VIEW_RECENT_SECONDS)."""
    from . import fleet_requalify as fr
    try:
        latest = fr.read_latest_job(connection)
        if latest is None or latest["state"] != fr.FAILED or latest["trigger"] != fr.UNATTENDED or not latest["finished_at"] \
                or (now - datetime.fromisoformat(str(latest["finished_at"]))).total_seconds() > fr.VIEW_RECENT_SECONDS:
            return []
        words = f"{fr.STATE_WORDS[latest['state']]}. {latest['message']}".strip()
    except Exception:  # noqa: BLE001 - an unreadable job row must not break the attention list
        return []
    return [AttentionItem(QUALIFICATION, "qualification", "The automatic requalification failed", ops.DEGRADED, (("Last requalification", words),), (), (), oc.requalify_fleet_command(), urgency=URGENCY[QUALIFICATION])]


def _size_words(count: Any) -> str:
    size = int(count or 0)
    for unit, step in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if size >= step:
            value = size / step
            return f"{value:.0f} {unit}" if value >= 10 or value == int(value) else f"{value:.1f} {unit}"
    return f"{size} byte{'' if size == 1 else 's'}"


def folder_copy_wanted(copy: Mapping[str, Any], require_memory: bool) -> bool:
    """Whether a copy of a shared folder needs a person: it is unconfirmed, or it is still out and sits on other storage than a grant that required memory allows."""
    if copy.get("state") == "UNCONFIRMED":
        return True
    return bool(require_memory and copy.get("storage_differs") and copy.get("state") == "SENT")


def _folder_copy_subject(copy: Mapping[str, Any]) -> str:
    return "folder-copy|" + "|".join(str(copy[name]) for name in ("job_id", "machine_id", "grant_id", "manifest_digest"))


def folder_copy_items(connection: Any) -> list[AttentionItem]:
    """RC-F2b (contract items 8 and 10): one item for each copy of a shared folder that may still be on a machine.  It closes on its own when the copy is removed, closed or written off."""
    from . import folder_snapshot
    items: list[AttentionItem] = []
    for copy in folder_snapshot.copies_for(connection):
        if copy["state"] not in ("UNCONFIRMED", "SENT"):
            continue
        grant = _row(connection, "SELECT name,path,require_memory FROM project_path_grants WHERE grant_id=?", (copy["grant_id"],))
        required = bool(grant is not None and grant["require_memory"])
        if not folder_copy_wanted(copy, required):
            continue
        name = str(grant["name"] or os.path.basename(str(grant["path"]).rstrip("/")) if grant is not None else "") or "a shared folder"
        files = int(copy["files"] or 0)
        where = str(copy["storage"] or copy["storage_expected"] or "")
        sentences = [f"A copy of the shared folder {name} ({files} file{'' if files == 1 else 's'}, {_size_words(copy['bytes'])}) may still be on {copy['machine_id']}. "
                     "ForgeCommand can't remove it or confirm it is gone while that machine can't be reached. If the machine is lost, remove its enrollment and write the copy off."]
        if where == "memory":
            sentences.append("The copy is in memory, so it is erased if the machine lost power.")
        elif where == "disk":
            sentences.append("The copy is on disk, so it stays there until the machine deletes it.")
        if copy["storage_differs"] and required:
            sentences.append("This folder needs memory storage, but the machine wrote the copy to disk.")
        items.append(AttentionItem(FOLDER_COPY_UNCONFIRMED, _folder_copy_subject(copy), f"A copy of {name} may still be on {copy['machine_id']}", ops.NEEDS_OPERATOR_ACTION,
                                   (("What", " ".join(sentences)), ("What you can do", "Once you accept that the copy may never be confirmed, write it off with a reason. The record keeps your name and your words.")),
                                   (), (), "", urgency=URGENCY[FOLDER_COPY_UNCONFIRMED]))
    return items


def folder_copy_visible(connection: Any, subject: str, *, principal_id: str, is_admin: bool) -> bool:
    """Who sees a folder-copy item: an administrator, and the person who allowed the shared folder.  A subject that names no known grant is shown to nobody (fail closed)."""
    parts = subject.split("|")
    if len(parts) != 5 or parts[0] != "folder-copy":
        return False
    grant = _row(connection, "SELECT granted_by FROM project_path_grants WHERE grant_id=?", (parts[3],))
    return is_admin or (grant is not None and str(grant["granted_by"]) == principal_id)


def collect(connection: Any, settings: Any, *, registry: Any = None, git: Any = None, now: datetime | None = None,
            operator_items: list[dict[str, Any]] | None = None, detail: bool = True,
            work_plans: list[Mapping[str, Any]] | None = None, dashboard: bool = False, request_choices: list[Mapping[str, Any]] | None = None,
            may_name: Callable[[str], bool] | None = None, show_branch: bool = False) -> list[AttentionItem]:
    """Every item that waits on a human, most urgent first, from a read-only connection.

    ``detail`` False skips the approval summaries (and their Git work); it is what ``status`` uses to count.  ``dashboard`` adds the
    controls that only the signed-in dashboard offers (the Fleet requalification buttons, D-029); the command line shows the command.
    ``may_name`` says whose task names a restricted reader may see in an item every reader gets (D-033); items about one task name it, and the
    caller leaves the whole item out for a reader who may not read that task."""
    moment = now or datetime.now(UTC)
    if operator_items is None:
        operator_items, _ = ops.operator_view(connection, now=moment, settings=settings)
    operator_items = [_for_reader(entry, may_name) for entry in operator_items]      # ECO-D-315 G1: the health and request lines are worded for this reader, as on the Status page
    items: list[AttentionItem] = []
    claimed: set[str] = set()
    items += _emergency_items(connection)
    claimed.add("health:emergency_stop")
    approving = [str(row["task_id"]) for row in connection.execute(
        f"SELECT task_id FROM tasks WHERE state IN ({','.join('?' for _ in _REVIEW_APPROVAL_STATES)}) ORDER BY updated_at,task_id LIMIT ?",
        (*_REVIEW_APPROVAL_STATES, MAX_ITEMS_PER_KIND))]
    sets_waiting: set[str] = set()
    for task_id in approving:
        claimed.add(f"task:{task_id}")  # an approval recorded in SHADOW mode is handled: it must not come back as a generic item either
        if _approval_recorded(connection, task_id):
            continue
        in_set = ops._set_of(connection, task_id)
        if in_set is not None:   # D-041: the steps of a set are decided together, so the person is shown the set once, not each step
            sets_waiting.add(in_set)
            continue
        if detail:
            items.append(_approval_item(approval_summary(connection, settings, task_id, registry=registry, git=git)))
        else:
            name = task_names.of_task(connection, task_id)
            items.append(AttentionItem(APPROVAL, task_id, f"{task_names.in_sentence(task_id, name, start=True)} is waiting for your decision", ops.NEEDS_OPERATOR_ACTION,
                                       urgency=URGENCY[APPROVAL], task=task_id, step_name=name))
    items += _change_set_items(connection, sorted(sets_waiting), settings, registry)
    rework = _rework_items(connection, show_branch)
    claimed.update(f"task:{item.subject}" for item in rework)
    items += rework
    assessments = _assessment_items(connection)
    claimed.update(f"task:{item.subject}" for item in assessments)
    items += assessments
    finalizing = _finalize_items(connection)
    claimed.update(f"task:{item.subject}" for item in finalizing)
    items += finalizing
    failed = _failed_runtime_items(connection)
    claimed.add("health:failed_runtimes")
    items += failed
    publications, publication_tasks = _publication_items(connection, moment)
    claimed.update(f"task:{task}" for task in publication_tasks)
    items += publications
    items += _configuration_item(connection, may_name)
    items += folder_copy_items(connection)
    items += model_watch_items(connection)
    items += _work_plan_items(work_plans or [])
    items += _request_choice_items(request_choices or [])
    for entry in operator_items:
        subject = str(entry.get("subject"))
        if subject == "health:qualification" and ops.qualification_needs_action(entry):
            extra_facts, extra_choices = _requalify_parts(connection, settings, moment) if dashboard else ((), ())
            items.append(AttentionItem(QUALIFICATION, "qualification", "A model qualification needs action", str(entry["state"]),
                                       (("What", str(entry["reason"])), *extra_facts), (), extra_choices, str(entry["next_action"]), urgency=URGENCY[QUALIFICATION]))
            claimed.add(subject)
        elif subject == "health:access_tokens" and entry["state"] != ops.HEALTHY:  # a warning too: it asks for a renewal before access stops
            items.append(AttentionItem(TOKEN_EXPIRY, "access_tokens", "Dashboard or API access tokens need renewing", str(entry["state"]),
                                       (("What", str(entry["reason"])),), (), (), str(entry["next_action"]), urgency=URGENCY[TOKEN_EXPIRY]))
            claimed.add(subject)
    if "health:qualification" not in claimed:
        items += _failed_unattended_item(connection, moment)
    for entry in operator_items:
        subject = str(entry.get("subject"))
        if subject in claimed or entry["state"] not in _ACTION_STATES:
            continue
        items.append(_other_item(connection, entry, subject, show_branch))
    return sorted(items, key=lambda item: (item.urgency, item.subject))


def _for_reader(entry: dict[str, Any], may_name: Callable[[str], bool] | None) -> dict[str, Any]:
    """One raw operator-state entry through ``visibility.operator_item`` for the reader ``may_name`` describes (None: a reader of everything).  An entry about a task the
    reader may not read stays as it is: the item made from it is placed by that task, and the caller leaves the whole item out."""
    from . import visibility
    if may_name is None:
        return visibility.operator_item(entry, visibility.FULL)
    reads = may_name
    reading = visibility.Reading(sees_all=False, admin_view=False, task_ok=lambda task_id, _project: bool(task_id) and reads(str(task_id)))
    subject = str(entry.get("subject") or "")
    if subject.startswith("task:") and not reading.task_ok(subject[len("task:"):], None):
        return entry
    return visibility.operator_item(entry, reading)


_ENDED_TASK_STATES = ("ACCEPTED", "FAILED", "CANCELED", "READY_FOR_MANUAL_PUBLICATION", "CANCEL_REQUESTED")


def _other_item(connection: Any, entry: Mapping[str, Any], subject: str, show_branch: bool = False) -> AttentionItem:
    """A generic operator-state item.  When it is about a task, its facts are shown in words and Cancel is offered as a button (D-023, R5);
    a task the controller refuses forever says so and why.  The command stays as a secondary hint only."""
    facts: list[tuple[str, str]] = []
    evidence: list[tuple[str, str]] = []
    choices: tuple[Choice, ...] = ()
    details: Mapping[str, Any] | None = None
    title = f"{_subject_words(subject)} needs attention"
    ref = str(entry.get("evidence_ref") or subject)
    about: str | None = None
    name: str | None = None
    guide: str | None = None
    if subject.startswith("task:"):
        task_id = subject[len("task:"):]
        task = _row(connection, "SELECT state,objective,display_name,repository_id,current_attempt,attempt_limit FROM tasks WHERE task_id=?", (task_id,))
        if task is not None:
            state = str(task["state"])
            about, name = task_id, task_names.shown(task["display_name"], task["objective"])
            step = task_names.in_sentence(task_id, name, start=True)
            title = f"{step} needs attention"
            stranded = stopped_work.stranded_rework(connection, task_id) if state == "REWORK" else None
            facts += [("Task", name), ("Goal", _text(task["objective"], 300)), ("Repository", str(task["repository_id"])),
                      ("State", "waiting for you" if stranded else state.replace("_", " ").lower()),
                      ("Attempts used", stopped_work.attempts_words(task["current_attempt"], task["attempt_limit"], stranded))]
            facts += work_where.card_facts(connection, task_id, show_branch)      # RC-WORK-WHERE
            if state == "READY":
                _capacity, deferral = ops.latest_refusals(connection, task_id)
                if deferral is not None:
                    reason = str(deferral.get("reason") or "")
                    words = ops.refusal_words(reason)
                    facts = [(label, "ready, but it cannot start" if label == "State" else value) for label, value in facts]      # (the words below say why; "ready" alone would contradict them)
                    facts.append(("What this means", _text(deferral["words"], 900) if deferral.get("words") else words["words"]))      # HO-RUN-12/13: the recorded words name the cure
                    guide = ops.NO_SERVER_GUIDE_LINK if ops.no_server_case(deferral) else None
                    if reason:
                        evidence.append(("The controller's recorded reason", _text(ops.reason_evidence(reason), 300)))      # ECO-D-303 A: the id, as recorded
            summary = stopped_work.describe(connection, task_id)
            if summary is not None:
                facts += stopped_facts(summary)
                choices = choices_from_specs(stopped_work.choice_specs(summary), name)
                details = stopped_details(summary)
                title = f"{step} stopped and needs a decision" if state not in _ENDED_TASK_STATES else f"{step} ended and needs a look"
                if state in _ENDED_TASK_STATES:
                    facts.append(("What you can do", "The task has ended; its result and evidence are preserved." if choices else
                                  "The task has ended and nothing can be restarted from here. Its result and evidence are preserved."))
            elif state not in _ENDED_TASK_STATES:
                choices = (_cancel_choice(task_id, name),)
                title = f"{step} is not moving and needs a decision"
            else:
                facts.append(("What you can do", "The task has ended and nothing can be restarted from here. Its result and evidence are preserved."))
    if ("What this means", _text(entry["reason"], 900)) not in facts:      # not the same words a second time
        facts.append(("What", str(entry["reason"])))
    interrupted = entry.get("interrupted") is True
    if interrupted:      # a request recorded as interrupted: the served title and, only when the reader may read it, the served task (never taken from the words or the subject)
        served_title, served_task = entry.get("title"), entry.get("task")
        if isinstance(served_title, str) and served_title.strip():
            title = _text(served_title, 120)
        about = served_task if isinstance(served_task, str) and served_task else None
    return AttentionItem(OTHER, ref, title, str(entry["state"]), tuple(facts), tuple(evidence), choices, str(entry["next_action"]), urgency=URGENCY[OTHER],
                         details=details, task=about, step_name=name, guide=guide, interrupted=interrupted)


def _subject_words(subject: str) -> str:
    from .render import subject_words
    return subject_words(subject)


def standby(connection: Any) -> dict[str, bool]:
    switches = {row[0]: row[1] == "true" for row in connection.execute(
        "SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain')")}
    return {"paused": switches.get("paused", False), "workers_drain": switches.get("workers_drain", False)}


def count_items(connection: Any, settings: Any, *, operator_items: list[dict[str, Any]] | None = None, now: datetime | None = None) -> int:
    from . import work_plans
    from .request_flow import waiting_choices
    return len(collect(connection, settings, operator_items=operator_items, now=now, detail=False, work_plans=work_plans.read_unconfirmed(settings, now=now), request_choices=waiting_choices(settings)))


def attach_digests(items: list[AttentionItem], service: Any) -> list[AttentionItem]:
    """Capture each choice's precondition digest from the controller now, so the decision is bound to the state being shown."""
    out = []
    for item in items:
        choices = []
        for choice in item.choices:
            digest = None
            if choice.intent is not None and choice.target is not None:
                try:
                    digest = service.precondition(choice.intent, choice.target, dict(choice.params))["precondition_digest"]
                except ConductorError:
                    digest = None  # fail closed: a choice without a digest cannot be submitted
            choices.append(replace(choice, precondition_digest=digest))
        first = next((choice.precondition_digest for choice in choices if choice.precondition_digest), None)
        out.append(replace(item, choices=tuple(choices), precondition_digest=first))
    return out


def list_items(controller: Any, *, service: Any = None, now: datetime | None = None, dashboard: bool = False, may_name: Callable[[str], bool] | None = None,
               show_branch: bool = False) -> list[AttentionItem]:
    """The attention list for one controller (read-only or not), with precondition digests captured at listing time.

    A digest must describe the state the operator is shown.  The list is read, digests are captured, and the list is read again; only
    when both reads agree is it returned, so a digest can never be bound to newer state than the one displayed.  State that keeps
    moving is refused plainly rather than shown."""
    from .intents import IntentService
    service = service or IntentService(controller.db, root=controller.settings.root, controller_provider=lambda: controller)

    from . import work_plans

    def read() -> list[AttentionItem]:
        from .request_flow import waiting_choices
        waiting = work_plans.read_unconfirmed(controller.settings, now=now)
        choices = waiting_choices(controller.settings)
        with controller.db.transaction(immediate=False) as connection:  # read only: never hold the write lock (Git runs inside)
            return collect(connection, controller.settings, registry=controller.registry, git=controller.git, now=now, work_plans=waiting, dashboard=dashboard, request_choices=choices, may_name=may_name,
                           show_branch=show_branch)

    for _ in range(MAX_STALE_REPRESENTATIONS + 1):
        first = read()
        with_digests = attach_digests(first, service)
        if [item.to_object() for item in first] == [item.to_object() for item in read()]:
            return with_digests
    raise ConductorError("The controller state is changing too quickly to show a stable list, so nothing was listed. Run `forgecommand attention` again in a moment.")


def listing(items: list[AttentionItem], controller: Any = None, *, details: bool | None = None) -> dict[str, Any]:
    """The items as objects.  ``details`` False leaves out each stopped task's "Show details" block (the command line's default); True keeps it
    and marks the result so the plain output prints it (``attention --details``); None (the dashboard) keeps it unmarked."""
    objects = [item.to_object() for item in items]
    if details is False:
        for entry in objects:
            entry.pop("details", None)
    result: dict[str, Any] = {"count": len(items), "items": objects}
    if details:
        result["show_details"] = True
    if controller is not None:
        with controller.db.transaction(immediate=False) as connection:  # read only: never hold the write lock (Git runs inside)
            result["standby"] = standby(connection)
    return result


def exit_status(items: list[AttentionItem]) -> int:
    return 1 if any(item.state in {ops.FAILED, ops.BLOCKED} for item in items) else 0


# ---- seams and the write door ---------------------------------------------------------------------------------------------
@dataclass
class Seams:
    """Everything that touches the terminal, so tests and the dashboard can supply their own."""

    interactive: Callable[[], bool]
    ask: Callable[[str], str | None]            # one raw answer line; None or "" is end of input, "\n" is an empty answer
    say: Callable[[str], None]
    pager: Callable[[str, str], None]           # (text, pointer to the file or command that shows all of it)


def _default_say(line: str) -> None:
    """The guided walk's words before a y/N question: terminal control sequences in worker, model or file-name text are removed."""
    from .render import terminal_safe
    print(terminal_safe(line), file=sys.stderr)


def _default_pager(text: str, pointer: str) -> None:
    """The candidate diff in a pager (or its first lines on stderr), with terminal control sequences removed so a diff line cannot hide or recolour others."""
    from .render import terminal_safe
    text = terminal_safe(text)
    command = os.environ.get("PAGER") or "less -R"
    try:
        argv = shlex.split(command)
    except ValueError:
        argv = []
    executable = shutil.which(argv[0]) if argv else None
    if executable is not None and sys.stdout.isatty():
        try:
            subprocess.run([executable, *argv[1:]], input=text.encode("utf-8"), check=False)
            return
        except OSError:
            pass
    lines = text.splitlines()
    print("\n".join(lines[:DIFF_PREVIEW_LINES]), file=sys.stderr)
    if len(lines) > DIFF_PREVIEW_LINES:
        print(f"... {len(lines) - DIFF_PREVIEW_LINES} more lines. To read all of it, run: {pointer}", file=sys.stderr)


def default_seams() -> Seams:
    from . import qualification_run as qrun
    return Seams(interactive=qrun.interactive_terminal, ask=qrun._default_ask, say=_default_say, pager=_default_pager)


@dataclass
class Decider:
    """The one write door: the intent service (for digests) and a submit function with ``_submit_local``'s behavior."""

    service: Any
    submit: Callable[..., Any]       # (intent_type, target, params, *, key=None, precondition=None) -> the controller method's result

    def digest(self, intent_type: str, target: str, params: Mapping[str, Any] | None = None) -> str:
        return str(self.service.precondition(intent_type, target, dict(params or {}))["precondition_digest"])


class Stale(Exception):
    """The state changed between showing an item and deciding it."""


def _stale_error(exc: BaseException) -> bool:
    from .intents import IntentPreconditionFailed
    return isinstance(exc, IntentPreconditionFailed)


STALE_MESSAGE = "This changed while you were looking; showing it again."


def _yes(answer: str | None) -> bool:
    from .qualification_run import _yes as yes
    return yes(answer)


def _eof(answer: str | None) -> bool:
    return answer is None or answer == ""


def ask_reason(seams: Seams, default: str) -> str | None:
    """A reason with a suggested default the operator accepts with Enter; end of input decides nothing."""
    if not default:      # no suggestion to accept (a cancel): the person types their own words
        answer = seams.ask("Reason (type why; an empty answer decides nothing):")
        return None if _eof(answer) or not answer.strip() else answer.strip()
    answer = seams.ask(f"Reason [{default}]:")
    if _eof(answer):
        return None
    return answer.strip() or default


def decide(decider: Decider, item: AttentionItem, choice: Choice, reason: str | None, directions: str | None = None) -> Any:
    """Submit one choice through the existing intent path with the digest captured when the item was shown."""
    if choice.intent is None or choice.target is None:
        raise ConductorError("This choice is not a controller decision; nothing was done.")
    if not choice.precondition_digest:
        raise ConductorError("The controller could not read the current state of this item, so the decision cannot be bound to it. Nothing was done; run `forgecommand attention` again.")
    params = dict(choice.params)
    if choice.needs_reason:
        params["reason"] = reason
    if choice.needs_directions:
        params["directions"] = directions
    try:
        return decider.submit(choice.intent, choice.target, params, key=None, precondition=choice.precondition_digest)
    except ConductorError as exc:
        if _stale_error(exc):
            raise Stale() from exc
        raise


# ---- the guided direct commands -------------------------------------------------------------------------------------------
def _confirm(seams: Seams, question: str) -> bool:
    return _yes(seams.ask(question))


def _show(seams: Seams, lines: list[str]) -> None:
    for line in lines:
        seams.say(line)


def last_attempt_reject_warning(controller: Any, task_id: str) -> str | None:
    """The warning for rejecting a step on its last attempt (no new attempt starts), or ``None`` when attempts remain or the row is unknown."""
    rows = controller.db.query("SELECT current_attempt,attempt_limit FROM tasks WHERE task_id=?", (task_id,))
    return LAST_ATTEMPT_REJECT_WARNING if rows and ops.attempts_spent_of(rows[0]) is True else None


def guided_task_decision(controller: Any, decision: str, task_id: str, decider: Decider, seams: Seams) -> dict[str, Any]:
    """``task approve|reject|retry TASK`` without ``--reason`` on a terminal: show what the controller knows, ask, then decide.

    Declining decides nothing.  A state change while the summary was on screen shows the summary again, never decides blind."""
    from . import render
    for _attempt in range(MAX_STALE_REPRESENTATIONS + 1):
        intent = f"task.{decision}"
        try:  # captured before the summary is read, so it can only ever be older than what is shown (a change then refuses the decision)
            digest = decider.digest(intent, task_id)
        except ConductorError as exc:
            raise ConductorError(f"The controller could not read task {task_id!r} ({exc}). Nothing was decided.") from exc
        with controller.db.transaction(immediate=False) as connection:  # read only: never hold the write lock (Git runs inside)
            if decision in {"approve", "reject"}:
                summary = approval_summary(connection, controller.settings, task_id, registry=controller.registry, git=controller.git)
                item = _approval_item(summary)
            else:
                summary = None
                item = next((i for i in _rework_items(connection) if i.subject == task_id), None)
        if item is None:
            _show(seams, _task_facts(controller, task_id))
        else:
            _show(seams, render.attention_item_lines(item.to_object(), show_choices=False))
        verbs = {"approve": "Approve this change", "reject": "Reject this change and send it back for rework", "retry": "Queue a new attempt for this task"}
        if decision == "reject" and (warning := last_attempt_reject_warning(controller, task_id)) is not None:
            seams.say(warning)
        can_diff = summary is not None and summary.get("diff") is not None
        question = f"{verbs[decision]}? [y/N{', d = show the full diff' if can_diff else ''}]"
        while True:
            answer = seams.ask(question)
            if can_diff and not _eof(answer) and answer.strip().lower() == "d":
                _page_diff(controller, summary, seams)
                continue
            break
        if not _yes(answer):
            return {"task_id": task_id, "decision": decision, "decided": False, "message": "Nothing was decided. The task is unchanged."}
        reason = ask_reason(seams, DEFAULT_REASONS[decision])
        if reason is None:
            return {"task_id": task_id, "decision": decision, "decided": False, "message": "Nothing was decided. The task is unchanged."}
        try:
            return decider.submit(intent, task_id, {"reason": reason}, key=None, precondition=digest)
        except ConductorError as exc:
            if not _stale_error(exc):
                raise
            seams.say(STALE_MESSAGE)
    name = _step_name(controller, task_id)
    step = task_names.in_sentence(task_id if name else repr(task_id), name, start=True)
    raise ConductorError(f"{step} keeps changing while it is shown, so nothing was decided. Run the command again in a moment.")


def _step_name(controller: Any, task_id: str) -> str | None:
    """The step's name for the command line (a reader of everything on this installation), or None when there is no row for it."""
    rows = controller.db.query("SELECT display_name,objective FROM tasks WHERE task_id=?", (task_id,))
    return task_names.shown(rows[0]["display_name"], rows[0]["objective"]) if rows else None


def _task_facts(controller: Any, task_id: str) -> list[str]:
    rows = controller.db.query("SELECT state,objective,display_name,risk_class FROM tasks WHERE task_id=?", (task_id,))
    if not rows:
        raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
    step = task_names.in_sentence(task_id, task_names.shown(rows[0]["display_name"], rows[0]["objective"]), start=True)
    return [f"{step}: {rows[0]['state'].lower().replace('_', ' ')}",f"Goal: {_text(rows[0]['objective'], 300)}", f"Risk: {str(rows[0]['risk_class']).lower()}"]


def _page_diff(controller: Any, summary: Mapping[str, Any] | None, seams: Seams) -> None:
    try:
        text, pointer = full_diff(controller.git, summary or {})
    except ConductorError as exc:
        seams.say(str(exc))
        return
    seams.pager(text, pointer)


def cancel_facts(controller: Any, task_id: str) -> tuple[list[str], str]:
    """What cancelling a task touches, from controller records: (lines in words, state)."""
    rows = controller.db.query("SELECT state,objective,display_name,current_attempt FROM tasks WHERE task_id=?", (task_id,))
    if not rows:
        raise ConductorError(f'There is no task {task_id}. "forgecommand task list" lists the tasks.')
    state = str(rows[0]["state"])
    step = task_names.in_sentence(task_id, task_names.shown(rows[0]["display_name"], rows[0]["objective"]), start=True)
    lines = [f"{step} is {state.lower().replace('_', ' ')}.",f"Goal: {_text(rows[0]['objective'], 300)}"]
    held = controller.db.query(
        "SELECT l.state lease_state,w.worktree_path,a.result_path,a.status attempt_status FROM attempts a LEFT JOIN leases l ON l.attempt_id=a.attempt_id "
        "LEFT JOIN worktrees w ON w.attempt_id=a.attempt_id WHERE a.task_id=? ORDER BY a.attempt_number DESC LIMIT 1", (task_id,))
    if held and held[0]["lease_state"] in {"ACTIVE", "SUSPENDED"}:
        lines.append("A worker holds a lease on it; canceling asks the controller to stop that worker safely and waits for proof that it stopped.")
    elif held:
        lines.append("No worker currently holds it.")
    if held and held[0]["worktree_path"]:
        lines.append(f"Its worktree is kept at {held[0]['worktree_path']}.")
    if held and held[0]["result_path"]:
        lines.append("Any result it produced is preserved; nothing is deleted.")
    lines.append("Canceling never destroys the only recoverable result.")
    return lines, state


def guided_cancel(controller: Any, task_id: str, decider: Decider, seams: Seams) -> dict[str, Any]:
    """``task cancel TASK`` on a terminal: show what the task holds and ask y/N."""
    digest = decider.digest("task.cancel", task_id)  # before the facts are read: it can only be older than what is shown
    lines, state = cancel_facts(controller, task_id)
    _show(seams, lines)
    if not _yes(seams.ask(f"Cancel {task_names.in_sentence(task_id, _step_name(controller, task_id))}? [y/N]")):
        return {"task_id": task_id, "canceled": False, "state": state, "message": "Nothing was canceled. The task is unchanged."}
    reason = ask_reason(seams, "")      # FC-31.2: a person types why a step is canceled; Enter alone decides nothing
    if reason is None:
        return {"task_id": task_id, "canceled": False, "state": state, "message": "Nothing was canceled. The task is unchanged."}
    return decider.submit("task.cancel", task_id, {"reason": reason}, key=None, precondition=digest)


def guided_acknowledge(controller: Any, runner_id: str | None, decider: Decider, seams: Seams) -> dict[str, Any]:
    """``acknowledge-failures`` without ``--reason`` on a terminal: show the failures, ask, accept a default reason."""
    from .runtime_failures import ALL_TARGET, list_unacknowledged
    target = runner_id or ALL_TARGET
    digest = decider.digest("runtime.acknowledge_failure", target)  # before the failures are listed: it can only be older than what is shown
    with controller.db.transaction(immediate=False) as connection:  # read only: never hold the write lock (Git runs inside)
        failures = list_unacknowledged(connection, limit=MAX_ITEMS_PER_KIND)
    if runner_id is not None:
        failures = [item for item in failures if item["runner_id"] == runner_id]
    if not failures:
        return {"acknowledged": [], "count": 0, "message": "No failed runtime is waiting to be acknowledged."}
    _show(seams, [("1 failed worker run has" if len(failures) == 1 else f"{len(failures)} failed worker runs have") + " not been acknowledged. Their results were preserved; acknowledging changes nothing about them."]
          + [f"- {item['runner_id']} ({task_names.in_sentence(item['task_id'], _step_name(controller, str(item['task_id'])))}, failed {time_words.words(item['completed_at'] or 'time not recorded', exact=True)})" for item in failures[:10]])
    if not _yes(seams.ask("Acknowledge them? [y/N]")):
        return {"acknowledged": [], "count": 0, "message": "Nothing was acknowledged."}
    reason = ask_reason(seams, DEFAULT_REASONS["acknowledge"])
    if reason is None:
        return {"acknowledged": [], "count": 0, "message": "Nothing was acknowledged."}
    return decider.submit("runtime.acknowledge_failure", target, {"reason": reason}, key=None, precondition=digest)


# ---- guided publication ---------------------------------------------------------------------------------------------------
def _safe_key(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "-", text)[:100]


def publication_keys(intent_id: str, commit: str, chain_length: int) -> dict[str, str]:
    """Deterministic idempotency keys from the intent id and the shown commit, so repeating the flow replays instead of repeating."""
    base = _safe_key(f"{intent_id}-{str(commit)[:12]}")
    return {"attest": f"guided-attest-{base}", "verify": f"guided-verify-{base}-{chain_length}"}


_VERIFICATION_WORDS = {
    "VERIFIED": "Verified: the controller observed the expected branch at the approved commit. The publication is recorded as done.",
    "DIVERGED": "Not verified: the remote branch shows a different commit than the one approved. Do not treat this as published.",
    "UNKNOWN": "Not verified: the controller could not confirm the remote state (the remote may be unreachable, or the branch may not exist yet).",
    "RECORDED": "Your confirmation is recorded, but it has not been independently verified.",
    "PENDING": "Nothing has been recorded yet.",
}
_VERIFICATION_NEXT = {
    "DIVERGED": "Compare the remote branch with the approved commit, correct the remote yourself if it is wrong, then run `forgecommand publication publish {intent}` again to re-verify.",
    "UNKNOWN": "Check that the remote is reachable and that the push finished, then run `forgecommand publication publish {intent}` again to re-verify.",
    "RECORDED": "Run `forgecommand publication publish {intent}` again to verify it.",
}


def guided_publish(controller: Any, intent_id: str, decider: Decider, seams: Seams) -> dict[str, Any]:
    """``publication publish INTENT``: print the commands, ask whether they were run, then attest and verify in one step.

    ForgeCommand never pushes.  Declining records nothing.  The attestation and verification use idempotency keys derived from
    the intent id and the shown commit, so repeating the flow replays the recorded requests instead of recording twice."""
    attest_digest = decider.digest("publication.attest", intent_id)  # before the status is read: it can only be older than what is shown
    status = controller.environment_publication_status(intent_id)
    receipt = str(status["receipt_state"])
    commit = str(status.get("integration_sha") or "")
    base_result: dict[str, Any] = {"intent_id": intent_id, "receipt_state": receipt, "commit": commit, "published": False}
    if receipt == "VERIFIED":
        return {**base_result, "status": "ALREADY_VERIFIED", "message": _VERIFICATION_WORDS["VERIFIED"]}
    if receipt == "DIVERGED":
        return {**base_result, "status": "DIVERGED", "message": _VERIFICATION_WORDS["DIVERGED"],
                "next": [_VERIFICATION_NEXT["DIVERGED"].format(intent=intent_id)]}
    chain_length = len(status.get("chain_ids") or [1])
    keys = publication_keys(intent_id, commit, chain_length if receipt != "PENDING" else 1)
    rows = controller.db.query("SELECT repository_id FROM environment_publication_intents WHERE intent_id=?", (intent_id,))
    repository = str(rows[0]["repository_id"]) if rows else "unknown"
    lines = [f"Publication {intent_id}", f"Repository: {repository}", f"Branch: {status['expected_remote']} {status['expected_ref']}", f"Commit: {commit}"]
    if receipt == "PENDING":
        commands = controller.environment_publication_commands(intent_id)  # refuses plainly when expired or locally invalidated
        lines += ["", "ForgeCommand will not run these commands. Run them yourself, in another terminal:", "", *str(commands["posix"]).splitlines(), ""]
        _show(seams, lines)
        question = "Have you run them? [y/N]"
    else:
        lines += ["", "You already confirmed this publication; it has not been verified yet. Verifying asks the controller to check the remote. Nothing is pushed.", ""]
        _show(seams, lines)
        question = "Verify it now? [y/N]"
    if not _yes(seams.ask(question)):
        return {**base_result, "status": "NOT_RECORDED", "message": "Nothing was recorded; run this again after publishing.",
                "next": [f"Run `forgecommand publication publish {intent_id}` again after you have published."]}
    reason = DEFAULT_REASONS["publish"]
    result = dict(base_result)
    try:
        if receipt == "PENDING":
            attestation = (f"Operator confirmed at the terminal that the commands shown for publication {intent_id} (commit {commit[:12]}) were run.")
            params = {"attestation": attestation, "reason": reason, "idempotency_key": keys["attest"]}
            result["attestation"] = decider.submit("publication.attest", intent_id, params, key=f"attest:{keys['attest']}"[:128], precondition=attest_digest)
            keys = publication_keys(intent_id, commit, chain_length + 1)  # the chain now ends in the attestation
        vparams = {"reason": reason, "idempotency_key": keys["verify"]}
        verified = decider.submit("publication.verify", intent_id, vparams, key=f"verify:{keys['verify']}"[:128], precondition=decider.digest("publication.verify", intent_id, vparams))
    except ConductorError as exc:
        if _stale_error(exc):
            seams.say(STALE_MESSAGE)
            return {**result, "status": "STALE", "message": "The publication changed while you were looking, so nothing more was recorded. Run this again to see it as it is now.",
                    "next": [f"Run `forgecommand publication publish {intent_id}` again."]}
        raise
    final = str(verified.get("receipt_state", "UNKNOWN")) if isinstance(verified, dict) else "UNKNOWN"
    result.update({"status": final, "receipt_state": final, "verification": verified, "message": _VERIFICATION_WORDS.get(final, f"Receipt state {final.lower()}.")})
    if final in _VERIFICATION_NEXT:
        result["next"] = [_VERIFICATION_NEXT[final].format(intent=intent_id)]
    return result


# ---- the walk-through -----------------------------------------------------------------------------------------------------
def _prompt(item: AttentionItem) -> tuple[str, set[str]]:
    keys = [choice.key for choice in item.choices]
    labels = [f"{choice.key} = {choice.label.lower()}" for choice in item.choices]
    allowed = set(keys)
    if item.kind == APPROVAL and item.summary is not None and item.summary.get("diff"):
        labels.append("d = show the full diff")
        allowed.add("d")
    labels += ["s = skip", "q = quit"]
    allowed |= {"s", "q"}
    return "Choose (" + ", ".join(labels) + "):", allowed


def _run_choice(item: AttentionItem, choice: Choice, *, controller: Any, decider: Decider, seams: Seams) -> dict[str, Any]:
    """Carry out one chosen key.  Returns a decision record; raises ``Stale`` when the item moved on."""
    record = {"subject": item.subject, "kind": item.kind, "choice": choice.label, "decided": False}
    if choice.action == "publish":
        result = guided_publish(controller, choice.target or item.subject, decider, seams)
        return {**record, "decided": result.get("status") not in {"NOT_RECORDED", "STALE"}, "result": result}
    if choice.confirm and not _yes(seams.ask(choice.confirm)):
        return {**record, "message": "Nothing was decided."}
    reason = None
    if choice.needs_reason:
        reason = ask_reason(seams, choice.default_reason)
        if reason is None:
            return {**record, "message": "Nothing was decided."}
    directions = None
    if choice.needs_directions:
        answer = seams.ask("Directions (say in plain words what should be done differently; empty answer cancels):")
        if _eof(answer) or not answer.strip():
            return {**record, "message": "Nothing was decided."}
        directions = answer.strip()
    result = decide(decider, item, choice, reason, directions)
    return {**record, "decided": True, "result": result}


def _read_key(seams: Seams, prompt: str, allowed: set[str]) -> str:
    """One allowed key; end of input is quit, and an unknown key is asked again a few times and then also quits."""
    for _ in range(5):
        raw = seams.ask(prompt)
        if _eof(raw):
            return "q"
        candidate = raw.strip().lower()[:1]
        if candidate in allowed:
            return candidate
        seams.say(f"Please type one of: {', '.join(sorted(allowed))}.")
    return "q"


def _show_task_line(item: AttentionItem, controller: Any) -> list[str]:
    """The "Show this task in full" line for an item about a task (ECO-D-304 B), made by the helper the other terminal views use; it names the task by id only.
    ``--root`` is added when the controller's root is not the one a command without ``--root`` would use."""
    if item.subject.startswith("task:"):
        task_id = item.subject[len("task:"):]
    elif item.task and item.subject == item.task:
        task_id = item.task
    else:
        return []
    line = task_refusals.show_line(task_refusals.mark(ConductorError(""), "state_changed", task_id), _terminal_root(controller))
    return [line] if line else []


def _terminal_root(controller: Any) -> str | None:
    """The controller's root when it is not the one a command without ``--root`` would use, else None; for what a terminal prints, never for stored items or answers."""
    try:
        from . import cli
        current = getattr(getattr(controller, "settings", None), "root", None)
        if current is not None and os.path.realpath(str(current)) != os.path.realpath(str(cli._root(None, must_exist=False))):  # noqa: SLF001 - the cli module's shared root rule, as the other commands use it
            return str(current)
    except (ConductorError, OSError, ValueError):       # (the words are still printed, without a root, when the default cannot be worked out)
        pass
    return None


def walk(list_fn: Callable[[], list[AttentionItem]], controller: Any, decider_factory: Callable[[], Decider], seams: Seams) -> dict[str, Any]:
    """Present each item in urgency order and carry out the operator's key presses.  Skipping or quitting decides nothing.

    The list is read again after every item, so each new item carries a fresh precondition digest; an item that was handled
    is never shown twice in one walk."""
    from . import render
    handled: set[str] = set()
    decisions: list[dict[str, Any]] = []
    refusals: list[dict[str, Any]] = []
    stale_counts: dict[str, int] = {}
    decider: Decider | None = None
    quit_early = False
    shown = 0
    while not quit_early:
        pending = [item for item in list_fn() if item.subject not in handled]
        if not pending:
            break
        item = pending[0]
        shown += 1
        root = _terminal_root(controller)
        _show(seams, ["", *render.attention_item_lines(item.to_object(), number=len(handled) + 1, total=len(handled) + len(pending), root=root), *_show_task_line(item, controller)])
        if not item.choices:
            handled.add(item.subject)  # nothing can be decided inline: shown with its exact command
            seams.say(oc.words_with_root(f"To handle it, run: {item.command}", root))
            continue
        prompt, allowed = _prompt(item)
        key = _read_key(seams, prompt, allowed)
        while key == "d":  # paging the diff decides nothing and does not use the item up
            _page_diff(controller, item.summary, seams)
            key = _read_key(seams, prompt, allowed)
        if key == "q":
            quit_early = True
            break
        if key == "s":
            handled.add(item.subject)
            continue
        choice = item.choice(key)
        if choice is None:
            continue
        decider = decider or decider_factory()
        try:
            record = _run_choice(item, choice, controller=controller, decider=decider, seams=seams)
        except Stale:
            seams.say(STALE_MESSAGE)
            stale_counts[item.subject] = stale_counts.get(item.subject, 0) + 1
            if stale_counts[item.subject] > MAX_STALE_REPRESENTATIONS:
                seams.say("It keeps changing, so it was skipped. Nothing was decided.")
                handled.add(item.subject)
            continue
        except ConductorError as exc:
            seams.say(f"Refused: {exc}")
            refusals.append({"subject": item.subject, "kind": item.kind, "choice": choice.label, "reason": str(exc)[:500]})
            handled.add(item.subject)
            continue
        decisions.append(record)
        handled.add(item.subject)
        about = task_names.in_sentence(item.task, item.step_name) if item.step_name and item.subject in {item.task, f"task:{item.task}"} else item.subject
        seams.say(f"Done: {choice.label.lower()} - {about}." if record["decided"] else (record.get("message") or "Nothing was recorded."))
    remaining = list_fn()
    return {"walked": shown, "decisions": decisions, "refused": refusals, "remaining": len(remaining), "quit": quit_early,
            "items": [item.to_object() for item in remaining]}
