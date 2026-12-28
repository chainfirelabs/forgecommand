"""Usable task ids in refusals (ECO-D-232): which task a refusal shows, what to do about it, and the command that shows the task in full.

A refusal is *marked* with a kind and a task id.  The mark is an attribute beside the refusal, so its words, type and stored records stay as they were.  The web answer reads it for an
administrator only (``field``; the caller judges the reader), and the command line prints ``show_line`` after the error.  Where a refusal shows another step's id, the mark names that step.
"""
from __future__ import annotations

import shlex
import sqlite3
from typing import Any

from .errors import ConductorError

# One line per kind of refusal: what to do.  Each names only actions and commands that exist.
LINES = {
    "state_changed": "Check this task's current state, then send the request again if you still want it.",
    "state_unreadable": "Check this task's details, fix the cause this refusal names, then send the request again.",
    "hold_ended": "No hold is needed: a task that has ended starts no further step.",
    "interrupt_not_running": "Check this task's current state. You can interrupt a task only while a step of it is leased or running.",
    "interrupt_no_attempts": "Let the running step finish, or cancel the task if you want it stopped now.",
    "interrupt_no_worker": "Cancel the task if you want it stopped.",
    "set_member": "Approve or reject the whole set of work that this refusal names. You cannot decide this step on its own.",
    "decision_unavailable": "Check this task's current state. An ended task takes no further decision; otherwise wait for a state this refusal lists, or cancel the task.",
    "state_moved": "Check this task's current state, then decide again if the decision still applies.",
    "earlier_unmerged": "Get every earlier step this refusal names approved and merged first, or reject the step you tried to approve so it is done again on the main branch.",
    "not_ready": "Check this task's current state and what it is waiting for. Only a ready task can be started.",
    "prepared_stale": "Request the start again. If the steps this task depends on are not accepted or approved, the task waits until they are.",
    "dispatch_in_progress": "Another start already holds this task. Check its current state before you ask again.",
    "waits_for_this_machine": "Nothing needs doing: the step starts on this machine once a capability here is free. Check this task's state to see when it starts.",
    "dependency_changed": "Check the steps this task depends on. The task waits until they are accepted or approved.",
    "dependency_not_in_base": "Check the state and recorded change of this earlier step. A step that depends on it starts only from a commit that holds that change.",
    "dependency_not_descendant": "Check the base and change commits recorded for this earlier step. If its change is wrong and still waits for review, reject it so it is done again.",
    "no_capability": "Run forgecommand capabilities to see which models can be used now. If none can ever take this task, cancel it.",
    "no_assessment_step": "List this task's assessment steps with the command this refusal names, then ask again for a step it shows.",
    "worktree_record": "Leave the working copy and branch this refusal names in place, because another record owns them. Check this task's recorded files and ask for help before you start it again.",
    "worktree_leftover": "Look in the working copy this refusal names. Once it holds nothing you need, remove it and its branch with the two Git commands in the refusal, then request the start again.",
}
# The intents whose target is a task id start with one of these.
_TASK_TARGET_INTENTS = ("task.", "folder.", "assessments.")
_MARK = "task_refusal_mark"


class _Marked(str):
    """Refusal words that are returned, not raised, and carry their mark until they are raised."""


class _MarkedAnswer(dict):
    """The answer of a failed request, carrying the mark of the refusal that failed it.  It serializes as the plain answer."""


def mark(subject: Any, kind: str, task_id: str) -> Any:
    """Mark an exception (or ``words``) with the kind of refusal and the task id it shows, and return it."""
    setattr(subject, _MARK, (kind, str(task_id)))
    return subject


def mark_of(subject: Any) -> tuple[str, str] | None:
    """``(kind, task id)`` of a marked exception, words or answer; else ``None``."""
    return getattr(subject, _MARK, None)


def words(text: str, kind: str, task_id: str) -> str:
    return mark(_Marked(text), kind, task_id)


def carry(subject: Any, source: Any) -> Any:
    """``subject`` with the mark of ``source``, when that has one.  A plain answer (a ``dict``) comes back as an equal one that can hold it."""
    found = mark_of(source)
    if found is None:
        return subject
    return mark(_MarkedAnswer(subject) if type(subject) is dict else subject, *found)


def for_target(db: Any, refused: Any, kind: str, intent_type: str, target: str) -> Any:
    """Mark a refusal about an intent's target when that target is a task the controller has; any other refusal comes back unmarked."""
    if not intent_type.startswith(_TASK_TARGET_INTENTS):
        return refused
    try:
        known = bool(db.query("SELECT 1 FROM tasks WHERE task_id=?", (target,)))
    except (ConductorError, OSError, sqlite3.Error):
        known = False      # (the refusal itself is never lost to this look-up)
    return mark(refused, kind, target) if known else refused


def field(subject: Any) -> dict[str, str] | None:
    """The ``task_refusal`` value of a marked refusal.  This checks no authority: only an administrator is given it."""
    found = mark_of(subject)
    return None if found is None else {"task_id": found[1], "what_to_do": LINES[found[0]]}


def show_line(subject: Any, root: str | None) -> str | None:
    """The command-line line after a marked refusal; ``root`` is the ``--root`` the person typed, if any."""
    found = mark_of(subject)
    if found is None:
        return None
    where = f" --root {shlex.quote(root)}" if root else ""
    return f"Show this task in full: forgecommand{where} task show {shlex.quote(found[1])} --json"
