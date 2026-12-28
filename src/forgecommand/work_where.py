"""Name where a step's agent work is kept (RC-WORK-WHERE item 1).

A step's agent work sits on branches ``agent/<task>/attempt-N`` in the project repository.  The branch of the newest attempt that has a result commit comes from the controller's own records
(the ``attempts`` table), never by running Git.  The thread stores the plain sentence and keeps the branch in ``refs["work_branch"]``; ``for_reader`` puts the name into the sentence for an
administrator and drops the reference for everyone else, because only an administrator reads locations.
"""
from __future__ import annotations

import sqlite3
from typing import Any, Iterable

from .gitops import GitCoordinator

BRANCH_REF = "work_branch"
PLAIN = "The work so far is kept on a branch in the project folder."
_NAMED = "The work so far is on the branch {branch} in the project folder."


def newest_branch(connection: sqlite3.Connection, task_id: str) -> str | None:
    """The branch of the task's newest attempt that has a result commit, or None when no attempt has one."""
    row = connection.execute("SELECT attempt_number FROM attempts WHERE task_id=? AND result_commit_sha IS NOT NULL AND result_commit_sha<>'' ORDER BY attempt_number DESC LIMIT 1",
                             (task_id,)).fetchone()
    return GitCoordinator.branch_name(str(task_id), int(row[0])) if row else None


def sentence(branch: str | None, may_see: bool) -> str:
    """The sentence for a reader; empty when there is no branch."""
    if not branch:
        return ""
    return _NAMED.format(branch=branch) if may_see else PLAIN


def card_facts(connection: sqlite3.Connection, task_id: str, may_see: bool) -> list[tuple[str, str]]:
    """The ("Work so far", sentence) fact for a card, or nothing."""
    text = sentence(newest_branch(connection, task_id), may_see)
    return [("Work so far", text)] if text else []


def for_reader(messages: Iterable[dict[str, Any]], may_see: bool) -> list[dict[str, Any]]:
    """Messages as one reader may see them: the plain sentence names the branch for an administrator; the reference is dropped for everyone else."""
    shown: list[dict[str, Any]] = []
    for message in messages:
        refs = message.get("refs")
        branch = refs.get(BRANCH_REF) if isinstance(refs, dict) else None
        if branch is None:
            shown.append(message)
            continue
        changed = dict(message)
        body = str(message.get("body", ""))
        if may_see and isinstance(branch, str) and body.endswith(PLAIN):
            changed["body"] = body[:-len(PLAIN)] + _NAMED.format(branch=branch)
        changed["refs"] = {key: value for key, value in refs.items() if key != BRANCH_REF}
        shown.append(changed)
    return shown
