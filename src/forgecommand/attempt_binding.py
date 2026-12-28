"""Commands that name the execution instance they were aimed at (FC-22.3, D-064).

The Agent Map draws one node for each execution instance (an attempt).  A person who clicks Stop, Hold, Steer or Respond on it means *that* attempt.  Between the click and the
controller's answer the work may have moved on: the step finished, failed and was retried, or a new attempt started.  So these four intents take an optional ``attempt_id``:

* ``task.cancel``, ``task.hold`` and ``task.retry_with_directions`` (the task is the target);
* ``request.direction`` (the target is the request; the attempt must belong to one of the request's tasks).

Without ``attempt_id`` nothing changes: the intent behaves exactly as it always did, so the Work page and the command line are not affected.

With it, two things are checked, and the second is the one that counts.  The facts of the intent (the precondition digest) carry the task's current attempt id, so a digest that
was read for one attempt is refused with 412 once another starts.  Then the executor itself resolves the task's current attempt **inside its own transaction** and refuses a mismatch
(``AttemptMoved``, answered as 409) before it changes anything: a command is never carried out against a step it was not aimed at.

The *current* attempt of a task is the row of ``attempts`` whose number is ``tasks.current_attempt``; a task that has none (not started yet) has no current attempt.  This module only reads.
"""
from __future__ import annotations

import re
from typing import Any

from .errors import ConductorError

ATTEMPT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")      # (the form of the attempts table: attempt-<uuid>; kept lenient so a stored id of another form still matches)
# The intents that may carry ``params.attempt_id``.
ATTEMPT_BOUND_INTENTS = frozenset({"task.cancel", "task.hold", "task.retry_with_directions", "request.direction"})


class AttemptMoved(ConductorError):
    """The command was aimed at an attempt that is not the task's current one any more.  Nothing was done."""


def current_attempt_id(connection: Any, task_id: str) -> str | None:
    """The id of the task's current attempt, or None when it has none (or the task is not known)."""
    row = connection.execute(
        "SELECT a.attempt_id FROM tasks t JOIN attempts a ON a.task_id=t.task_id AND a.attempt_number=t.current_attempt WHERE t.task_id=?", (task_id,)).fetchone()
    return None if row is None else str(row[0])


def moved_words(attempt_id: str, current: str | None) -> str:
    where = f"attempt {current}" if current else "no running step"
    return (f"This command was for attempt {attempt_id}, but the task has moved on to {where}. Nothing was done. Look at the task again and decide.")


def check(connection: Any, task_id: str, attempt_id: str | None) -> None:
    """Refuse (``AttemptMoved``) when ``attempt_id`` is given and is not the task's current attempt.  Without one, always passes."""
    if attempt_id is None:
        return
    current = current_attempt_id(connection, task_id)
    if current != attempt_id:
        raise AttemptMoved(moved_words(attempt_id, current))


def task_of_attempt(connection: Any, attempt_id: str) -> str | None:
    row = connection.execute("SELECT task_id FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
    return None if row is None else str(row[0])
