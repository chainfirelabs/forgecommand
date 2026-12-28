"""The name a task is shown by (FC-33.2, schema 78): ``tasks.display_name``.

A task's name is its plan step's title, or the first line of its objective when there is no title, cut to ``MAX_BASE`` characters and made unique within one work project the moment the task is
created: "Title", "Title (2)", "Title (3)", in creation order.  Names may repeat across work projects; a task that belongs to no work project keeps its plain name.

The raw task id stays the identity everywhere (it is what every intent, link and audit row names); the name is presentation only, never authority, and is always shown as text.

One function names a new task (``for_new_task``) and the schema-78 backfill names every existing task (``backfill``) with the same rule, so an upgraded database and a database that named its tasks
as they were created agree.  Nothing here calls a model or reads anything but the database it is given.
"""
from __future__ import annotations

import re
import sqlite3
from typing import Any, Iterable

from .errors import ConductorError

MAX_BASE = 120          # the title or objective line is cut here, before a suffix is added (the column allows 200)
MAX_SHOWN = 200         # a stored name is never longer, so a name in a sentence is not cut
_TRIM = " \t\r"
_SUFFIX = re.compile(r" \((\d{1,6})\)$")
FALLBACK = "Step"       # a task whose title and objective are both empty (cannot happen through the planner; kept so a name is never empty)


def base_name(title: Any, objective: Any) -> str:
    """The plain name: the title when it has any text, else the objective's first line, trimmed and cut to ``MAX_BASE`` characters."""
    for source in (title, objective):
        if not isinstance(source, str):
            continue
        first = source.split("\n", 1)[0].strip(_TRIM)[:MAX_BASE].strip(_TRIM)
        if first:
            return first
    return FALLBACK


def fallback_name(display_name: Any, objective: Any) -> str:
    """What a surface shows for a task: its stored name, else the objective's first line (a task that was never named)."""
    if isinstance(display_name, str) and display_name.strip():
        return display_name
    return base_name(None, objective)


def shown(display_name: Any, objective: Any) -> str:
    """:func:`fallback_name` as the controller writes it into a sentence: it is a person's text, so one line, bounded, redacted, and hidden characters shown as ``<U+XXXX>``, as objective text is."""
    from .evidence import bounded_redacted
    from .render import visible_marks
    return visible_marks(" ".join(str(bounded_redacted(fallback_name(display_name, objective), maximum_string=MAX_SHOWN)).split()))


def of_task(connection: sqlite3.Connection, task_id: str) -> str | None:
    """The shown name of a task, or ``None`` when there is no row for it.  The caller decides who may read it (D-033): a name goes only where the task's objective may go."""
    row = connection.execute("SELECT display_name,objective FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    return None if row is None else shown(row[0], row[1])


def in_sentence(task_id: Any, name: str | None, *, start: bool = False) -> str:
    """How a sentence the controller writes refers to a task (ECO-D-224): ``step "NAME"``, or ``task ID`` when there is no name.  ``start``: the words open the sentence.
    Commands and machine fields keep the id."""
    if not name:
        return f"{'Task' if start else 'task'} {task_id}"
    return f'{"Step" if start else "step"} "{name}"'


def naming_own_step(recorded: str, task_id: str, name: str | None) -> str:
    """A recorded sentence about one task, shown with that task's own "task ID" words replaced by its name (ECO-D-224).  Commands (``task show ID``) and other tasks' ids stay as recorded;
    the stored record is not changed.  The caller decides who may read the name (D-033)."""
    if not name:
        return recorded
    return re.sub(rf"\b([Tt])ask {re.escape(task_id)}(?![\w-]|[.:/@]\w)", lambda found: in_sentence(task_id, name, start=found.group(1) == "T"), recorded)


def unique(taken: Iterable[str], base: str) -> str:
    """``base`` if it is free, else the first of "base (2)", "base (3)" ... that is."""
    used = set(taken)
    if base not in used:
        return base
    number = 2
    while f"{base} ({number})" in used:
        number += 1
    return f"{base} ({number})"


def work_project_of_request(connection: sqlite3.Connection, request_id: str | None) -> str | None:
    """The work project a request belongs to (``None`` for no request, or one not placed in a project)."""
    if not request_id:
        return None
    row = connection.execute("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (request_id,)).fetchone()
    return None if row is None else str(row[0])


def taken_in_project(connection: sqlite3.Connection, work_project_id: str, base: str) -> set[str]:
    """The names beginning with ``base`` that the work project's tasks have claimed (``base`` itself and "base (n)")."""
    like = base.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + " (%"
    rows = connection.execute("SELECT display_name FROM task_name_allocations WHERE work_project_id=? AND (display_name=? OR display_name LIKE ? ESCAPE '\\')", (work_project_id, base, like)).fetchall()
    return {str(row[0]) for row in rows}


def names_in_project(connection: sqlite3.Connection, work_project_id: str) -> set[str]:
    """Every task name the work project has claimed (for a plan shown before its tasks exist)."""
    return {str(row[0]) for row in connection.execute("SELECT display_name FROM task_name_allocations WHERE work_project_id=?", (work_project_id,)).fetchall()}


ATTEMPTS = 5      # a claim that loses to another writer between choosing and claiming is tried again with the next free number, this many times, before the creation fails and rolls back whole


def allocate(connection: sqlite3.Connection, task_id: str, request_id: str | None, title: Any, objective: Any) -> str:
    """The name for a task being created in the caller's write transaction, claimed in ``task_name_allocations`` (the database refuses a second claim of one name in one work project).

    A task of a request placed in a work project is unique among that project's tasks; any other task keeps its plain name (no claim).  The caller creates the task row in the same transaction, so a failure
    after this leaves neither."""
    base = base_name(title, objective)
    project = work_project_of_request(connection, request_id)
    if project is None:
        return base
    for _attempt in range(ATTEMPTS):
        name = unique(taken_in_project(connection, project, base), base)
        try:
            connection.execute("SAVEPOINT task_name")
            connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES(?,?,?)", (project, name, task_id))
            connection.execute("RELEASE task_name")
            return name
        except sqlite3.IntegrityError:
            connection.execute("ROLLBACK TO task_name")
            connection.execute("RELEASE task_name")
    raise ConductorError(f"The task could not be given a name that is free in its work project after {ATTEMPTS} tries, so nothing was created. Try again.")


def backfill(connection: sqlite3.Connection) -> int:
    """Name every task that has no name yet, per work project, in a total order (created_at, then task_id), claiming each name; returns how many were named.

    Tasks of a plan that belongs to no work project keep their plain name (no claim).  Run once, inside the schema-78 migration transaction."""
    rows = connection.execute(
        "SELECT t.task_id, t.objective, pn.title AS title, "
        "COALESCE((SELECT wp.work_project_id FROM work_project_plans wp WHERE wp.plan_id=pn.plan_id), "
        "(SELECT w.work_project_id FROM request_plan_links l JOIN work_project_requests w ON w.request_id=l.request_id WHERE l.objective_plan_id=pn.plan_id)) AS project "
        "FROM tasks t LEFT JOIN plan_nodes pn ON pn.task_id=t.task_id WHERE t.display_name IS NULL ORDER BY t.created_at, t.task_id").fetchall()
    taken: dict[str, set[str]] = {}
    for row in rows:
        project = row["project"]
        base = base_name(row["title"], row["objective"])
        if project is None:
            name = base
        else:
            used = taken.setdefault(str(project), set())
            name = unique(used, base)
            used.add(name)
            connection.execute("INSERT INTO task_name_allocations(work_project_id,display_name,task_id) VALUES(?,?,?)", (str(project), name, row["task_id"]))
        connection.execute("UPDATE tasks SET display_name=? WHERE task_id=?", (name, row["task_id"]))
    return len(rows)
