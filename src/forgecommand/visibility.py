"""What a reader may see on the Status page and in the timeline (Stage 17a.1, D-033).

Everyone sees the system's health, the Fleet and the capacity.  Work the reader may not read shows up only as a shape: "a task in a project
not shared with you".  An anonymised entry carries no name, no text, no identifier and no result of the work: not a task, attempt,
repository, request or worker id, not a goal, not a command, not whether it passed.  Administrators (and the workstation) see everything.

Pure functions over the same dictionaries the read routes build; the decision about one task or project comes from the caller
(``Reading``), which is built from ``request_authority``.  Nothing here reads the database.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

from .queue_reason import HIDDEN_STEP_WORDS

ANONYMOUS_LABEL = "a task in a project not shared with you"
ANONYMOUS_PROJECT = "a project not shared with you"
SIGN_IN_KIND = "signin"
ADMIN_ONLY_KINDS = frozenset({SIGN_IN_KIND})
REQUEST_ID = re.compile(r"^rq-[0-9a-f]{16}$")
NEEDS_YOU_LINK = "/work#needs-heading"


@dataclass(frozen=True)
class Reading:
    """How much of the work one reader may see."""

    sees_all: bool = True
    admin_view: bool = True
    task_ok: Callable[[str | None, str | None], bool] = lambda task_id, repository_id: True   # noqa: E731 - (task id, project) -> may be read
    project_ok: Callable[[str | None], bool] = lambda repository_id: True                      # noqa: E731
    request_ok: Callable[[str], bool] = lambda request_id: True                                # noqa: E731 - (request id) -> may be opened on its review page
    thread_ok: Callable[[str], bool] = lambda work_project_id: False                          # noqa: E731 - (work project id) -> may be read, so a link may open its thread (FC-33.2; no link unless the service says so)
    administrator: bool = False      # ``request_authority.Viewer.admin`` (ECO-D-231: timeline sentences name a task by its id, not its title); narrower than ``admin_view``, and only the service says so

    def hidden_kinds(self) -> frozenset[str]:
        return frozenset() if self.admin_view else ADMIN_ONLY_KINDS


FULL = Reading()
# M6-AUTH: the listener with no sign-in, once accounts are in use.  It cannot tell who is asking, so it reads as someone who may read no project and is not an administrator:
# other people's work is "a task in a project not shared with you", the project list is empty and the sign-in activity is not shown.  Counts and health stay.
NOBODY = Reading(sees_all=False, admin_view=False, task_ok=lambda task_id, repository_id: False, project_ok=lambda repository_id: False, request_ok=lambda request_id: False)


def signed_in(reading: "Reading | None") -> bool:
    """Is this reading a signed-in reader?  None (the workstation's own use, a caller without sign-in) and NOBODY (the no-sign-in listener once accounts exist) are not:
    the facts kept for a signed-in reader (the reader-ceiling event) and the review-page links never go to them (batch 4 review of M6-AUTH)."""
    return reading is not None and reading is not NOBODY


def _anonymous(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"anonymous": True, "title": ANONYMOUS_LABEL, **(extra or {})}


def _task_row(row: dict[str, Any], reading: Reading, keep: tuple[str, ...]) -> dict[str, Any]:
    if reading.task_ok(row.get("task_id"), row.get("repository_id")):
        return row
    return _anonymous({key: row[key] for key in keep if key in row})


def work_link(request_id: str | None, needs_decision: bool) -> str | None:
    """Where an active work item on the Status page leads (F-108): the review page of the request that made it (progress, result and the decision), else the Work page's
    "User attention required" section when it waits for a person's decision, else nowhere.  Never a guess: no request and no decision means no link."""
    if request_id and REQUEST_ID.fullmatch(str(request_id)):
        return f"/review/{request_id}"
    return NEEDS_YOU_LINK if needs_decision else None


def _with_links(rows: list[Any], reading: Reading) -> list[Any]:
    """The active work items with a request id only when the reader may open that request; the link is worked out again without it.  The same list when nothing changed."""
    out: list[Any] = []
    changed = False
    for row in rows:
        if isinstance(row, dict) and not row.get("anonymous") and row.get("request_id") and not reading.request_ok(str(row["request_id"])):
            row = {key: value for key, value in row.items() if key not in {"request_id", "link", "request_title", "request_link"}}
            link = work_link(None, bool(row.get("needs_decision")))
            if link:
                row["link"] = link
            changed = True
        out.append(row)
    return out if changed else rows


def strip_request_links(data: dict[str, Any]) -> dict[str, Any]:
    """The Status snapshot for a reader who cannot open a review page (the read-only loopback dashboard): no request ids, and the link only where it is the Work page."""
    rows = data.get("active_tasks")
    if not isinstance(rows, list):
        return data
    return {**data, "active_tasks": _with_links(rows, Reading(request_ok=lambda request_id: False))}


WAITS_KEYS = ("waits_on", "waits_hidden")   # (FC-31.6c1) what ``operator_state.classify_task`` keeps on a waiting item so that this module can word it for a reader: never shown


NAMES_KEYS = ("reads_task", "reason_unnamed")   # (ECO-D-232) the task a health or request line names, and the same line worded without it: never shown


def operator_item(item: dict[str, Any], reading: Reading) -> dict[str, Any]:
    """The item for this reader.  A line that names a task by its id (``NAMES_KEYS``) keeps the id for a reader who may read that task, with ``task`` set so the page can make it a
    link for an administrator, and says "a task" or "one task" for any other reader."""
    if any(key in item for key in NAMES_KEYS):
        shown = {key: value for key, value in item.items() if key not in NAMES_KEYS}
        task = str(item.get("reads_task") or "")
        if task and reading.task_ok(task, None):
            shown["task"] = task
        elif item.get("reason_unnamed"):
            shown["reason"] = str(item["reason_unnamed"])
        else:
            shown["reason"] = HIDDEN_STEP_WORDS
        item = shown
    return _operator_item(item, reading)


def _operator_item(item: dict[str, Any], reading: Reading) -> dict[str, Any]:
    subject = str(item.get("subject") or "")
    if not subject.startswith("task:") or reading.task_ok(subject[len("task:"):], None):
        if not any(key in item for key in WAITS_KEYS):
            return item
        shown = {key: value for key, value in item.items() if key not in WAITS_KEYS}
        hidden, steps = item.get("waits_hidden"), item.get("waits_on")
        # A step the reader may not read (or one that cannot be placed: fail closed) is not named; the item then says what ``queue_reason.for_reader`` says for it.
        if not isinstance(hidden, dict) or not isinstance(steps, list) or any(not reading.task_ok(str(step), None) for step in steps):
            hidden = hidden if isinstance(hidden, dict) else {}
            shown["reason"] = str(hidden.get("reason") or HIDDEN_STEP_WORDS)
            if "auto_recoverable" in shown:      # (a lead has none)
                shown["auto_recoverable"] = bool(shown["auto_recoverable"]) and bool(hidden.get("auto_recoverable"))
        return shown
    return _anonymous({"subject": "task", "state": item.get("state"), "reason": f"{ANONYMOUS_LABEL[0].upper()}{ANONYMOUS_LABEL[1:]} needs attention.", "next_action": ""})


def anonymise_operator(operator: Any, reading: Reading) -> Any:
    """The operator summary with its task-subject items and its lead made anonymous when the task is not readable, and worded for a reader who may not read a step a task waits for.  Every
    reader, an administrator too, loses the keys ``WAITS_KEYS`` (FC-31.6c1)."""
    if not isinstance(operator, dict):
        return operator
    out = dict(operator)
    if isinstance(out.get("items"), list):
        out["items"] = [operator_item(item, reading) if isinstance(item, dict) else item for item in out["items"]]
    lead = out.get("lead")
    if isinstance(lead, dict):
        out["lead"] = operator_item(lead, reading)
    return out


def anonymise_dashboard(data: dict[str, Any], reading: Reading) -> dict[str, Any]:
    """The Status snapshot: the tasks, integrations, publications and recent activity of work the reader may not read, made anonymous."""
    if reading.sees_all:
        rows = data.get("active_tasks")
        linked = _with_links(rows, reading) if isinstance(rows, list) else rows
        data = data if linked is rows else {**data, "active_tasks": linked}
        return {**data, "operator": anonymise_operator(data["operator"], reading)} if isinstance(data.get("operator"), dict) else data
    out = dict(data)
    out["operator"] = anonymise_operator(out.get("operator"), reading)
    for key in ("needs_attention", "active_tasks"):
        if isinstance(out.get(key), list):
            out[key] = [_task_row(row, reading, ("state", "updated_at")) for row in out[key]]
    if isinstance(out.get("active_tasks"), list):
        out["active_tasks"] = _with_links(out["active_tasks"], reading)
    for key in ("local_integration", "publications"):
        if isinstance(out.get(key), list):
            out[key] = [_task_row(row, reading, ("created_at", "completed_at")) for row in out[key]]
    if isinstance(out.get("recent_activity"), list):
        shown = []
        for row in out["recent_activity"]:
            if row.get("task_id") or row.get("attempt_id"):
                shown.append(row if reading.task_ok(row.get("task_id"), row.get("repository_id")) else _anonymous({"occurred_at": row.get("occurred_at")}))
            elif row.get("repository_id") and not reading.project_ok(row.get("repository_id")):
                shown.append(_anonymous({"occurred_at": row.get("occurred_at"), "title": ANONYMOUS_PROJECT}))
            else:
                shown.append(row)
        out["recent_activity"] = shown
    return out


def anonymise_capacity(data: dict[str, Any], reading: Reading) -> dict[str, Any]:
    """The workers running now and the recent attempts: the capacity stays visible, the identity of anyone else's work does not."""
    if reading.sees_all:
        return data
    out = dict(data)
    running = []
    for row in out.get("running") or []:
        if reading.task_ok(row.get("task_id"), row.get("repository_id")):
            running.append(row)
        else:
            running.append(_anonymous({key: row[key] for key in ("role", "capability_id", "started_at", "elapsed_seconds", "state") if key in row}))
    out["running"] = running
    recent = []
    for row in out.get("recent_attempts") or []:
        recent.append(row if reading.task_ok(row.get("task_id"), None) else _anonymous({"completed_at": row.get("completed_at")}))
    out["recent_attempts"] = recent
    return out


def anonymise(route: str, data: Any, reading: Reading | None) -> Any:
    """Apply the right transformation for one read route."""
    if not isinstance(data, dict):
        return data
    reading = FULL if reading is None else reading   # (no reader: the workstation's own use; still the internal keys of ``anonymise_operator`` are removed)
    if route == "dashboard":
        return anonymise_dashboard(data, reading)
    if route == "status" and "operator" in data:
        return {**data, "operator": anonymise_operator(data["operator"], reading)}
    if reading.sees_all:
        return data
    if route == "capacity":
        return anonymise_capacity(data, reading)
    return data


# The raw feeds that list every task, plan, attempt or audit row by name.  A reader who is not an administrator reads the same facts through the
# requests, the review pages and "What needs you", which show only what that reader may read.
ADMIN_ONLY_ROUTES = frozenset({"tasks", "objectives", "dependencies", "attempts", "blockers", "jobs", "retry-decisions", "events", "audit-events", "publications", "environments"})
ADMIN_ONLY_WORDS = ("This view lists everyone's work by name, so it is for administrators. Your own requests, plans and results are on the Work page, "
                    "and the Status page shows the system's health and capacity.")

# P1-02: the listener with no sign-in cannot tell who is asking, so once accounts are in use it refuses the same feeds a signed-in non-administrator is refused (and, M6-AUTH, reads every other answer as NOBODY).
# The refusal says where to sign in: the signed-in address when the running controller has one (``signed_in_address`` below), otherwise how to start one.
LOOPBACK_ADMIN_ONLY_HEAD = "This view lists everyone's work by name, so it is for administrators, and this address has no sign-in. "
LOOPBACK_ADMIN_ONLY_TAIL = " The Status page here still shows the system's health and capacity."
START_SIGNED_IN_WORDS = ("No signed-in address is running for this controller yet. Ask your administrator for it, or, on the machine that runs the controller, restart it with "
                         "`forgecommand serve --api-listen HOST:PORT` (for example 127.0.0.1:8766, which answers on that machine only); the listener starts once someone can sign in. "
                         "Then sign in there as an administrator to read this view. A default setup accepts only 127.0.0.1 or ::1. On a workstation, run "
                         "`forgecommand setup api-listener --plan` to see the change before it is made; a private network address works there only when the controller serves https itself (web_tls own). "
                         "With `serve --api-listen` directly, --api-allow-plain-http is for an https proxy or an isolated container network only.")
LOOPBACK_ADMIN_ONLY_WORDS = LOOPBACK_ADMIN_ONLY_HEAD + START_SIGNED_IN_WORDS + LOOPBACK_ADMIN_ONLY_TAIL      # the words when no signed-in address is known


def loopback_admin_only_words(address: str | None) -> str:
    """The refusal for the listener with no sign-in; ``address`` is the signed-in address the controller knows (see ``signed_in_address``), or None."""
    if address is None:
        return LOOPBACK_ADMIN_ONLY_WORDS
    return f"{LOOPBACK_ADMIN_ONLY_HEAD}Sign in as an administrator at {address} to read it.{LOOPBACK_ADMIN_ONLY_TAIL}"


def https_address(address: str, names: list[str]) -> str:
    """``https://NAME:PORT`` for a TLS listener bound at ``address`` (HOST:PORT): the first confirmed name when there is one (a certificate matches names, and a person types one), else the bound host."""
    host, _, port = address.rpartition(":")
    name = names[0] if names else host.strip("[]")
    return f"https://{'[' + name + ']' if ':' in name else name}:{port}"


def signed_in_address(state_dir: Any) -> str | None:
    """The address of this controller's signed-in listener, from the record the running controller keeps (read only): the first allowed origin when one is declared (the address
    people use), otherwise ``http://HOST:PORT`` of the bound address.  None when no listener is running, the record is stale, or the listener is bound to every interface (no
    single address to name)."""
    from .intents import api_listener_status
    try:
        status = api_listener_status(state_dir)
    except (OSError, ValueError):
        return None
    if not status.get("enabled") or status.get("stale"):
        return None
    origins = status.get("allowed_origins") or []
    address = str(status.get("address") or "")
    host = address.rsplit(":", 1)[0].strip("[]")
    if status.get("tls") and status.get("tls_problem"):
        return None      # the https listener is not serving, so there is no address to name
    if status.get("tls") and address:
        return https_address(address, status.get("tls_names") or [])      # Sol S8: an own-TLS listener's confirmed https address comes before any retained origin
    if origins:
        return str(origins[0])
    if status.get("tls_problem"):
        return None
    if not address or host in ("", "0.0.0.0", "::"):
        return None
    return f"http://{address}"


def route_is_admin_only(route: str) -> bool:
    head = route.split("/", 1)[0]
    return head in ADMIN_ONLY_ROUTES
