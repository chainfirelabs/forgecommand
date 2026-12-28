"""Plans waiting for a person to confirm them (Stage 16, D-022).

A person describes work in plain English.  The controller plans it with the same ``RunService`` the command line uses
(``prepare``), turns the validated plan into words, and keeps it here, privately, until the same person confirms it.  Only
``work.confirm`` persists the plan as controller state and starts its first tasks (``RunService.commit``); until then nothing
exists in the database that the scheduler could pick up.

Authority and safety:

* A stored plan is evidence of what was shown, not authority.  Confirming re-reads it from a private file, re-checks its
  digest, expiry and owner, rebuilds the immutable task brief and plan specification (which validate themselves again), and
  lets ``submit_objective`` re-verify the repository, scope and capability bounds.  Any mismatch refuses and starts nothing.
* A plan belongs to the principal that submitted it.  A token principal can confirm or discard only its own plans; the
  operator at the workstation (a local principal) can handle any plan.
* Plans expire after 30 minutes.  An expired, discarded, failed, or confirmed record holds nothing that is not recoverable
  (a confirmed plan lives in the database; the others only describe an unstarted idea) and is removed after a day.
* The files live under the controller's private runtime directory (0700 directory, 0600 files).  No database schema is
  involved.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import stat
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from . import __version__, accounts as acc, folder_import, new_projects, plan_checks, request_authority, task_names
from . import writable_folders as wf
from .errors import ConductorError
from .evidence import bounded_redacted
from .security import redact_text

LOG = logging.getLogger("forgecommand")

SCHEMA = "forgecommand.work-plan/1"
WORK_PLAN_DIRECTORY = "work-plans"
FOLDER_CHECK_GRACE_SECONDS = 3600  # a folder check's scratch folder younger than this is left by the sweep (it may still be in use)
SCRATCH_DIRECTORY = "scratch"  # planning copies of a not-yet-created project; removed as soon as planning ends
MAX_REQUEST_CHARS = 100_000   # Stage 17c (D-036): a whole implementation plan
PREVIEW_REQUEST_CHARS = 4_000   # a plan listed for the dashboard shows at most this much of a long request
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
PLAN_LIFETIME_SECONDS = 1_800
PLANNING_TIMEOUT_SECONDS = 900
KEEP_FINISHED_SECONDS = 86_400
MAX_UNCONFIRMED_PLANS = 20
MAX_CONCURRENT_PLANNING = 2
MAX_RECORD_BYTES = 1_048_576

FOLDER_BY_PATH_WORDS = ("A repository the controller made from a person's own folder cannot be named by its id, because only the folder's own path shows that this person may use it today. "
                        "Nothing was started. Type the folder's path (for example /srv/example/ana) instead of the repository, and describe the work again.")

PLANNING, READY, NEEDS_CLARIFICATION, BLOCKED, FAILED = "PLANNING", "READY", "NEEDS_CLARIFICATION", "BLOCKED", "FAILED"
CONFIRMING, CONFIRMED, DISCARDED, EXPIRED = "CONFIRMING", "CONFIRMED", "DISCARDED", "EXPIRED"
_FINISHED = frozenset({CONFIRMED, DISCARDED, EXPIRED, FAILED, BLOCKED, NEEDS_CLARIFICATION})
_PLAN_ID = re.compile(r"^wp-[0-9a-f]{16}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_DIGESTED = ("schema", "plan_id", "principal_id", "request", "repository_id", "risk", "created_at", "expires_at", "view", "prepared")

class TemplateGuardRefused(ConductorError):
    """The plan template or the plan failed the judgement made inside the transaction that creates the plan's tasks (FC-21.2); nothing was created.  ``refusals`` are the plain sentences."""

    def __init__(self, refusals: list[str]) -> None:
        super().__init__(" ".join(refusals))
        self.refusals = list(refusals)


def _task_actor(principal_id: str) -> str:
    """The actor a confirmed plan's TASK_CREATED rows record: the confirming principal (a person, or the job's automation principal under a template) in ledger form.

    Only the task rows get this spelling.  The plan record, the set rows and the hold checks keep the raw ``principal_id``, because they look it up as a principal."""
    from .intents import ledger_actor
    return ledger_actor(principal_id)


BLOCKED_WORDS = {
    "POLICY_DENIAL": "the operating policy for this repository does not allow any planner route",
    "UNAVAILABLE_RUNTIME": "no planner is available right now",
    "PROVIDER_RATE_LIMIT": "the planner is rate limited right now",
    "TIMEOUT": "the planner took too long",
    "MALFORMED_RESULT": "the planner's answer was not a valid plan",
    "VALIDATION_FAILURE": "the planner's answer did not pass the controller's checks",
}


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _parse(value: Any) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(UTC)


def _text(value: Any, limit: int = 300) -> str:
    return " ".join(str(bounded_redacted(str(value if value is not None else ""), maximum_string=limit)).split())


def _no_plan_words(why: Any) -> str:
    """The reason a plan was not made.  Words that already open with their own sentence (what happened to each planner that was asked) are kept whole, up to 1000 characters;
    anything else keeps the earlier shape and its 400-character bound."""
    text = _text(why, 1000)
    if text.startswith("No planner could plan this. "):
        return f"{text} Nothing was started."
    return f"No plan was made: {_text(why, 400).rstrip('. ')}. Nothing was started."


def _question(value: Any) -> str:
    """A validated planner question, redacted without shortening or flattening its formatting."""
    return redact_text(str(value if value is not None else "")).strip()


def project_of(record: Mapping[str, Any]) -> Any:
    """What stands for the project of a plan or request record in a level check: its repository, or, for work across a group, all of the group's members at once."""
    group = record.get("group")
    if isinstance(group, Mapping) and group.get("members"):
        return request_authority.GroupProject(tuple(str(item) for item in group["members"]))
    return record.get("repository_id")


def plans_root(settings: Any) -> Path:
    return Path(settings.runtime_dir) / WORK_PLAN_DIRECTORY


def plan_digest(record: Mapping[str, Any]) -> str:
    body = {key: record.get(key) for key in _DIGESTED}
    if record.get("new_project") is not None:
        body["new_project"] = record["new_project"]  # plans made before D-023 have none, so their stored digests still verify
    if record.get("folder") is not None:
        body["folder"] = record["folder"]  # FC-37.13c1: the facts of the folder import this plan was made against (its commit, files and left-out names); plans before it have none
    if record.get("allow_cloud"):
        body["allow_cloud"] = True   # F-065: the person's choice to let this new project use cloud connections is part of what is confirmed
    if record.get("document_digests"):
        body["document_digests"] = record["document_digests"]   # Stage 17c: the documents the plan was made from are part of what is confirmed (older plans have none)
    if record.get("group"):
        body["group"] = record["group"]   # Stage 17b.3b: the group and its members when the work was asked for; with "prepared" below, the plan of every member
    if record.get("member_replan"):
        body["member_replan"] = record["member_replan"]   # a corrected plan for one member of a set is bound to that set and member
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()


# ---- private files -------------------------------------------------------------------------------------------------------
def _private_directory(path: Path, *, create: bool) -> bool:
    if create:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path, 0o700)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ConductorError(f"The work plan directory {path} is not a private directory owned by you, so no plan was read or written. "
                             "Remove it (it only holds unconfirmed plans) and try again.")
    return True


def _write(path: Path, record: Mapping[str, Any], *, replace: bool) -> None:
    data = json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(data) > MAX_RECORD_BYTES:
        raise ConductorError("The plan is larger than the controller keeps for an unconfirmed plan, so it was not stored. Ask for a smaller piece of work.")
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)  # refuses to overwrite an existing plan
            os.unlink(temporary)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _read(path: Path) -> dict[str, Any]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise ConductorError(f"The plan {path.stem} could not be read ({exc.strerror or type(exc).__name__}), so it was not used.") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size > MAX_RECORD_BYTES:
            raise ConductorError(f"The plan {path.stem} is not a private file owned by you, so it was not used. Discard it and describe the work again.")
        raw = os.read(descriptor, MAX_RECORD_BYTES + 1)
    finally:
        os.close(descriptor)
    try:
        record = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ConductorError(f"The plan {path.stem} is not readable, so it was not used. Discard it and describe the work again.") from exc
    if not isinstance(record, dict) or record.get("schema") != SCHEMA or record.get("plan_id") != path.stem or not _PLAN_ID.fullmatch(str(record.get("plan_id"))):
        raise ConductorError(f"The plan {path.stem} is not one this controller wrote, so it was not used.")
    if record.get("status") == READY or record.get("plan_digest") is not None:
        if record.get("plan_digest") != plan_digest(record):
            raise ConductorError(f"The plan {path.stem} changed after it was shown, so it was not used. Discard it and describe the work again.")
    return record


def _status(record: Mapping[str, Any], now: datetime) -> str:
    """The stored status with time applied: a ready plan past its expiry is expired; a plan that never finished planning is failed."""
    status = str(record.get("status"))
    if status in {READY, CONFIRMING} and now >= _parse(record["expires_at"]):
        return EXPIRED
    if status == PLANNING and now >= _parse(record["created_at"]) + timedelta(seconds=PLANNING_TIMEOUT_SECONDS):
        return FAILED
    return status


def _preview(text: str) -> str:
    return text if len(text) <= PREVIEW_REQUEST_CHARS else text[:PREVIEW_REQUEST_CHARS] + " ... (the whole request is on the request itself)"


def public(record: Mapping[str, Any], now: datetime) -> dict[str, Any]:
    """What a client may see: the plan in words and the digest to confirm it with, never the stored internals."""
    status = _status(record, now)
    out: dict[str, Any] = {
        "plan_id": record["plan_id"], "status": status, "created_at": record["created_at"], "expires_at": record.get("expires_at"),
        "principal_id": record["principal_id"], "request": _preview(record["request"]), "request_chars": len(record["request"]), "repository_id": record.get("repository_id"), "risk": record["risk"],
        "plan_digest": record.get("plan_digest") if status in {READY, CONFIRMING} else None, "view": record.get("view"),
        "questions": record.get("questions"), "reason": record.get("reason"), "outcome": record.get("outcome"),
        "request_id": record.get("request_id"), "new_project": record.get("new_project"), "cause": record.get("cause"),
    }
    if record.get("group"):
        out["group"] = {"group_id": record["group"]["group_id"], "members": list(record["group"]["members"])}
    if record.get("member_replan"):
        out["member_replan"] = dict(record["member_replan"])
    if status == FAILED and record.get("status") == PLANNING:
        out["reason"] = "Planning did not finish (the controller may have restarted). Describe the work again."
    return out


def read_unconfirmed(settings: Any, *, now: datetime | None = None) -> list[dict[str, Any]]:
    """Read-only: every plan still waiting for a person, newest first.  Unreadable files are skipped, never repaired or removed."""
    moment = now or datetime.now(UTC)
    directory = plans_root(settings)
    try:
        if not _private_directory(directory, create=False):
            return []
        names = sorted(name for name in os.listdir(directory) if name.endswith(".json") and _PLAN_ID.fullmatch(name[:-5]))
    except (OSError, ConductorError):
        return []
    plans = []
    for name in names:
        try:
            summary = public(_read(directory / name), moment)
        except (ConductorError, KeyError, ValueError, TypeError):
            continue
        if summary["status"] == READY:
            plans.append(summary)
    return sorted(plans, key=lambda item: (item["created_at"], item["plan_id"]), reverse=True)


# ---- the plan in words ----------------------------------------------------------------------------------------------------
def replaces_words(replaces: Mapping[str, Any], name: str | None = None) -> str:
    """What confirming a corrected plan does to the task it continues (FC-22.4, D-067), in the words the person approves.

    The sentence is part of the plan's view, so the plan digest binds it.  A hold that is in place when the plan is made is named; a hold put on afterwards is covered by the second form.
    ``name`` is the step's shown name (ECO-D-224, :func:`_replaced_name`); without it the words say the task id."""
    step = task_names.in_sentence(_text(replaces.get("task_id"), 80), name)
    if replaces.get("held"):
        return f"Confirming also lifts the hold on {step} and stops what remains of it; partial work is kept."
    return (f"Confirming also stops what remains of {step}; partial work is kept. If a person holds {step} before you confirm, confirming also lifts that hold, "
            "because this corrected plan continues the work.")


def _replaced_name(controller: Any, record: Mapping[str, Any]) -> str | None:
    """The name of the step a corrected plan continues, only when it is a step of the plan's own request in its own project or group: the plan's readers are that work's readers (D-033)."""
    from . import stopped_work
    projects = list(record["group"]["members"]) if record.get("group") else [record.get("repository_id")]
    with controller.db.transaction(immediate=False) as connection:
        return stopped_work.request_step_name(connection, str(record["replaces"].get("task_id")), projects=projects,
                                              set_id=(record.get("member_replan") or {}).get("set_id"), request_id=record.get("request_id"))


def _dispatch_words(risk: str, first: list[str], rollout_mode: str) -> str:
    if risk in {"HIGH", "CRITICAL"}:
        start = "This is a high-risk plan. Confirming it is your go-ahead: the controller starts its tasks on its next scheduling pass, not at this moment, so read it again with `forgecommand objective show` before you confirm."
    elif first:
        start = f"Confirming starts {len(first)} task(s) that need nothing else first ({'; '.join(first[:5])}) when a worker has capacity; the rest follow as their dependencies are accepted."
    else:
        start = "Confirming records the plan; the controller starts its tasks when capacity allows."
    safety = ("ForgeCommand is in SHADOW mode: nothing is pushed, published, merged or deployed, and publishing stays a manual step you run yourself."
              if rollout_mode == "SHADOW" else "Nothing is pushed or published; publishing stays a manual step you run yourself.")
    return f"{start} {safety}"


def plan_view(prepared: Any, *, request: str, repository_id: str, risk: str, rollout_mode: str, new_project: Mapping[str, Any] | None = None,
              allow_cloud: bool = False, taken_names: Iterable[str] = (), folder: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The prepared plan as plain facts: repositories, scope, checks, risk, capabilities and what will be dispatched.

    ``taken_names`` (FC-33.2) are the task names the request's work project already uses; each step's ``title`` is the name its task will be given (unique among them and the steps before it),
    so the plan is read with the names the thread, the Agent Map and the Status page will use."""
    spec, brief = prepared.plan_spec, prepared.brief
    tasks = []
    used = set(taken_names)
    for node in spec.nodes:
        name = task_names.unique(used, task_names.base_name(node.title, node.objective))
        used.add(name)
        tasks.append({
            "node_id": node.node_id, "title": _text(name, 160), "name_base": _text(task_names.base_name(node.title, node.objective), 160), "objective": _text(node.objective, 400),
            "depends_on": list(node.dependencies), "reads": [_text(item, 200) for item in node.read_scope[:16]],
            "writes": [_text(item, 200) for item in node.write_scope[:16]], "checks": [_text(item, 200) for item in node.checks[:16]],
            "tools": list(node.required_tools[:16]), "model_role": node.model_role, "minimum_context": int(node.minimum_context), "slots": int(node.slots),
            **_assessments_of(node),
        })
    first = [task["title"] for task in tasks if not task["depends_on"]]
    writes = sorted({scope for task in tasks for scope in task["writes"]})
    checks = sorted({check for task in tasks for check in task["checks"]})
    view = {
        "goal": _text(brief.goal, 600), "repositories": [repository_id], "risk": risk, "task_count": len(tasks), "tasks": tasks[:32],
        "write_scope": writes[:32], "checks": checks[:32], "starts_first": first[:16],
        "capabilities": sorted({f"{task['model_role']} (context {task['minimum_context']}, {task['slots']} slot(s))" for task in tasks})[:16],
        "rollout_mode": rollout_mode, "dispatch": _dispatch_words(risk, first, rollout_mode),
        "expires_in_minutes": PLAN_LIFETIME_SECONDS // 60,
        **_assessment_lines(tasks),
    }
    notes = [_text(plan_checks.note_words(note), 500) for note in getattr(prepared, "notes", ())
             if not (note.get("kind") == "CLOUD_DECISION" and note.get("allowed") == "yes")][:8]   # the cloud decision is shown when cloud was not used
    if notes:
        view["notes"] = notes  # Stage 16g: what the controller changed or asked the planner again, in words
    if new_project:
        view["new_project"] = {
            "name": new_project["name"], "path": new_project["path"], "repository_id": new_project["repository_id"],
            "words": (f"Confirming creates the new folder {new_project['path']}, starts an empty local git repository there on the branch main, "
                      "and registers it with this controller. Nothing is pushed anywhere, and no remote is set up."),
        }
        if allow_cloud:
            view["new_project"]["words"] += " Cloud planning and review is selected for this project, so confirming also records it (cloud connections must still be on)."
        view["dispatch"] = view["new_project"]["words"] + " " + view["dispatch"]
    if folder:
        view["folder"] = {"path": folder["path"], "repository_id": folder["repository_id"], "words": folder_import.plan_words(dict(folder))}      # (no device or inode: they stay in the stored facts)
        view["dispatch"] = view["folder"]["words"] + " " + view["dispatch"]
    return view


def _assessments_of(node: Any) -> dict[str, Any]:
    """FC-27.2 (D-077): the security-assessment steps a node carries (connection, profile, target), for the plan the person reads; the key is absent when the node has none, so a plan without steps is shown as it always was."""
    steps = [{"connection": _text(step.connection, 48), "profile": _text(step.profile, 80), "target": _text(step.target, 64)} for step in getattr(node, "assessments", ()) or ()]
    return {"assessments": steps} if steps else {}


def _assessment_lines(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    """The plan-wide list "Assessments after verification" (one line for each step), absent when no step has any."""
    lines = [f"{task['title']}: {step['connection']}/{step['profile']} on {step['target']}" for task in tasks for step in task.get("assessments") or []]
    return {"assessments": lines[:16]} if lines else {}


def _task_view(node: Any, name: str | None = None) -> dict[str, Any]:
    return {
        "node_id": node.node_id, "title": _text(name if name is not None else node.title, 160), "name_base": _text(task_names.base_name(node.title, node.objective), 160), "objective": _text(node.objective, 400),
        "depends_on": list(node.dependencies), "reads": [_text(item, 200) for item in node.read_scope[:16]],
        "writes": [_text(item, 200) for item in node.write_scope[:16]], "checks": [_text(item, 200) for item in node.checks[:16]],
        "tools": list(node.required_tools[:16]), "model_role": node.model_role, "minimum_context": int(node.minimum_context), "slots": int(node.slots),
        **_assessments_of(node),
    }


def plan_view_group(prepared: Any, *, request: str, group: Mapping[str, Any], risk: str, rollout_mode: str, taken_names: Iterable[str] = ()) -> dict[str, Any]:
    """The prepared plan for a group as plain facts, each member's steps side by side (Stage 17b.3b).

    ``members`` holds, for every repository the group had when the work was asked for, its goal and steps (none when the planner found nothing to change there); the flat ``tasks`` list
    carries each step with its repository so a client that only knows a single plan still shows every step."""
    members = []
    tasks: list[dict[str, Any]] = []
    planned = {member.repository_id: member for member in prepared.members}
    used = set(taken_names)      # (FC-33.2: one work project holds every member's steps, so a name is unique across them all, in the order the steps are listed)
    for item in group["members"]:
        repository = str(item["repository_id"])
        member = planned.get(repository)
        steps = []
        for node in [] if member is None else member.plan_spec.nodes:
            name = task_names.unique(used, task_names.base_name(node.title, node.objective))
            used.add(name)
            steps.append({**_task_view(node, name), "repository_id": repository})
        tasks.extend(steps)
        members.append({"repository_id": repository, "goal": None if member is None else _text(member.brief.goal, 600), "tasks": steps[:32], "task_count": len(steps),
                        "has_steps": member is not None})
    first = [f"{task['title']} ({task['repository_id']})" for task in tasks if not task["depends_on"]]
    safety = ("ForgeCommand is in SHADOW mode: nothing is pushed, published, merged or deployed, and publishing stays a manual step you run yourself."
              if rollout_mode == "SHADOW" else "Nothing is pushed or published; publishing stays a manual step you run yourself.")
    if risk in {"HIGH", "CRITICAL"}:
        start = "This is a high-risk plan. Confirming it is your go-ahead: the controller starts its tasks on its next scheduling pass, not at this moment, so read it again before you confirm."
    else:
        start = (f"Confirming starts {len(first)} task(s) that need nothing else first ({'; '.join(first[:5])}) when a worker has capacity; steps in different repositories run independently of each other "
                 "and may run at the same time, and the rest follow as the steps they depend on finish.")
    view = {
        "goal": _text(prepared.members[0].brief.goal, 600) if len(prepared.members) == 1 else _text(request, 600),
        "repositories": [member.repository_id for member in prepared.members], "risk": risk, "task_count": len(tasks), "tasks": tasks[:32],
        "write_scope": sorted({scope for task in tasks for scope in task["writes"]})[:32], "checks": sorted({check for task in tasks for check in task["checks"]})[:32],
        "starts_first": first[:16], "capabilities": sorted({f"{task['model_role']} (context {task['minimum_context']}, {task['slots']} slot(s))" for task in tasks})[:16],
        "rollout_mode": rollout_mode, "expires_in_minutes": PLAN_LIFETIME_SECONDS // 60,
        "group": {"group_id": group["group_id"], "members": members}, **_assessment_lines(tasks),
        "dispatch": (f"{start} {safety} The whole set is approved or rejected together: one decision for every repository's change, so changes that only work together never land apart. "
                     "Confirming it needs approve access on every repository in the group."),
    }
    notes = [_text(plan_checks.note_words(note), 500) for note in getattr(prepared, "notes", ()) if not (note.get("kind") == "CLOUD_DECISION" and note.get("allowed") == "yes")][:8]
    if notes:
        view["notes"] = notes
    return view


# ---- the service ------------------------------------------------------------------------------------------------------------
class WorkPlans:
    @staticmethod
    def _names_taken(controller: Any, request_id: Any) -> set[str]:
        """The task names the request's work project already uses (empty for a request not placed in a project yet); never raises, because a plan is shown either way."""
        try:
            if not isinstance(request_id, str) or not request_id:
                return set()
            with controller.db.transaction(immediate=False) as connection:
                project = task_names.work_project_of_request(connection, request_id)
                return set() if project is None else task_names.names_in_project(connection, project)
        except Exception:  # noqa: BLE001 - without them a plan is shown with names unique among its own steps
            return set()

    @staticmethod
    def _risk_words(controller: Any, roles: Iterable[str], risk: str) -> str | None:
        """HO-RUN-12: plain words with both cures when no active capability offering one of ``roles`` takes work at ``risk``, else ``None``.
        Reads the capabilities the controller last observed; when they cannot be read nothing is said here (dispatch still refuses and says why)."""
        from .capabilities import WorkerCapability, risk_shortfall
        from .operator_commands import risk_shortfall_words
        from .qualification_gate import capability_endpoint
        try:
            rows = controller.db.query("SELECT * FROM worker_capabilities WHERE dispatchable=1 AND availability IN ('AVAILABLE','DEGRADED') ORDER BY capability_id")
            shortfall = risk_shortfall([WorkerCapability.from_row(row) for row in rows], roles, risk)
        except Exception:  # noqa: BLE001 - a check that cannot read the capabilities never stops a plan; dispatch refuses with its own words
            return None
        return None if shortfall is None else risk_shortfall_words(shortfall, capability_endpoint)

    @staticmethod
    def _stored_roles(record: Mapping[str, Any]) -> list[str]:
        """The model roles of every step of a stored plan (one repository or a group), read from its digest-bound stored objects."""
        stored = record.get("prepared") if isinstance(record.get("prepared"), dict) else {}
        specs = [stored.get("plan_spec")] + [item.get("plan_spec") for item in stored.get("members") or [] if isinstance(item, dict)]
        return [str(node.get("model_role")) for spec in specs if isinstance(spec, dict) for node in spec.get("nodes") or [] if isinstance(node, dict) and node.get("model_role")]

    def _warn_risk(self, record: dict[str, Any], controller: Any) -> None:
        """Put the risk warning first in the plan's view, so the person reads it before confirming (the digest binds it)."""
        words = self._risk_words(controller, self._stored_roles(record), str(record.get("risk") or ""))
        if words:
            record["view"]["risk_warning"] = words
            record["view"]["dispatch"] = words + " " + str(record["view"].get("dispatch") or "")

    """Plan, hold, confirm and discard.  One instance serves the running controller; the stored files are the only shared state."""

    def __init__(self, *, controller_provider: Callable[[], Any], run_service_provider: Callable[[], Any],
                 clock: Callable[[], datetime] | None = None, start_thread: Callable[[Callable[[], None]], None] | None = None,
                 authority_provider: Callable[[], request_authority.Authority] | None = None, on_ready: Callable[[str], None] | None = None) -> None:
        self.on_ready = on_ready   # FC-21.2: called with the plan id after a plan is saved READY, so a job's plan can be judged against its template; its failure never reaches planning
        self._controller_provider = controller_provider
        self._run_service_provider = run_service_provider
        self._authority_provider = authority_provider
        self._clock = clock or (lambda: datetime.now(UTC))
        self._start = start_thread or self._spawn
        self._lock = threading.RLock()
        self._planning: set[str] = set()
        self._held: dict[str, Any] = {}  # plan id -> PreparedRun whose planner invocation is awaiting authority (lives in this process only)

    # -- helpers
    @staticmethod
    def _spawn(work: Callable[[], None]) -> None:
        threading.Thread(target=work, name="forgecommand-work-plan", daemon=True).start()

    def _directory(self, *, create: bool = False) -> Path:
        directory = plans_root(self._controller_provider().settings)
        _private_directory(directory, create=create)
        return directory

    def _path(self, plan_id: str) -> Path:
        if not isinstance(plan_id, str) or not _PLAN_ID.fullmatch(plan_id):
            raise ConductorError("A work plan id looks like wp-0123456789abcdef. Check the id shown next to the plan.")
        return self._directory() / f"{plan_id}.json"

    def _load(self, plan_id: str) -> dict[str, Any]:
        path = self._path(plan_id)
        if not path.exists():
            raise ConductorError(f"Work plan {plan_id} is not known (it may have expired and been removed). Describe the work again.")
        return _read(path)

    def _save(self, record: dict[str, Any]) -> None:
        _write(self._path(record["plan_id"]), record, replace=True)

    def authority(self) -> request_authority.Authority:
        """The one ownership and level rule (``request_authority``), over the controller's database."""
        if self._authority_provider is not None:
            return self._authority_provider()
        return request_authority.Authority(self._controller_provider().db)

    # -- reading
    def get(self, plan_id: str, viewer: request_authority.Viewer | None = None) -> dict[str, Any]:
        """One plan.  With a ``viewer`` (a signed-in reader), a plan that reader may not read is "not known", exactly like a plan that does not exist."""
        summary = public(self._load(plan_id), self._clock())
        if viewer is not None and not viewer.can_read(project_of(summary), summary.get("principal_id")):
            raise ConductorError(f"Work plan {plan_id} is not known (it may have expired and been removed). Describe the work again.")
        return self._current_names(summary)

    def list(self, viewer: request_authority.Viewer | None = None) -> list[dict[str, Any]]:
        """Every plan still on file (newest first), for the dashboard's Act panel; with a ``viewer``, only the plans that reader may read."""
        listed = self._list_all()
        if viewer is not None:
            listed = [plan for plan in listed if viewer.can_read(project_of(plan), plan.get("principal_id"))]
        return [self._current_names(plan) for plan in listed]

    def _current_names(self, summary: dict[str, Any]) -> dict[str, Any]:
        """FC-33.2: a plan waiting to be confirmed shows each step by the name its task will get.  The request is placed in its work project only after planning, so the names the project already uses are read
        now, when the plan is read, and the steps are named again from their plain names in order (only the shown ``title`` changes; what the plan is bound to does not).  Never raises."""
        view = summary.get("view")
        if summary.get("status") != READY or not isinstance(view, dict) or not isinstance(summary.get("request_id"), str):
            return summary
        tasks = view.get("tasks")
        if not isinstance(tasks, list) or not all(isinstance(task, dict) and isinstance(task.get("name_base"), str) for task in tasks):
            return summary
        used = set(self._names_taken(self._controller_provider(), summary["request_id"]))
        renamed = []
        for task in tasks:
            name = task_names.unique(used, task["name_base"])
            used.add(name)
            renamed.append({**task, "title": _text(name, 160)})
        return {**summary, "view": {**view, "tasks": renamed}}

    def _list_all(self) -> list[dict[str, Any]]:
        now, directory = self._clock(), self._directory()
        if not directory.exists():
            return []
        plans = []
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".json") or not _PLAN_ID.fullmatch(name[:-5]):
                continue
            try:
                plans.append(public(_read(directory / name), now))
            except (ConductorError, KeyError, ValueError, TypeError):
                continue
        return sorted(plans, key=lambda item: (item["created_at"], item["plan_id"]), reverse=True)

    def replan_status(self, plan_id: str, now: datetime) -> dict[str, Any] | None:
        """The state of one corrected plan for the Agent Map (FC-22.4): its status with time applied (``_status``, so READY past its expiry is EXPIRED) and when it expires, or ``None`` when the
        plan file cannot be read (missing, not private, changed after it was shown).  Read-only; nothing is repaired."""
        try:
            shown = public(self._load(plan_id), now)
        except (ConductorError, KeyError, ValueError, TypeError):
            return None
        return {"status": str(shown["status"]), "expires_at": shown.get("expires_at")}

    def facts(self, plan_id: str) -> dict[str, Any]:
        """The state a confirmation or discard is bound to: the plan's status and digest (never its text)."""
        try:
            summary = self.get(plan_id)
        except ConductorError:
            return {"plan_id": plan_id, "status": None, "plan_digest": None}
        return {"plan_id": plan_id, "status": summary["status"], "plan_digest": summary["plan_digest"]}

    @staticmethod
    def _check_running(candidate: Path) -> bool:
        """A folder check's scratch folder (FC-37.13c2a) is not a plan, so ``_planning`` does not name it: one made in the last hour may belong to a check that is still reading, so the sweep leaves it; an older one is a crash's leftover."""
        if not candidate.name.startswith("folder-check-"):
            return False
        try:
            return time.time() - candidate.lstat().st_mtime < FOLDER_CHECK_GRACE_SECONDS
        except OSError:
            return False

    # -- housekeeping
    def sweep(self) -> None:
        """Expire plans past their time and remove finished records after a day.  Never touches database state."""
        now, directory = self._clock(), self._directory()
        if not directory.exists():
            return
        scratch_root = directory / SCRATCH_DIRECTORY
        if scratch_root.is_dir() and not scratch_root.is_symlink():
            with self._lock:
                running = set(self._planning)
            for leftover in os.listdir(scratch_root):
                if leftover in running or self._check_running(scratch_root / leftover):
                    continue
                shutil.rmtree(scratch_root / leftover, ignore_errors=True)      # a crash left a planning copy behind; it holds nothing but an empty throwaway repository
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".json") or not _PLAN_ID.fullmatch(name[:-5]):
                continue
            path = directory / name
            try:
                record = _read(path)
                status = _status(record, now)
                if status == EXPIRED and record.get("status") != EXPIRED:
                    self._release(record["plan_id"], "expired")
                    record.update({"status": EXPIRED, "status_at": _iso(now)})
                    self._save(record)
                elif status in _FINISHED and now >= _parse(record.get("status_at") or record["created_at"]) + timedelta(seconds=KEEP_FINISHED_SECONDS):
                    path.unlink()
                elif status == FAILED and record.get("status") == PLANNING:
                    record.update({"status": FAILED, "status_at": _iso(now), "reason": "Planning did not finish."})
                    self._save(record)
            except (ConductorError, KeyError, ValueError, TypeError, OSError):
                LOG.warning("work plan %s could not be swept", name[:-5])

    def _release(self, plan_id: str, why: str) -> None:
        """Close the planner invocation held for a plan that will not be committed.  Best effort; the plan itself is already unusable."""
        with self._lock:
            held = self._held.pop(plan_id, None)
        if held is None or held.pending is None or held.runner is None:
            return
        try:
            held.runner.finalize_failure(held.pending, failure_class="CANCELLATION", actor="controller", reason=f"work-plan-{why}")
        except Exception:  # noqa: BLE001 - a planner record that cannot be closed must never block discarding or expiry
            LOG.warning("the planner record for work plan %s could not be closed", plan_id)

    # -- submitting
    def submit(self, principal_id: str, text: str, repository_id: str | None, risk: str, *, new_project: str | None = None,
               request_id: str | None = None, feedback: list[str] | None = None, clarification_context: str | None = None,
               allow_cloud_by: str | None = None, replaces: Mapping[str, Any] | None = None, folder: str | None = None,
               folder_viewer: request_authority.Viewer | None = None, folder_digest: str | None = None) -> dict[str, Any]:
        """Start planning.  ``new_project`` (a folder name, D-023) plans a project that does not exist yet: nothing is created until the plan is confirmed.

        ``feedback`` (Stage 16g) is plain text that tells the planner why an earlier plan for this request could not be used.

        ``allow_cloud_by`` (F-065) names the person who chose cloud planning and review for a new project; the plan may use the cloud route as if the project were
        granted (connections on and lock off are still read fresh), and confirming records the grant when the project is registered.

        ``folder`` (FC-37.13c1) is the absolute path of a person's own folder: it is planned through a scratch import of the folder, and only confirming does the real import.  It is judged now
        for ``folder_viewer`` (rule 2 of the writable folders), and never together with a repository or a new project.
        ``folder_digest`` (FC-37.13c2b) is the digest of the list of files a person checked before choosing cloud for the folder: planning and confirming refuse a folder whose list differs."""
        controller = self._controller_provider()
        self.sweep()
        if folder is not None and (repository_id is not None or new_project is not None or allow_cloud_by or replaces is not None or folder_viewer is None):
            raise ConductorError("A folder is planned on its own: it cannot be combined with a repository, a new project, a cloud choice or a replacement. Nothing was started. Describe the work again with the folder alone.")
        if folder_digest is not None and folder is None:
            raise ConductorError("A digest of checked files belongs to a folder, and no folder was given. Nothing was started.")
        with self._lock:
            unconfirmed = [plan for plan in self.list() if plan["status"] in {PLANNING, READY}]
            if len(unconfirmed) >= MAX_UNCONFIRMED_PLANS:
                raise ConductorError(f"{len(unconfirmed)} plans are already waiting to be confirmed. Confirm or discard some first, then describe the work again.")
            if len(self._planning) >= MAX_CONCURRENT_PLANNING:
                raise ConductorError("The controller is already preparing other plans. Wait for one to finish (a minute or two), then describe the work again.")
            plan_id = "wp-" + uuid.uuid4().hex[:16]
            now = self._clock()
            project: dict[str, Any] | None = None
            if new_project is not None:
                if repository_id is not None:
                    raise ConductorError("This work was given both an existing repository and a new project to create, so the controller could not tell where it belongs. "
                                         "Nothing was started. Describe the work again and either choose the repository or name a new project, not both.")
                path = new_projects.check_available(controller, new_project)
                repository = new_projects.repository_id(new_project)
                project = {"name": new_project, "path": str(path), "repository_id": repository, "created_at": _iso(now), "base_sha": None}
            elif folder is not None:
                repository = folder_import.judge(controller, folder, controller.settings.writable_folders, folder_viewer)       # rule 2, judged now; the import itself judges it again
            else:
                repository = self._repository(controller, repository_id)
            record = {"schema": SCHEMA, "plan_id": plan_id, "principal_id": principal_id, "status": PLANNING, "status_at": _iso(now),
                      "request": text, "repository_id": repository, "risk": risk, "created_at": _iso(now), "expires_at": None}
            if folder_digest is not None:
                record["folder_digest"] = folder_digest      # confirming judges it again (the plan record outlives the request's thread)
            if request_id is not None:
                record["request_id"] = request_id
                digests = self._document_digests(controller, request_id)
                if digests:
                    record["document_digests"] = digests   # Stage 17c: what the planner is given with the request; part of what the person confirms
            if replaces is not None:
                record["replaces"] = {"task_id": str(replaces["task_id"]), "held": bool(replaces.get("held"))}      # FC-22.4: the task a corrected plan continues; named in the plan the person confirms
            if project is not None:
                record["new_project"] = project
                if allow_cloud_by:
                    record["allow_cloud"] = True
                    record["allow_cloud_by"] = allow_cloud_by
            self._directory(create=True)
            _write(self._path(plan_id), record, replace=False)
            self._planning.add(plan_id)
        lines = [str(item)[:1500] for item in (feedback or []) if str(item).strip()][:6]
        self._start(lambda: self._plan(plan_id, text, repository, risk, project, lines, bool(project is not None and allow_cloud_by), request_id,
                                       clarification_context=clarification_context, folder=(None if folder is None else {"path": folder, "created_at": _iso(now), **({"expected_digest": folder_digest} if folder_digest else {})}), folder_viewer=folder_viewer))
        return {"plan_id": plan_id, "status": PLANNING, "repository_id": repository, "risk": risk, "new_project": project and project["name"],
                "message": "The controller is preparing a plan. It is not started until you confirm it."}

    @staticmethod
    def _document_digests(controller: Any, request_id: str) -> list[str]:
        """The digests of the documents attached to the request now (sorted), so a plan is bound to exactly the files it was made from."""
        from .documents import Documents
        return sorted(item["digest"] for item in Documents(controller.db, lambda: controller.settings).for_request(request_id))

    @staticmethod
    def _repository(controller: Any, repository_id: str | None) -> str:
        if folder_import.is_folder_repository(repository_id):
            raise ConductorError(FOLDER_BY_PATH_WORDS)      # FC-37.13c1: a folder's repository is reached only through its folder, so rule 2 is judged for the person asking now
        registered = sorted(name for name in controller.registry.repositories if not folder_import.is_folder_repository(name))
        if repository_id is None:
            if len(registered) == 1:
                return registered[0]
            raise ConductorError("Name the repository this work is for (params.repository_id). Registered repositories: " + (", ".join(registered) or "none") + ".")
        if repository_id not in registered:
            raise ConductorError(f"Repository {repository_id[:80]!r} is not registered with this controller. Registered repositories: " + (", ".join(registered) or "none") + ".")
        return repository_id

    def _plan(self, plan_id: str, text: str, repository: str, risk: str, project: Mapping[str, Any] | None = None, feedback: list[str] | None = None,
              cloud_chosen: bool = False, request_id: str | None = None, cloud_members: tuple[str, ...] | None = None,
              clarification_context: str | None = None, folder: Mapping[str, Any] | None = None, folder_viewer: Any = None) -> None:
        """Runs on its own thread: planning can take minutes and must never hold the controller's execution lock."""
        scratch = plans_root(self._controller_provider().settings) / SCRATCH_DIRECTORY / plan_id
        try:
            controller = self._controller_provider()
            prospective = None
            facts: dict[str, Any] | None = None
            if folder is not None:
                # The folder is imported into a private scratch copy (nothing is registered, bound or written to the workspace); the planner reads that copy at exactly the commit confirming will import.
                facts = folder_import.plan_import(controller, str(folder["path"]), controller.settings.writable_folders, folder_viewer, created_at=str(folder["created_at"]),
                                                  scratch_root=scratch, checkout=scratch / "checkout", expected_digest=folder.get("expected_digest"))
                prospective = new_projects.prospective_repository(controller, folder_import.folder_name(str(folder["path"])), scratch / "checkout", internal=True)
            elif project is not None:
                # The project does not exist yet: plan against an identical, private, throwaway copy of the repository it will start as.
                new_projects.scratch_repository(scratch, str(project["created_at"]))
                prospective = new_projects.prospective_repository(controller, str(project["name"]), scratch)
            outcome = self._run_service_provider().prepare(text, cwd=controller.settings.root, repository=repository, risk=risk, local_only=False, submission_id=plan_id,
                                                           check_gate=True, **({"feedback": feedback} if feedback else {}),
                                                           **({"clarification_context": clarification_context} if clarification_context else {}),
                                                           **({} if prospective is None else {"prospective": prospective}),
                                                           **({"cloud_chosen": True} if cloud_chosen else {}),
                                                           **({"request_id": request_id} if request_id else {}),
                                                           **({"cloud_members": cloud_members} if cloud_members else {}))
            self._finish_planning(plan_id, controller, outcome, text, repository, risk, folder=facts)
        except ConductorError as exc:
            self._mark(plan_id, FAILED, reason=_text(exc, 500))
        except Exception:  # noqa: BLE001 - nothing may escape a worker thread unrecorded
            LOG.exception("work plan %s failed unexpectedly", plan_id)
            self._mark(plan_id, FAILED, reason="The controller could not prepare this plan. Nothing was started; see the controller log, then describe the work again.")
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
            with self._lock:
                self._planning.discard(plan_id)

    def _audit(self, event: str, plan_id: str, reason: str, **details: Any) -> None:
        """One bounded audit row for a step planning took on its own (a check fix, a planner re-ask); never fails planning."""
        try:
            controller = self._controller_provider()
            with controller.db.transaction() as connection:
                controller.db.audit(connection, actor="controller", event_type=event, reason=reason[:300], controller_version=__version__,
                                    policy_version=controller.policy.version, details={"plan_id": plan_id, **details})
        except Exception:  # noqa: BLE001 - visibility only
            LOG.warning("work plan %s: audit row %s could not be written", plan_id, event)

    def _audit_notes(self, plan_id: str, notes: Any) -> None:
        for note in list(notes or [])[:8]:
            if note.get("kind") == "CHECK_NORMALISED":
                self._audit("PLAN_CHECKS_NORMALISED", plan_id, "a required check was changed to the form the sandbox runs",
                            check_before=_text(note.get("from"), 300), check_after=_text(note.get("to"), 300))
            elif note.get("kind") == "REPLANNED":
                self._audit("PLAN_REPLANNED", plan_id, "the planner was asked again because a required check could not run or a step had none",
                            round=note.get("round"), rejected=_text(note.get("detail"), 300))

    def _finish_planning(self, plan_id: str, controller: Any, outcome: Any, text: str, repository: str, risk: str, folder: Mapping[str, Any] | None = None) -> None:
        self._audit_notes(plan_id, getattr(outcome.prepared, "notes", None) if outcome.prepared is not None else outcome.body.get("notes"))
        if outcome.prepared is None:
            body = outcome.body
            if outcome.status == "NEEDS_CLARIFICATION":
                self._mark(plan_id, NEEDS_CLARIFICATION, questions=[_question(item) for item in body.get("questions", [])[:8]],
                           reason="The planner needs more detail. Add the answers to your description and submit it again.")
            elif outcome.status == "BLOCKED":
                why = body.get("reason") or BLOCKED_WORDS.get(str(body.get("failure_class")), "the plan could not be prepared safely")
                self._mark(plan_id, BLOCKED, reason=_no_plan_words(why),
                           **({"cause": "NO_PLANNER"} if body.get("cause") == "NO_PLANNER" else {}))
            else:
                self._mark(plan_id, FAILED, reason="This request matches work the controller already has; open its plan with `forgecommand objective list`.")
            return
        prepared = outcome.prepared
        now = self._clock()
        with self._lock:
            record = self._load(plan_id)
            if record.get("status") != PLANNING:
                # Discarded (or otherwise closed) while the planner was still working: the result is not wanted.
                if prepared.pending is not None:
                    self._held[plan_id] = prepared
                    self._release(plan_id, "discarded")
                return
            project = record.get("new_project")
            if project is not None:
                project = {**project, "base_sha": str(prepared.run_evidence.get("base_sha"))}
                record["new_project"] = project
            if folder is not None:
                if str(prepared.run_evidence.get("base_sha")) != folder.get("commit"):      # the planner must have read exactly the commit that confirming imports
                    if prepared.pending is not None:
                        self._held[plan_id] = prepared
                        self._release(plan_id, "discarded")
                    record.update({"status": FAILED, "status_at": _iso(now), "reason": "The planning copy of your folder was not the commit the import would make, so no plan was made. Nothing was started and nothing in your folder was touched. Describe the work again."})
                    self._save(record)
                    return
                record["folder"] = dict(folder)
            record.update({
                "status": READY, "status_at": _iso(now), "created_at": _iso(now), "expires_at": _iso(now + timedelta(seconds=PLAN_LIFETIME_SECONDS)),
                "view": plan_view(prepared, request=text, repository_id=repository, risk=risk, rollout_mode=str(controller.settings.rollout_mode), new_project=project,
                                   allow_cloud=bool(record.get("allow_cloud")), taken_names=self._names_taken(controller, record.get("request_id")), folder=folder),
                "prepared": {"brief": prepared.brief.to_object(), "plan_spec": prepared.plan_spec.to_object(), "submission": prepared.submission,
                             "run_evidence": prepared.run_evidence, "holds_planner_invocation": prepared.pending is not None,
                             "notes": [dict(note) for note in prepared.notes]},
            })
            if record.get("member_replan"):
                record["view"]["dispatch"] = (f"This corrected plan replaces only the steps for {repository} in the set of work; the other repositories' steps carry on unchanged, and confirming "
                                              "it needs approve access on every repository in the group. " + str(record["view"]["dispatch"]))
            if isinstance(record.get("replaces"), dict):
                words = replaces_words(record["replaces"], _replaced_name(controller, record))      # FC-22.4: what confirming does to the task this plan continues is part of the view, so the digest binds it
                record["view"]["replaces"] = {"task_id": _text(record["replaces"].get("task_id"), 80), "words": words}
                record["view"]["dispatch"] = words + " " + str(record["view"]["dispatch"])
            self._warn_risk(record, controller)      # HO-RUN-12: a risk no model here takes is said before the plan is confirmed
            record["plan_digest"] = plan_digest(record)
            if prepared.pending is not None:
                self._held[plan_id] = prepared
            self._save(record)
        self._notify_ready(plan_id)

    def _notify_ready(self, plan_id: str) -> None:
        """Tell the one listener (the job ledger, FC-21.2) that a plan is ready.  Outside the plan lock; whatever it does, planning is finished."""
        callback = self.on_ready
        if callback is None:
            return
        try:
            callback(plan_id)
        except Exception:  # noqa: BLE001 - a listener problem must never fail or undo a plan that is ready
            LOG.warning("work plan %s: the listener for ready plans failed", plan_id)

    # -- work across a group's repositories (Stage 17b.3b, D-041)
    def submit_group(self, principal_id: str, text: str, group: Mapping[str, Any], risk: str, *, request_id: str, feedback: list[str] | None = None,
                     clarification_context: str | None = None) -> dict[str, Any]:
        """Start planning work across a group.  ``group`` is the snapshot taken when the work was asked for: its id, the CREATED event of the group then, and its members then.

        The plan is kept like any other until a person with approve access on EVERY member confirms it; nothing is created before that."""
        controller = self._controller_provider()
        self.sweep()
        with self._lock:
            unconfirmed = [plan for plan in self.list() if plan["status"] in {PLANNING, READY}]
            if len(unconfirmed) >= MAX_UNCONFIRMED_PLANS:
                raise ConductorError(f"{len(unconfirmed)} plans are already waiting to be confirmed. Confirm or discard some first, then describe the work again.")
            if len(self._planning) >= MAX_CONCURRENT_PLANNING:
                raise ConductorError("The controller is already preparing other plans. Wait for one to finish (a minute or two), then describe the work again.")
            plan_id = "wp-" + uuid.uuid4().hex[:16]
            now = self._clock()
            members = sorted({str(item) for item in group["members"]})
            registered = controller.registry.repositories
            missing = [item for item in members if item not in registered]
            if missing:
                raise ConductorError(f"{', '.join(missing[:3])} is not registered with this controller any more, so work across its group cannot be planned. Nothing was started.")
            snapshot = {"group_id": str(group["group_id"]), "created_event": int(group["created_event"]), "members": members}
            record = {"schema": SCHEMA, "plan_id": plan_id, "principal_id": principal_id, "status": PLANNING, "status_at": _iso(now), "request": text, "repository_id": None, "risk": risk,
                      "created_at": _iso(now), "expires_at": None, "group": snapshot, "request_id": request_id}
            digests = self._document_digests(controller, request_id)
            if digests:
                record["document_digests"] = digests
            self._directory(create=True)
            _write(self._path(plan_id), record, replace=False)
            self._planning.add(plan_id)
        lines = [str(item)[:1500] for item in (feedback or []) if str(item).strip()][:6]
        self._start(lambda: self._plan_group(plan_id, text, snapshot, risk, lines, request_id, clarification_context=clarification_context))
        return {"plan_id": plan_id, "status": PLANNING, "repository_id": None, "group_id": snapshot["group_id"], "members": members, "risk": risk, "new_project": None,
                "message": "The controller is preparing a plan across the group's repositories. It is not started until you confirm it."}

    def submit_member_replan(self, principal_id: str, text: str, group: Mapping[str, Any], repository_id: str, risk: str, *, request_id: str, set_id: str,
                             feedback: list[str] | None = None, clarification_context: str | None = None,
                             replaces: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Plan ONE member of a set again (D-039, Stage 17b.3b).  It is planned like any single plan, under the group's cloud rule (every member's decision must allow cloud), and
        waits for a person with approve access on every member of the group; confirming it adds a new version of that member to the set."""
        controller = self._controller_provider()
        self.sweep()
        with self._lock:
            unconfirmed = [plan for plan in self.list() if plan["status"] in {PLANNING, READY}]
            if len(unconfirmed) >= MAX_UNCONFIRMED_PLANS:
                raise ConductorError(f"{len(unconfirmed)} plans are already waiting to be confirmed. Confirm or discard some first, then describe the work again.")
            if len(self._planning) >= MAX_CONCURRENT_PLANNING:
                raise ConductorError("The controller is already preparing other plans. Wait for one to finish (a minute or two), then describe the work again.")
            plan_id = "wp-" + uuid.uuid4().hex[:16]
            now = self._clock()
            repository = self._repository(controller, repository_id)
            members = sorted({str(item) for item in group["members"]})
            snapshot = {"group_id": str(group["group_id"]), "created_event": int(group["created_event"]), "members": members}
            record = {"schema": SCHEMA, "plan_id": plan_id, "principal_id": principal_id, "status": PLANNING, "status_at": _iso(now), "request": text, "repository_id": repository,
                      "risk": risk, "created_at": _iso(now), "expires_at": None, "group": snapshot, "member_replan": {"set_id": set_id, "repository_id": repository}, "request_id": request_id}
            if replaces is not None:
                record["replaces"] = {"task_id": str(replaces["task_id"]), "held": bool(replaces.get("held"))}
            digests = self._document_digests(controller, request_id)
            if digests:
                record["document_digests"] = digests
            self._directory(create=True)
            _write(self._path(plan_id), record, replace=False)
            self._planning.add(plan_id)
        lines = [str(item)[:1500] for item in (feedback or []) if str(item).strip()][:6]
        self._start(lambda: self._plan(plan_id, text, repository, risk, None, lines, False, request_id, tuple(members), clarification_context))
        return {"plan_id": plan_id, "status": PLANNING, "repository_id": repository, "risk": risk, "new_project": None,
                "message": f"The controller is preparing a corrected plan for {repository} only. It is not started until you confirm it."}

    def _confirm_member_replan(self, record: dict[str, Any], plan_id: str, principal_id: str) -> dict[str, Any]:
        """Confirm the corrected plan of one member (the lock is held; the caller judged approve access on every member of the group)."""
        changed = self._group_unchanged(record)
        if changed:
            raise ConductorError(changed)
        prepared = self._rebuild(plan_id, record)
        owner = record["member_replan"]
        now = self._clock()
        record.update({"status": CONFIRMING, "status_at": _iso(now)})
        self._save(record)
        try:
            result = self._run_service_provider().commit_member_replan(prepared, set_id=str(owner["set_id"]), repository_id=str(owner["repository_id"]),
                                                                       request_id=str(record["request_id"]), created_by=principal_id, actor=_task_actor(principal_id))
        except ConductorError as exc:
            record.update({"status": READY, "status_at": _iso(self._clock())})
            self._save(record)
            raise ConductorError(f"The plan could not be started: {_text(exc, 400)}. Nothing was started. If a repository has changed since the plan was made, discard it and describe the work again.") from exc
        if result.get("status") == "BLOCKED":
            record.update({"status": FAILED, "status_at": _iso(self._clock()), "reason": "The planner's record could not be finalized, so the plan was not started."})
            self._save(record)
            raise ConductorError("The plan could not be started because the planner's own record could not be finalized. Nothing was started. Describe the work again.")
        with self._lock:
            self._held.pop(plan_id, None)
        with self._controller_provider().db.transaction(immediate=False) as connection:
            from . import change_sets
            current = change_sets.plan_ids(connection, str(owner["set_id"]))
        outcome = {"status": result["status"], "objective_plan_id": result["plan_id"], "objective_plan_ids": current, "set_id": owner["set_id"], "member": owner["repository_id"],
                   "version": result["version"], "ready_tasks": list(result.get("ready") or []),
                   "dispatched_tasks": [str(item.get("task_id")) for item in result.get("dispatches") or [] if isinstance(item, dict)], "dispatched_count": len(result.get("dispatches") or []),
                   "template_held": bool(result.get("template_held"))}
        record.update({"status": CONFIRMED, "status_at": _iso(self._clock()), "outcome": outcome})
        self._save(record)
        return {**outcome, "plan_id": plan_id, "already_confirmed": False}

    def _plan_group(self, plan_id: str, text: str, group: Mapping[str, Any], risk: str, feedback: list[str], request_id: str | None,
                    clarification_context: str | None = None) -> None:
        """Runs on its own thread, like ``_plan``."""
        try:
            controller = self._controller_provider()
            outcome = self._run_service_provider().prepare_group(text, group_id=str(group["group_id"]), created_event=int(group["created_event"]), members=list(group["members"]),
                                                                 risk=risk, local_only=False, submission_id=plan_id, check_gate=True, feedback=feedback or None, request_id=request_id,
                                                                 clarification_context=clarification_context)
            self._finish_group_planning(plan_id, controller, outcome, text, group, risk)
        except ConductorError as exc:
            self._mark(plan_id, FAILED, reason=_text(exc, 500))
        except Exception:  # noqa: BLE001 - nothing may escape a worker thread unrecorded
            LOG.exception("work plan %s failed unexpectedly", plan_id)
            self._mark(plan_id, FAILED, reason="The controller could not prepare this plan. Nothing was started; see the controller log, then describe the work again.")
        finally:
            with self._lock:
                self._planning.discard(plan_id)

    def _finish_group_planning(self, plan_id: str, controller: Any, outcome: Any, text: str, group: Mapping[str, Any], risk: str) -> None:
        self._audit_notes(plan_id, getattr(outcome.prepared, "notes", None) if outcome.prepared is not None else outcome.body.get("notes"))
        if outcome.prepared is None:
            body = outcome.body
            if outcome.status == "NEEDS_CLARIFICATION":
                self._mark(plan_id, NEEDS_CLARIFICATION, questions=[_question(item) for item in body.get("questions", [])[:8]],
                           reason="The planner needs more detail. Add the answers to your description and submit it again.")
            elif outcome.status == "BLOCKED":
                why = body.get("reason") or BLOCKED_WORDS.get(str(body.get("failure_class")), "the plan could not be prepared safely")
                self._mark(plan_id, BLOCKED, reason=_no_plan_words(why),
                           **({"cause": "NO_PLANNER"} if body.get("cause") == "NO_PLANNER" else {}))
            else:
                self._mark(plan_id, FAILED, reason="This request matches work the controller already has; open it from the request.")
            return
        prepared = outcome.prepared
        now = self._clock()
        with self._lock:
            record = self._load(plan_id)
            if record.get("status") != PLANNING:
                if prepared.pending is not None:   # discarded while the planner was still working: the result is not wanted
                    self._held[plan_id] = prepared
                    self._release(plan_id, "discarded")
                return
            record.update({
                "status": READY, "status_at": _iso(now), "created_at": _iso(now), "expires_at": _iso(now + timedelta(seconds=PLAN_LIFETIME_SECONDS)),
                "view": plan_view_group(prepared, request=text, group=prepared.group, risk=risk, rollout_mode=str(controller.settings.rollout_mode),
                                        taken_names=self._names_taken(controller, record.get("request_id"))),
                "prepared": {"group": prepared.group, "submission": prepared.submission, "intent_digest": prepared.intent_digest, "risk": prepared.risk,
                             "planner_cloud": bool(prepared.planner_cloud), "holds_planner_invocation": prepared.pending is not None,
                             "notes": [dict(note) for note in prepared.notes],
                             "members": [{"repository_id": member.repository_id, "base_sha": member.base_sha, "brief": member.brief.to_object(),
                                          "plan_spec": member.plan_spec.to_object(), "run_evidence": member.run_evidence} for member in prepared.members]},
            })
            self._warn_risk(record, controller)
            record["plan_digest"] = plan_digest(record)
            if prepared.pending is not None:
                self._held[plan_id] = prepared
            self._save(record)
        self._notify_ready(plan_id)

    def _rebuild_group(self, plan_id: str, record: Mapping[str, Any]) -> Any:
        """The prepared set from its stored, digest-checked objects; the contracts validate themselves again as they are rebuilt."""
        from .contracts import TaskBrief
        from .orchestration import PlanSpec
        from .run import PreparedGroupRun, PreparedMember
        stored = record.get("prepared")
        if not isinstance(stored, dict) or not isinstance(stored.get("members"), list) or not stored["members"]:
            raise ConductorError("The stored plan is incomplete, so nothing was started. Describe the work again.")
        members = []
        try:
            for item in stored["members"]:
                brief, spec = TaskBrief.from_object(item["brief"]), PlanSpec.from_object(item["plan_spec"])
                if spec.brief_digest != brief.digest or brief.repository_id != item["repository_id"] or spec.repository_id != brief.repository_id:
                    raise ConductorError("not bound")
                members.append(PreparedMember(repository_id=str(item["repository_id"]), base_sha=str(item["base_sha"]), brief=brief, plan_spec=spec, run_evidence=dict(item["run_evidence"])))
        except (KeyError, ConductorError) as exc:
            raise ConductorError("The stored plan no longer passes the controller's checks, so nothing was started. Describe the work again.") from exc
        snapshot = dict(record["group"]) if isinstance(record.get("group"), dict) else {}
        if {member.repository_id for member in members} - set(snapshot.get("members") or []):
            raise ConductorError("The stored plan names a repository that was not in the group when the work was asked for, so nothing was started. Describe the work again.")
        with self._lock:
            held = self._held.get(plan_id)
        if stored.get("holds_planner_invocation") and (held is None or held.pending is None):
            raise ConductorError("The controller restarted after this plan was prepared, so the planner's record for it is gone and the plan cannot be started. Describe the work again.")
        return PreparedGroupRun(group=dict(stored["group"]), members=tuple(members), submission=dict(stored["submission"]), risk=str(record["risk"]),
                                pending=None if held is None else held.pending, runner=None if held is None else held.runner,
                                notes=tuple(dict(note) for note in stored.get("notes") or [] if isinstance(note, dict)), planner_cloud=bool(stored.get("planner_cloud")),
                                intent_digest=str(stored.get("intent_digest") or ""))

    def _group_unchanged(self, record: Mapping[str, Any]) -> str | None:
        """Plain words when the group is no longer what it was when the work was asked for (it was deleted, created again, or a member left), else ``None``.

        Members added to the group since are never part of the work: they are simply not in the snapshot."""
        from .groups import Groups
        group = record["group"]
        try:
            groups = Groups(self._controller_provider().db)
            created = groups._created_event(str(group["group_id"]))
            current = set(groups.members(str(group["group_id"])))
        except Exception:  # noqa: BLE001 - an unreadable group is not confirmed against
            return "The group could not be read, so the plan was not started. Describe the work again."
        if created != int(group["created_event"]) or not set(group["members"]) <= current:
            return ("The group changed after this plan was made (it was deleted and made again, or a repository was taken out of it), so nothing was started. "
                    "Describe the work again to plan it for the group as it is now.")
        return None

    def _confirm_group(self, record: dict[str, Any], plan_id: str, principal_id: str, admission_guard: Callable[[Any], None] | None = None,
                       after_tasks: Callable[[Any, str, list[str]], None] | None = None) -> dict[str, Any]:
        """Confirm a plan for work across a group (the lock is held, the caller judged approve access on every member): every member's objective, the set and its members are written
        in one transaction by ``RunService.commit_group``."""
        changed = self._group_unchanged(record)
        if changed:
            raise ConductorError(changed)
        prepared = self._rebuild_group(plan_id, record)
        now = self._clock()
        record.update({"status": CONFIRMING, "status_at": _iso(now)})
        self._save(record)
        try:
            result = self._run_service_provider().commit_group(prepared, request_id=str(record["request_id"]), created_by=principal_id, actor=_task_actor(principal_id),
                                                               **({} if admission_guard is None else {"admission_guard": admission_guard}),
                                                               **({} if after_tasks is None else {"after_tasks": after_tasks}))
        except TemplateGuardRefused:
            record.update({"status": READY, "status_at": _iso(self._clock())})
            self._save(record)
            raise
        except ConductorError as exc:
            record.update({"status": READY, "status_at": _iso(self._clock())})
            self._save(record)
            raise ConductorError(f"The plan could not be started: {_text(exc, 400)}. Nothing was started. If a repository has changed since the plan was made, discard it and describe the work again.") from exc
        if result.get("status") == "BLOCKED":
            record.update({"status": FAILED, "status_at": _iso(self._clock()), "reason": "The planner's record could not be finalized, so the plan was not started."})
            self._save(record)
            raise ConductorError("The plan could not be started because the planner's own record could not be finalized. Nothing was started. Describe the work again.")
        with self._lock:
            self._held.pop(plan_id, None)
        plan_ids = list(result.get("plan_ids") or [])
        outcome = {"status": result["status"], "objective_plan_id": plan_ids[0] if plan_ids else None, "objective_plan_ids": plan_ids, "set_id": result.get("set_id"),
                   "ready_tasks": [task for member in result.get("members") or [] for task in member.get("ready") or []],
                   "dispatched_tasks": [str(item.get("task_id")) for member in result.get("members") or [] for item in member.get("dispatches") or [] if isinstance(item, dict)],
                   "dispatched_count": sum(len(member.get("dispatches") or []) for member in result.get("members") or []), "template_held": bool(result.get("template_held"))}
        record.update({"status": CONFIRMED, "status_at": _iso(self._clock()), "outcome": outcome})
        self._save(record)
        return {**outcome, "plan_id": plan_id, "already_confirmed": False}

    def _mark(self, plan_id: str, status: str, **fields: Any) -> None:
        with self._lock:
            try:
                record = self._load(plan_id)
            except ConductorError:
                return
            if record.get("status") != PLANNING:
                return  # only an unfinished plan takes a planning result; a discarded one stays discarded
            record.update({"status": status, "status_at": _iso(self._clock()), **fields})
            self._save(record)

    # -- confirming and discarding
    def _owned(self, record: Mapping[str, Any], principal_id: str, is_local: bool, human: bool, level: str = "edit") -> None:
        """The plan of a request follows the request's rule (``request_authority``): confirming needs approve level, discarding needs edit level."""
        request_authority.require(str(record["principal_id"]), principal_id, is_local=is_local, is_human=human, what="plan", project=project_of(record),
                                  level=level, authority=self.authority())

    def confirm(self, principal_id: str, is_local: bool, plan_id: str, digest: str, *, human: bool = False) -> dict[str, Any]:
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ConductorError("params.plan_digest must be the 64-character digest shown with the plan.")
        with self._lock:
            record = self._load(plan_id)
            self._owned(record, principal_id, is_local, human, "approve")
            return self._confirm_loaded(record, plan_id, principal_id, digest, confirmer=self.authority().viewer(principal_id, is_local=is_local, is_human=human))

    def _confirm_loaded(self, record: dict[str, Any], plan_id: str, principal_id: str, digest: str,
                        admission_guard: Callable[[Any], None] | None = None, confirmer: request_authority.Viewer | None = None,
                        after_tasks: Callable[[Any, str, list[str]], None] | None = None) -> dict[str, Any]:
        """Confirm a plan whose confirming authority was already judged by the caller (the lock is held).  ``principal_id`` is whoever the confirmation is recorded for: the person
        who confirmed, or (``confirm_for_job``) the automation principal whose template admitted the plan."""
        now = self._clock()
        status = _status(record, now)
        if record.get("status") == CONFIRMED:
            return {**(record.get("outcome") or {}), "plan_id": plan_id, "already_confirmed": True}
        if status == EXPIRED:
            self._release(plan_id, "expired")
            record.update({"status": EXPIRED, "status_at": _iso(now)})
            self._save(record)
            raise ConductorError("This plan expired before it was confirmed (plans last 30 minutes), so nothing was started. Describe the work again.")
        if status not in {READY, CONFIRMING}:
            raise ConductorError(f"This plan is {status.lower().replace('_', ' ')}, so it cannot be confirmed. Describe the work again if you still want it done.")
        if record.get("plan_digest") != digest:
            raise ConductorError("The digest does not match the plan on file, so nothing was started. Reload the plan and confirm the one you are looking at.")
        short = self._risk_words(self._controller_provider(), self._stored_roles(record), str(record.get("risk") or ""))
        if short:      # HO-RUN-12: judged again now, so a model raised since the plan was made lets it through, and one lowered stops it; the plan stays ready
            raise ConductorError(f"This plan was not confirmed, and nothing was started. {short} Then confirm this plan again.")
        if record.get("member_replan"):
            return self._confirm_member_replan(record, plan_id, principal_id)
        if record.get("group"):
            return self._confirm_group(record, plan_id, principal_id, admission_guard, after_tasks)
        if record.get("folder") is not None and confirmer is None:
            raise ConductorError("A plan for a person's own folder is confirmed by that person, never under a plan template, because only they may choose to copy their folder. Nothing was started.")
        prepared = self._rebuild(plan_id, record)
        record.update({"status": CONFIRMING, "status_at": _iso(now)})
        self._save(record)
        created: dict[str, Any] | None = None
        imported: dict[str, Any] | None = None
        try:
            if record.get("folder") is not None:
                # FC-37.13c1: only now is the folder imported for real.  Rule 2 is judged again for the person confirming (an administrator is not exempt), and the import must reach
                # exactly the commit the plan was made against, otherwise "the folder changed since the plan" and nothing is started.
                controller = self._controller_provider()
                imported = folder_import.confirm_import(controller, record["folder"], controller.settings.writable_folders, confirmer, actor=principal_id,
                                                      expected_digest=record.get("folder_digest"))
            project = record.get("new_project")
            if project is not None:
                # D-023: only now does the new folder exist.  create_project refuses an existing folder, an escape from the workspace
                # root, and a first commit that differs from the one this plan was made against; on failure it removes only its own folder.
                created = new_projects.create_project(self._controller_provider(), str(project["name"]), created_at=str(project["created_at"]),
                                                      expected_base_sha=str(project["base_sha"]), actor=principal_id)
                if record.get("request_id"):
                    # Ownership of a project created by this request is durable before its first task can start.
                    owner = acc.account_of_principal(self._controller_provider().db, str(record["principal_id"]))
                    if owner is not None:
                        acc.remember_first_owner(self._controller_provider().db, created["repository_id"], str(owner["account_id"]))
                if record.get("allow_cloud") and not record.get("request_id"):
                    self._grant_chosen_cloud(created["repository_id"], str(record.get("allow_cloud_by") or principal_id))
            result = self._run_service_provider().commit(prepared, actor=_task_actor(principal_id), **({"request_id": str(record["request_id"])} if record.get("request_id") else {}), **({} if admission_guard is None else {"admission_guard": admission_guard}),
                                                         **({} if after_tasks is None else {"after_tasks": after_tasks}))
        except TemplateGuardRefused:
            record.update({"status": READY, "status_at": _iso(self._clock())})
            self._save(record)
            raise
        except (folder_import.FolderImportError, wf.WritableFolderError) as exc:      # (their own words say what failed and what to do; the plan stays unstarted)
            record.update({"status": READY, "status_at": _iso(self._clock())})
            self._save(record)
            raise ConductorError(_text(exc, 700)) from exc
        except ConductorError as exc:
            record.update({"status": READY, "status_at": _iso(self._clock())})
            self._save(record)
            raise ConductorError(f"The plan could not be started: {_text(exc, 400)}. Nothing was started. If the repository has changed since the plan was made, discard it and describe the work again.") from exc
        body = result.body
        if result.status == "BLOCKED":
            record.update({"status": FAILED, "status_at": _iso(self._clock()), "reason": "The planner's record could not be finalized, so the plan was not started."})
            self._save(record)
            raise ConductorError("The plan could not be started because the planner's own record could not be finalized. Nothing was started. Describe the work again.")
        with self._lock:
            self._held.pop(plan_id, None)
        outcome = {"status": result.status, "objective_plan_id": body.get("plan_id"), "ready_tasks": list(body.get("ready") or []),
                   "dispatched_tasks": [str(item.get("task_id")) for item in (body.get("dispatches") or []) if isinstance(item, dict)],
                   "dispatched_count": len(body.get("dispatches") or []), "template_held": bool(body.get("template_held"))}
        if created is not None:
            outcome["new_project"] = {key: created[key] for key in ("name", "path", "repository_id", "created")}
        if imported is not None:
            outcome["folder"] = {key: imported[key] for key in ("repository_id", "created", "commit", "unchanged")}
        record.update({"status": CONFIRMED, "status_at": _iso(self._clock()), "outcome": outcome})
        self._save(record)
        return {**outcome, "plan_id": plan_id, "already_confirmed": False}

    # -- confirming under a plan template (FC-21.2, D-060)
    def job_nodes(self, plan_id: str, record: Mapping[str, Any]) -> list[dict[str, Any]]:
        """The steps of a stored plan as ``plan_admission`` reads them: what each may change, the checks it runs and the capability tier the controller requires for it.  For work across a
        group the steps of every member.  Rebuilt from the digest-checked stored objects, so a plan that no longer passes the controller's own checks raises a plain ``ConductorError``."""
        from .orchestration import minimum_tier_for
        if record.get("group"):
            specs = [member.plan_spec for member in self._rebuild_group(plan_id, record).members]
        else:
            specs = [self._rebuild(plan_id, record).plan_spec]
        return [{"node_id": node.node_id, "title": _text(node.title, 80), "write_scope": list(node.write_scope), "checks": list(node.checks),
                 "minimum_tier": minimum_tier_for(node.task_type, node.model_role)} for spec in specs for node in spec.nodes]

    def confirm_for_job(self, plan_id: str, job: Mapping[str, Any], templates: Any) -> dict[str, Any]:
        """Confirm the plan of a job without a person, only when the plan template and the plan both pass, judged again now (decision 5 of FC-21.2).

        ``job`` names the job (``job_id``, ``principal_id``, ``template_id``, ``risk``, ``target`` as the template's ``{"repository_id": ...}`` or ``{"group_id": ...}``, ``request_id``).  Under the plan
        lock and inside one write transaction the template is read again and judged (revocation, expiry, the confirmer's approve level, the group's members, the principal's token), and every step of
        the plan is checked against the template's bounds.  The plan must belong to the job's principal and request and must be an ordinary plan (not a replacement, not for a new project), and its
        digest must be the one that was judged.  Only then is it confirmed, exactly as ``confirm`` does after its own checks.  Any refusal leaves the plan ``READY`` for a person and returns the
        refusal sentences; nothing is started.  The return is ``{"outcome": "CONFIRMED" | "ALREADY_CONFIRMED" | "NOT_READY" | "HELD", ...}``."""
        from .plan_templates import plan_admission
        with self._lock:
            record = self._load(plan_id)
            if record.get("status") == CONFIRMED:
                return {"outcome": "ALREADY_CONFIRMED", **(record.get("outcome") or {}), "plan_id": plan_id}
            now = self._clock()
            status = _status(record, now)
            if status != READY:
                return {"outcome": "NOT_READY", "status": status}      # (planning is not finished, or the plan was discarded, failed or expired: there is nothing to confirm)
            digest = record.get("plan_digest")
            if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
                return {"outcome": "HELD", "refusals": ["This plan has no digest, so it was not confirmed under the plan template. Nothing was started. A person can look at the plan and decide."]}
            refusals: list[str] = []
            if record.get("principal_id") != job["principal_id"] or record.get("request_id") != job["request_id"]:
                refusals.append("This plan does not belong to the job's automation principal and request, so it cannot be confirmed under the job's template. Nothing was started. A person can look at the plan and decide.")
            if record.get("member_replan") or record.get("replaces") is not None or record.get("new_project") is not None or record.get("folder") is not None:
                refusals.append("This is a replacement or new-project plan, or one for a person's own folder, which a template never confirms. Nothing was started. A person can look at the plan and decide.")
            if record.get("risk") != job["risk"]:
                refusals.append("The plan's risk is not the risk the job asked for, so it cannot be confirmed under the job's template. Nothing was started. A person can look at the plan and decide.")
            try:
                nodes = self.job_nodes(plan_id, record)
            except ConductorError as exc:
                nodes = []
                refusals.append(f"The plan cannot be read safely ({_text(exc, 300)}), so it was not checked against the template. Nothing was started.")
            template: dict[str, Any] | None = None
            with self._controller_provider().db.transaction() as connection:      # BEGIN IMMEDIATE: one snapshot for the whole judgement
                refusals.extend(templates.judge(connection, job["template_id"], principal_id=str(job["principal_id"]), target=dict(job["target"]), risk=str(job["risk"])))
                template = templates.latest(job["template_id"], connection)
            if template is not None and nodes:
                refusals.extend(plan_admission(template, nodes))
                if record.get("group") and sorted(str(item) for item in record["group"]["members"]) != sorted(json.loads(str(template["member_ids_json"]))):
                    refusals.append(f"The group the plan was made for is not the group template {template['template_id']} covers. Nothing was started. A person can look at the plan and decide.")
            elif template is None:
                refusals.append("The plan template could not be read, so nothing can be confirmed under it. Nothing was started.")
            if refusals:
                return {"outcome": "HELD", "refusals": list(dict.fromkeys(refusals))}
            fresh = self._load(plan_id)
            if fresh.get("plan_digest") != digest or plan_digest(fresh) != digest:
                return {"outcome": "HELD", "refusals": ["The plan changed after it was checked against the template, so it was not confirmed. Nothing was started. A person can look at the plan and decide."]}
            def guard(connection: Any) -> None:
                """The last judgement, made in the very transaction that creates the plan's tasks, so a revocation (or a lost token, approve level or group member) committed by any process, even one
                that does not share this controller's locks, before this transaction began is seen, and none can commit while it is open."""
                found = list(templates.judge(connection, job["template_id"], principal_id=str(job["principal_id"]), target=dict(job["target"]), risk=str(job["risk"])))
                latest = templates.latest(job["template_id"], connection)
                if latest is None:
                    found.append("The plan template could not be read, so nothing can be confirmed under it. Nothing was started.")
                else:
                    found.extend(plan_admission(latest, nodes))
                    if record.get("group") and sorted(str(item) for item in record["group"]["members"]) != sorted(json.loads(str(latest["member_ids_json"]))):
                        found.append(f"The group the plan was made for is not the group template {latest['template_id']} covers. Nothing was started. A person can look at the plan and decide.")
                    elif (latest["template_id"], int(latest["version"])) != (template["template_id"], int(template["version"])):
                        found.append("The plan template was replaced by a newer version after the plan was checked, so it was not confirmed. Nothing was started. A person can look at the plan and decide.")
                if found:
                    raise TemplateGuardRefused(list(dict.fromkeys(found)))

            def hold_tasks(connection: Any, objective_plan_id: str, task_ids: list[str]) -> None:
                """ECO-D-242: no person confirmed this HIGH or CRITICAL plan, so its tasks are held in the transaction that creates them, until an administrator releases them."""
                from . import task_holds
                task_holds.hold_template_high_risk(connection, self._controller_provider(), task_ids, objective_plan_id,
                                                   {"template_id": str(template["template_id"]), "template_version": int(template["version"]), "job_id": str(job["job_id"]),
                                                    "risk": str(job["risk"])})

            try:
                result = self._confirm_loaded(fresh, plan_id, str(job["principal_id"]), digest, guard,
                                              after_tasks=hold_tasks if str(job["risk"]) in {"HIGH", "CRITICAL"} else None)
            except TemplateGuardRefused as exc:
                return {"outcome": "HELD", "refusals": exc.refusals}
            return {"outcome": "CONFIRMED", **result, "template_id": str(template["template_id"]), "template_version": int(template["version"]), "spec_sha256": str(template["spec_sha256"]),
                    "plan_digest": digest}

    def _grant_chosen_cloud(self, repository_id: str, actor: str) -> None:
        """The new project is registered: record the cloud access its requester chose (audited, in the cloud-access ledger).  A failure never undoes the confirmed plan;
        the project then stays local-only and the card says so."""
        from .cloud_access import CloudAccess
        try:
            CloudAccess(self._controller_provider().db).grant([repository_id], actor=actor)
        except Exception:  # noqa: BLE001 - the project stays local-only, which is the safe side
            LOG.warning("work plan: cloud access for the new project %s could not be recorded", repository_id)

    def _rebuild(self, plan_id: str, record: Mapping[str, Any]) -> Any:
        """The prepared plan from its stored, digest-checked objects; the contracts validate themselves again as they are rebuilt."""
        from .contracts import TaskBrief
        from .orchestration import PlanSpec
        from .run import PreparedRun
        stored = record.get("prepared")
        if not isinstance(stored, dict):
            raise ConductorError("The stored plan is incomplete, so nothing was started. Describe the work again.")
        try:
            brief = TaskBrief.from_object(stored["brief"])
            spec = PlanSpec.from_object(stored["plan_spec"])
        except (KeyError, ConductorError) as exc:
            raise ConductorError("The stored plan no longer passes the controller's checks, so nothing was started. Describe the work again.") from exc
        if spec.brief_digest != brief.digest or brief.repository_id != record.get("repository_id") or spec.repository_id != brief.repository_id:
            raise ConductorError("The stored plan is not bound to its brief or repository, so nothing was started. Describe the work again.")
        with self._lock:
            held = self._held.get(plan_id)
        if stored.get("holds_planner_invocation") and (held is None or held.pending is None):
            raise ConductorError("The controller restarted after this plan was prepared, so the planner's record for it is gone and the plan cannot be started. Describe the work again.")
        return PreparedRun(brief=brief, plan_spec=spec, submission=dict(stored["submission"]), run_evidence=dict(stored["run_evidence"]), risk=str(record["risk"]),
                           pending=None if held is None else held.pending, runner=None if held is None else held.runner,
                           notes=tuple(dict(note) for note in stored.get("notes") or [] if isinstance(note, dict)))

    def discard(self, principal_id: str, is_local: bool, plan_id: str, *, human: bool = False) -> dict[str, Any]:
        with self._lock:
            record = self._load(plan_id)
            self._owned(record, principal_id, is_local, human)
            if record.get("status") == CONFIRMED:
                raise ConductorError("This plan was already confirmed and started, so it cannot be discarded. Cancel its tasks instead.")
            if record.get("status") == DISCARDED:
                return {"plan_id": plan_id, "discarded": True, "already_discarded": True}
            self._release(plan_id, "discarded")
            record.update({"status": DISCARDED, "status_at": _iso(self._clock())})
            self._save(record)
            return {"plan_id": plan_id, "discarded": True, "already_discarded": False}
