"""The skill and tool-connection views the dashboard reads (FC-20.6, D-058).

Three read-only builders, none of which changes anything, starts anything or contacts an address:

* ``overview``: the whole registry for the Admin page (``admin.overview`` calls it): every skill with its latest check verdicts (``skill_lint``), every connection with its latest probe
  health (``mcp_probe``), and every assignment.
* ``projects``: for the Work page, only the projects a reader may read, each marked editable when the reader may edit it, and only the items limited to that project.
* ``task_capabilities``: what one step was given, projected from the **frozen** ``capabilities`` block of the latest attempt's packet and nothing else of the packet.

What is never sent to the browser: a program or its arguments, a web address (a connection is shown by its host only), the name or value of a stored key (only whether one is named), a
package's file contents or paths, a skill's source reference (a recorded address or file name), who probed a connection, or any other part of a task packet.  Every text that came from stored
data, from a check or from a tool server is cleaned (control characters removed, a web address replaced, a secret-looking value redacted) and bounded.  The page sets all of it as text.

The rights are not decided here: the caller (``IntentService``) decides who may read a project and whether a reader may edit it; the server judges every action again when it is sent.
No model, provider or product name appears here.
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlsplit

from . import skill_assignments as assignments_module
from . import skill_loading
from .runtime import tool_gateway_record
from . import skill_commands as commands_module
from . import skill_store as store_module
from .errors import ConductorError
from .security import redact_text

SCHEMA_VERSION = "1.0"
MAX_PROJECTS = 200
MAX_TEXT = 300
MAX_NAME = 80
MAX_LIST = 20
MAX_FAILURES_SHOWN = 3
MAX_FAILURE_CHARS = 200
MAX_STEP_ITEMS = 64
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]+")
_ADDRESS = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S*")
_TASK_ATTEMPT_UNREADABLE = "unreadable"

SKILL_ADD_COMMAND = 'forgecommand skill add ./example-skill --id example-skill --name "Example skill" --plan'
PROGRAM_COMMAND = 'forgecommand mcp add --id example-tools --name "Example tools" --kind managed-stdio --plan -- example-program --stdio'
SKILL_ADD_WORDS = ("To add a skill that is one SKILL.md file (at most 256 KiB), use \"Add a skill\" on the Skills and Tools page. You can add it for the whole installation or one project you may edit, with a password sign-in. "
                   "A skill with more files (scripts, references, fixtures) is added from its folder at the workstation command line. Add --plan to see what it would do first.")
PROGRAM_WORDS = ("The program a tool server runs decides what the controller starts, so it is set only at the workstation command line, with the program after --. "
                 "From this page you can add a tool connection that is reached at a web address.")


# ============================================================================================================ cleaning
def clean(value: Any, limit: int = MAX_TEXT) -> str:
    """A bounded, single-line, printable copy of a stored or reported value: control characters gone, any web address replaced, any secret-looking value redacted."""
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    text = _ADDRESS.sub("(an address)", _CONTROL.sub(" ", text))
    text = " ".join(redact_text(text).split())
    return text if len(text) <= limit else text[:max(0, limit - 3)] + "..."


def _names(values: Any, limit: int = MAX_LIST) -> list[str]:
    return [clean(item, 80) for item in values[:limit]] if isinstance(values, (list, tuple)) else []


def host_of(url: Any) -> str | None:
    """The host (and port, if one is given) of a stored web address, or ``None``: the only part of an address the browser is ever sent."""
    try:
        parts = urlsplit(str(url or ""))
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    shown = f"[{host}]" if ":" in host else host
    return clean(shown + (f":{port}" if port else ""), 255)


def scope_words(scope: Any) -> str:
    text = str(scope or "")
    return "the whole deployment" if text == "deployment" else f"the project {clean(text[len('project:'):], 120)}" if text.startswith("project:") else "an unknown scope"


# ============================================================================================================ assignments
def _assignment_rows(items: Any, subject: str | None = None) -> list[dict[str, Any]]:
    out = []
    for entry in items if isinstance(items, list) else []:
        if not isinstance(entry, Mapping) or (subject is not None and entry.get("subject") != subject):
            continue
        kind, entry_id = assignments_module.split_subject(str(entry.get("subject")))
        target, effect = clean(entry.get("target"), 260), "deny" if entry.get("effect") == "deny" else "allow"
        out.append({"subject": clean(entry.get("subject"), 60), "kind": "skill" if kind == "skill" else "mcp", "id": clean(entry_id, 60), "target": target, "effect": effect,
                    "words": f"{'Denied' if effect == 'deny' else 'Allowed'} for {clean(assignments_module.describe_target(target), 280)}"})
    return out


# ============================================================================================================ a skill's checks
def _lint() -> Any:
    from . import skill_lint            # (imported when a check is read: it brings in the agent runtime, which the rest of this module has no need of)
    return skill_lint


def check_view(db: Any, entry: Mapping[str, Any], store: Any = None) -> dict[str, Any]:
    """The latest check verdicts of a skill, in words and as data (reading only).  ``state`` is ``not_checked``, ``passed``, ``failed``, ``stale`` (made by an older version of the checks)
    or ``unreadable``.  The checks are matched to what each kind of agent tool receives (the skill's format adapter, FC-23.2), so the skill store is needed to read them (without it, or when the
    package cannot be read, the checks are "unreadable")."""
    try:
        lint = _lint()
        latest = lint.SkillVerdicts(db).latest_for_entry(store, entry)
    except Exception:       # noqa: BLE001 - a file without the table, or a record that cannot be read, has no verdicts to show
        return {"state": "unreadable", "words": "the earlier checks could not be read", "verdicts": []}
    if not latest:
        return {"state": "not_checked", "words": "not checked yet", "verdicts": []}
    verdicts = []
    for item in latest[:MAX_LIST]:
        findings = item.get("findings") if isinstance(item.get("findings"), list) else []
        failures = [clean(finding.get("message"), MAX_FAILURE_CHARS) for finding in findings if isinstance(finding, Mapping) and finding.get("severity") == "failure"]
        warnings = [finding for finding in findings if isinstance(finding, Mapping) and finding.get("severity") == "warning"]
        verdicts.append({"adapter_kind": clean(item.get("adapter_kind"), 48), "verdict": "FAIL" if item.get("verdict") == "FAIL" else "PASS", "stale": bool(item.get("stale")),
                         "checked_at": clean(item.get("created_at"), 40), "failure_count": len(failures), "failures": failures[:MAX_FAILURES_SHOWN], "warning_count": len(warnings)})
    failed = [item for item in verdicts if item["verdict"] == "FAIL"]
    stale = [item for item in verdicts if item["stale"]]
    count = len(verdicts)
    if failed:
        first = next((message for item in failed for message in item["failures"]), "")
        words = f"failed for {len(failed)} of {count} kind{'s' if count != 1 else ''} of agent tool" + (f": {first}" if first else "")
        return {"state": "failed", "words": clean(words), "verdicts": verdicts}
    if stale:
        return {"state": "stale", "words": "checked by an older version of the checks; check it again", "verdicts": verdicts}
    return {"state": "passed", "words": f"passed for {count} kind{'s' if count != 1 else ''} of agent tool", "verdicts": verdicts}


# ============================================================================================================ a connection's health
def health_of(db: Any, entry: Mapping[str, Any]) -> dict[str, Any]:
    """The latest probe health of a connection, from the kept records only (nothing is contacted).  A started (managed-stdio) connection is found by the digest of its command.  The tool names a
    server listed are not sent, only how many."""
    try:
        from . import mcp_probe
        view = mcp_probe.health_view(entry, mcp_probe.ProbeResults(db))
    except Exception:       # noqa: BLE001 - a file without the table, or a record that cannot be read, has no health to show
        return {"state": "unreadable", "words": "the earlier checks could not be read", "checked_at": None, "tool_count": None, "declared_count": 0, "changed_since_declared": False}
    count = view.get("tool_count")
    return {"state": clean(view.get("state"), 20), "words": clean(view.get("words")), "checked_at": clean(view.get("checked_at"), 40) if view.get("checked_at") else None,
            "tool_count": count if isinstance(count, int) and not isinstance(count, bool) else None,
            "declared_count": int(view.get("declared_count") or 0), "changed_since_declared": bool(view.get("changed_since_declared"))}


# ============================================================================================================ rows
def skill_row(db: Any, entry: Mapping[str, Any], assignments: Any, store: Any = None) -> dict[str, Any]:
    subject = assignments_module.subject_of("skill", str(entry.get("id")))
    return {"id": clean(entry.get("id"), 60), "name": clean(entry.get("name"), MAX_NAME), "status": clean(entry.get("status"), 20), "scope": clean(entry.get("scope"), 220),
            "scope_words": scope_words(entry.get("scope")), "version": clean(entry.get("version"), 40), "package": clean(str(entry.get("digest") or "")[:12], 12),
            "adapter_kinds": _names(entry.get("adapter_kinds")), "declared_tools": _names(entry.get("declared_tools")), "declared_executables": _names(entry.get("declared_executables")),
            "origin": clean((entry.get("provenance") or {}).get("kind") if isinstance(entry.get("provenance"), Mapping) else None, 30),
            "check": check_view(db, entry, store), "assignments": _assignment_rows(assignments, subject)}


def _ledger_counts(db: Any, **where: str) -> dict[str, dict[str, int]] | None:
    """Call counts by outcome for each connection (FC-20.4b5a), or ``None`` when the ledger cannot be read, so a view still answers."""
    try:
        return tool_gateway_record.outcome_counts(db.query, **where)
    except Exception:  # noqa: BLE001 - evidence that cannot be read is shown as unknown, never as zero
        return None


def connection_row(db: Any, entry: Mapping[str, Any], assignments: Any, ledger: Mapping[str, Mapping[str, int]] | None = None) -> dict[str, Any]:
    """One tool connection for the Admin page.  ``ledger`` is the per-connection call counts of every attempt from ONE read made by the caller (``None``: not read, so ``calls`` is ``None``)."""
    subject = assignments_module.subject_of("mcp", str(entry.get("id")))
    external = entry.get("kind") == "external-http"
    callable_tools = sorted(skill_loading.callable_tools(entry))
    return {"id": clean(entry.get("id"), 60), "name": clean(entry.get("name"), MAX_NAME), "status": clean(entry.get("status"), 20), "scope": clean(entry.get("scope"), 220),
            "scope_words": scope_words(entry.get("scope")), "kind": "external-http" if external else "managed-stdio",
            "kind_words": "reached at a web address" if external else "started by the controller", "host": host_of(entry.get("url")) if external else None,
            "has_key": bool(entry.get("auth_key")), "declared_count": len(entry.get("declared_tools") or []),
            "declared_tools": _names(entry.get("declared_tools")), "read_only_tools": _names(entry.get("read_only_tools")), "marked_count": len(entry.get("read_only_tools") or []),          # (FC-20.4b1: the names a person accepted, and the ones an administrator marked as only reading; facts, no permission)
            "health": health_of(db, entry), "assignments": _assignment_rows(assignments, subject),
            "loaded": bool(callable_tools), "callable_tools": [clean(name, 80) for name in callable_tools[:MAX_LIST]],          # (FC-20.4b5a: the same definition of callable the packet's freeze uses)
            "calls": None if ledger is None else dict(ledger.get(str(entry.get("id")), {}))}


_CONNECTION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")


def connection_tools(db: Any, record: Any, connection_id: str) -> dict[str, Any] | None:
    """PX-8a1: every accepted tool name of ONE connection and the ones marked as only reading, for the Admin mark sheet (the overview row stops at ``MAX_LIST``).  At most
    ``MAX_CONNECTION_TOOLS`` names, sorted, each cleaned as in the row; no address, key or path.  ``version`` is the settings version, the one ``mcp.change`` compares with ``based_on``.
    ``None`` for an id that is not a connection (or is not shaped like one), so the caller answers the same not-found either way."""
    if not isinstance(connection_id, str) or not _CONNECTION_ID.fullmatch(connection_id) or not record.readable:
        return None
    entry = next((item for item in _entries(record.mcp_connections) if item["id"] == connection_id), None)
    if entry is None:
        return None
    limit = store_module.MAX_CONNECTION_TOOLS
    return {"schema_version": SCHEMA_VERSION, "id": clean(entry.get("id"), 60), "version": record.version,
            "declared": sorted(_names(entry.get("declared_tools"), limit)), "read_only": sorted(_names(entry.get("read_only_tools"), limit)),
            "probe_state": health_of(db, entry)["state"]}


def command_rows(record: Any) -> list[dict[str, Any]]:
    """The approved script commands, read-only, for the Admin page (FC-23.1): id, skill, script path, status, short digests and each argument shape.  Never a script's contents, a path on disk or any
    argument of a past run.  They are made only at the controller's own command line, so a row carries no action."""
    registered = store_module.by_id(record.skills)
    rows = []
    for item in record.command_approvals[:commands_module.MAX_APPROVALS]:
        shown = commands_module.view(item, registered.get(str(item.get("skill"))))
        rows.append({"id": clean(shown["id"], 16), "skill": clean(shown["skill"], 60), "asset": clean(shown["asset"], 200), "status": clean(shown["status"], 60),
                     "active": shown["status"] == commands_module.ACTIVE, "package": clean(shown["package_digest"], 12), "asset_digest": clean(shown["asset_digest"], 12),
                     "arguments": [clean(text, 240) for text in shown["arguments"]], "approved_by": clean(shown["approved_by"], 80)})
    return rows


def assessment_row(entry: Mapping[str, Any]) -> dict[str, Any]:
    """One security-assessment connection as the Admin card shows it.  ``auth_key`` is the NAME of a stored key, never a value (the registry holds no value)."""
    profiles = [{"name": clean(item.get("name"), 80), "config": item.get("config")} for item in entry.get("profiles") or [] if isinstance(item, Mapping)]
    scope = entry.get("scope")
    return {"id": clean(entry.get("id"), 80), "name": clean(entry.get("name"), 200), "url": clean(entry.get("url"), 500), "auth_key": clean(entry.get("auth_key"), 120),
            "targets": [clean(item, 120) for item in entry.get("targets") or []], "profiles": profiles,
            "scope": scope if isinstance(scope, str) else [clean(item, 120) for item in scope or []], "status": clean(entry.get("status"), 20)}


def _unreadable(record: Any) -> dict[str, Any]:
    return {"schema_version": SCHEMA_VERSION, "version": record.version, "readable": False,
            "problem": clean(record.problem, 300) or "The stored settings could not be read, so nothing here can be shown or changed until they can be."}


def _entries(items: Any) -> list[Mapping[str, Any]]:
    return sorted((item for item in items if isinstance(item, Mapping) and isinstance(item.get("id"), str)), key=lambda item: str(item["id"])) if isinstance(items, list) else []


# ============================================================================================================ the three views
def overview(db: Any, record: Any, store: Any = None, *, assessments: bool = False) -> dict[str, Any]:
    """The Admin page's whole registry (bounded by the registry's own limits).  ``assessments=True`` (the Admin overview only, which is for administrators) adds ``assessment_connections``: their address, key NAME, targets and profiles are not for the readers of the skills registry."""
    workstation = {"skill_words": SKILL_ADD_WORDS, "skill_command": SKILL_ADD_COMMAND, "program_words": PROGRAM_WORDS, "program_command": PROGRAM_COMMAND}
    if not record.readable:
        return {**_unreadable(record), "skills": [], "connections": [], "assignments": [], "workstation": workstation, **({"assessment_connections": []} if assessments else {})}
    ledger = _ledger_counts(db) if record.mcp_connections else None
    shown = {"schema_version": SCHEMA_VERSION, "version": record.version, "readable": True, "problem": None,
             "skills": [skill_row(db, entry, record.skill_assignments, store) for entry in _entries(record.skills)],
             "connections": [connection_row(db, entry, record.skill_assignments, ledger) for entry in _entries(record.mcp_connections)],
             "assignments": _assignment_rows(record.skill_assignments), "max_items": store_module.MAX_ITEMS,
             "max_assignments": assignments_module.MAX_ASSIGNMENTS, "workstation": workstation}
    if assessments:
        shown["assessment_connections"] = [assessment_row(entry) for entry in _entries(record.assessment_connections)]
    if record.command_approvals:
        shown["command_approvals"] = command_rows(record)      # (only when there are any, so a deployment with none shows exactly what it always did)
    return shown


def projects(db: Any, record: Any, project_ids: Iterable[str], *, can_read: Callable[[str], bool], can_edit: Callable[[str], bool], store: Any = None,
             own_edit: Callable[[str], bool] | None = None) -> dict[str, Any]:
    """The Work page's view: for each project this reader may read that has items of its own, those items (skills, then connections) and their assignments.  ``editable`` is the courtesy
    flag that decides whether the page offers actions; the server judges every action again.  ``own_edit`` (ECO-D-215) says the reader's own rights (owner, or a grant of edit or more)
    give edit on the project, so an administrator needs no admin session for its items that name no key.  A project the reader may not read is not named."""
    if not record.readable:
        return {**_unreadable(record), "projects": []}
    skills, connections = _entries(record.skills), _entries(record.mcp_connections)
    ledger = _ledger_counts(db) if connections else None          # (one grouped read for every row)
    rows = []
    for project in sorted(set(project_ids)):
        if len(rows) >= MAX_PROJECTS:
            break
        scope = f"project:{project}"
        own_skills = [entry for entry in skills if entry.get("scope") == scope]
        own_connections = [entry for entry in connections if entry.get("scope") == scope]
        if not (own_skills or own_connections) or not can_read(project):
            continue
        rows.append({"project": clean(project, 200), "editable": bool(can_edit(project)), "own_edit": bool(own_edit(project)) if own_edit is not None else False,
                     "skills": [skill_row(db, entry, record.skill_assignments, store) for entry in own_skills],
                     "connections": [connection_row(db, entry, record.skill_assignments, ledger) for entry in own_connections]})
    return {"schema_version": SCHEMA_VERSION, "version": record.version, "readable": True, "problem": None, "projects": rows}


# ============================================================================================================ one step
def _adapter_name(adapter: Any) -> str | None:
    """``id@version`` of the format adapter frozen for a skill (never package contents), or ``None`` for a step prepared before format adapters existed."""
    if not isinstance(adapter, dict) or not isinstance(adapter.get("version"), int) or isinstance(adapter.get("version"), bool):
        return None
    return f"{clean(adapter.get('id'), 40)}@{adapter['version']}"


def task_capabilities(db: Any, task_id: str) -> dict[str, Any]:
    """What the latest attempt of a task was given (see ``_task_capabilities``), and, for a task whose confirmed plan names security-assessment steps (FC-27.2), under ``assessments`` where each step stands: its
    state (pending, running, passed, findings, blocking, error or waived) and severity counts, never a finding's text, an address or a key.  A task without steps has no such key."""
    shown = _task_capabilities(db, task_id)
    import types
    from . import assessment_runs
    view = assessment_runs.task_view(types.SimpleNamespace(db=db), task_id)
    if view["steps"]:
        shown["assessments"] = view
    return shown


def _frozen_directories(packet: Any) -> list[dict[str, str]]:
    """The read-only directories frozen into a step's packet (FC-32.2), as ``{grant_id, path, mount}`` (cleaned); empty when it had none or the list cannot be read.  Nothing else of the packet is returned."""
    found = packet.get("directory_grants") if isinstance(packet, dict) else None
    if not isinstance(found, list):
        return []
    return [{"grant_id": clean(item.get("grant_id"), 24), "path": clean(item.get("path"), 400), "mount": clean(item.get("mount"), 16)}
            for item in found[:MAX_STEP_ITEMS] if isinstance(item, dict)]


def _task_capabilities(db: Any, task_id: str) -> dict[str, Any]:
    """What the latest attempt of a task was given: its skills (name and reason), its connections (marked not loaded) and the note when skills could not be resolved.

    Only the frozen ``capabilities`` block of the attempt's packet is read, and only its names and reasons are returned; no digest, file path, file list, context or any other packet field.  The one path shown is each
    read-only directory frozen into the step (FC-32.2: ``directory_grants``, with its id and ``/grants/<n>`` mount).
    Raises ``ConductorError("Task ... is not known.")`` for a task that does not exist (the caller has already judged that the reader may read it)."""
    if not db.query("SELECT 1 FROM tasks WHERE task_id=?", (task_id,)):
        raise ConductorError(f"Task {task_id} is not known.")
    base: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "task_id": clean(task_id, 128), "attempt_number": None, "status": "none_yet", "skills": [], "connections": [], "unresolved": None, "directory_grants": []}
    rows = db.query("SELECT attempt_id,attempt_number,task_packet_json FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (task_id,))
    if not rows:
        return base
    base["attempt_number"] = int(rows[0]["attempt_number"])
    try:
        packet = json.loads(rows[0]["task_packet_json"])
    except (ValueError, TypeError):
        return {**base, "status": _TASK_ATTEMPT_UNREADABLE}
    if not isinstance(packet, dict):          # (a packet is an object; anything else says nothing about what the step was given)
        return {**base, "status": _TASK_ATTEMPT_UNREADABLE}
    block = packet.get("capabilities")
    shared = _frozen_directories(packet)
    base["directory_grants"] = shared
    if block is None:
        return {**base, "status": "given" if shared else "nothing"}
    if not isinstance(block, dict) or not isinstance(block.get("skills", []), list) or not isinstance(block.get("connections", []), list):
        return {**base, "status": _TASK_ATTEMPT_UNREADABLE}
    skills = [{"id": clean(item.get("id"), 60), "name": clean(item.get("name"), MAX_NAME), "reason": clean(item.get("reason"), 200),
               "adapter": _adapter_name(item.get("adapter")),
               **({"variant": clean(item["adapter"]["variant"].get("id"), 16)} if isinstance(item.get("adapter"), dict) and isinstance(item["adapter"].get("variant"), dict) else {}),
               **({"commands": [{"approval": clean(command.get("approval"), 16), "asset": clean(command.get("asset"), 200), "status": "given"}
                                for command in item["commands"][:MAX_STEP_ITEMS] if isinstance(command, dict)]} if isinstance(item.get("commands"), list) and item["commands"] else {})}
              for item in block.get("skills", [])[:MAX_STEP_ITEMS] if isinstance(item, dict)]
    ledger = _ledger_counts(db, task_id=task_id, attempt_id=str(rows[0]["attempt_id"])) if block.get("connections") else None          # (FC-20.4b5a: this attempt's rows only, in one read)
    connections = [{"id": clean(item.get("id"), 60), "name": clean(item.get("name"), MAX_NAME), "reason": clean(item.get("reason"), 200), "loaded": item.get("loaded") is True,
                    "status": "loaded" if item.get("loaded") is True else "not loaded",
                    "tools": _names(item.get("tools")), "calls": None if ledger is None else dict(ledger.get(str(item.get("id")), {}))}
                   for item in block.get("connections", [])[:MAX_STEP_ITEMS] if isinstance(item, dict)]
    note = block.get("skills_unresolved")
    unresolved = clean(note, 200) if isinstance(note, str) and note else None
    status = "unresolved" if unresolved else ("given" if skills or connections or shared else "nothing")
    shown = {**base, "status": status, "skills": skills, "connections": connections, "unresolved": unresolved}
    if block.get("commands_notice") == commands_module.NOT_SUPPORTED:
        shown["commands_notice"] = commands_module.NOT_SUPPORTED          # (the agent tool that ran this step cannot run approved skill commands)
    return shown
