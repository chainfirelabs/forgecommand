"""Plain-English operator output (D-017).

Every command produces one structured result.  The result is always logged as JSON; unless the operator asked for JSON
(``--json`` or ``FORGECOMMAND_OUTPUT=json``) it is shown as plain English instead: every data point named in words,
times in the system's zone (:mod:`time_words`), yes/no instead of true/false, digests shortened (the full value stays in the log), long lists bounded, and one
closing "What to do next:" section that gathers every required action with its exact command.

Pure: no I/O, no controller access.  Rendering never raises; a dedicated renderer that cannot read a result falls back to the
generic renderer, and the generic renderer treats unknown shapes as data, never as instructions.
"""
from __future__ import annotations

import json
import re
import shlex
from typing import Any, Callable

from . import accounts as _acc, task_holds as _task_holds, task_names, time_words
from . import operator_commands as oc
from . import stopped_work as _stopped_work
from . import operator_state as _ops
from .cloud_access import ASSESSMENT_KEEPS_GOING
from .enrollment import NOT_NEEDED_ON_MODEL_HOST, ROLE_MODEL_HOST
from .runtime.omp import DOCTOR_CHECK_ID, DOCTOR_CHECK_TITLE, capability_label

LIST_LIMIT = 10
TEXT_LIMIT = 300
MAX_DEPTH = 4
DIGEST_CHARS = 12

# Terminal control sequences (ESC/CSI/OSC), other control characters, and bidirectional overrides: a value held by the
# controller (a task title, a worker's message, a refusal reason) must not move the cursor, recolour, retitle, or ring
# the operator's terminal, or reorder what it shows.  Newlines and tabs stay (P10-07).
_TERMINAL_SEQUENCE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-_]?|\x9b[0-?]*[ -/]*[@-~]")
_TERMINAL_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def terminal_safe(text: str) -> str:
    """``text`` with terminal control sequences and control characters removed; newlines and tabs kept."""
    return _TERMINAL_CONTROL.sub("", _TERMINAL_SEQUENCE.sub("", text))


# Characters a person cannot see or that change how the text around them is shown: control characters (tabs and newlines kept),
# bidirectional controls, zero-width and other format characters, line and paragraph separators, and tag characters.  Shown as
# ``<U+202E>`` so a reviewer sees that something is there (the 'Trojan Source' technique) instead of having it removed unseen.
_HIDDEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f­؜᠎​-‏ -‮⁠-⁤⁦-⁯﻿￹-￻"
                     "\U000e0000-\U000e007f]")


def visible_marks(text: str) -> str:
    """``text`` with every hidden or reordering character replaced by a visible ``<U+XXXX>`` mark; tabs and newlines kept."""
    return _HIDDEN.sub(lambda found: f"<U+{ord(found.group()):04X}>", text)


def has_hidden(text: str) -> bool:
    return _HIDDEN.search(text) is not None

# Words for fields that appear across many commands.  Anything not listed is spelled out from its snake_case name.
GLOSSARY: dict[str, str] = {
    "database_schema_version": "Database schema", "schema_version": "Schema version", "current_schema": "Current database schema",
    "target_schema": "Schema this release needs", "controller_version": "Controller version", "rollout_mode": "Rollout mode",
    "database_integrity": "Database integrity check", "paused": "Paused", "workers_drain": "Workers draining",
    "emergency_stop": "Emergency stop", "active_fleet_id": "Active Fleet", "fleet_id": "Fleet", "payload_sha256": "Content digest",
    "plan_digest": "Plan digest", "expires_at": "Expires", "created_at": "Created", "updated_at": "Updated", "activated_at": "Active since",
    "started_at": "Started", "finished_at": "Finished", "active_worker_count": "Workers running", "configured_worker_limit": "Worker limit",
    "inference_slot_count": "Inference slots", "acp_failed_runtime_count": "Failed runtimes awaiting acknowledgment",
    "read_only": "Read-only", "task_id": "Task", "objective_id": "Objective", "machine_id": "Machine", "endpoint_id": "Endpoint",
    "repository_id": "Repository", "attempt_id": "Attempt", "run_id": "Run", "qualification_id": "Qualification",
    "actor": "Requested by", "reason": "Reason", "status": "Status", "state": "State", "result": "Result", "kind": "Kind",
    "ttl_days": "Valid for (days)", "backup": "Backup written to", "dry_run": "Dry run", "message": "Message",
    "free_bytes": "Free disk space (bytes)", "required_bytes_estimate": "Disk space needed (bytes)",
    "disk_space_sufficient": "Enough disk space", "quiesced": "Controller quiet (paused and draining)",
    "pending_migrations": "Pending migrations", "backup_destination": "Backups go to", "serve_lock": "Controller lock",
    "non_atomic_steps": "Migration steps that cannot roll back", "rollback_safety": "Rollback safety",
}
# Fields that only make sense in the JSON log.
HIDDEN = {"next", "schema_version", "database_file", "timestamp"}
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$")
_HEX = re.compile(r"^[0-9a-f]{40,128}$")
_ACRONYMS = {"id": "ID", "sha256": "digest", "url": "URL", "ttl": "TTL", "utc": "UTC", "tls": "TLS", "lan": "LAN", "http": "HTTP"}


def label(key: str) -> str:
    if key in GLOSSARY:
        return GLOSSARY[key]
    words = [_ACRONYMS.get(word, word) for word in str(key).strip("_").split("_") if word]
    text = " ".join(words) or str(key)
    return text[:1].upper() + text[1:]


def when(value: str) -> str:
    """An ISO timestamp as a person reads it ("Today 6:30 PM EST", :mod:`time_words`); anything unparseable is returned unchanged."""
    return time_words.words(value)


def digest(value: str) -> str:
    return value[:DIGEST_CHARS] + "..."


def scalar(key: str, value: Any, *, whole: frozenset[str] = frozenset()) -> str:
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if _ISO.fullmatch(text):
        return when(text)
    if _HEX.fullmatch(text):
        return digest(text)
    text = " ".join(text.split())
    return text if key in whole or len(text) <= TEXT_LIMIT else text[: TEXT_LIMIT - 1] + "..."


def _is_scalar(value: Any) -> bool:
    return not isinstance(value, (dict, list, tuple))


def _inline(item: dict[str, Any], whole: frozenset[str] = frozenset()) -> str:
    fields = [(k, v) for k, v in item.items() if _is_scalar(v) and k not in HIDDEN]
    shown = [f"{label(k).lower()} {scalar(k, v, whole=whole)}" for index, (k, v) in enumerate(fields) if index < 6 or k in whole]      # (a field shown whole is never one of the hidden ones)
    more = f" (+{len(fields) - len(shown)} more fields in the log)" if len(fields) > len(shown) else ""
    return "; ".join(shown) + more


def _lines(value: Any, indent: int = 0, depth: int = 0, key: str = "", *, whole: frozenset[str] = frozenset()) -> list[str]:
    pad = "  " * indent
    out: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if k in HIDDEN:
                continue
            if _is_scalar(v):
                out.append(f"{pad}{label(k)}: {scalar(k, v, whole=whole)}")
            elif depth >= MAX_DEPTH and not (isinstance(v, (list, tuple)) and v and all(_is_scalar(x) for x in v)):
                out.append(f"{pad}{label(k)}: (details in the log)")
            elif not v:
                out.append(f"{pad}{label(k)}: none")
            else:
                out.append(f"{pad}{label(k)}:")
                out.extend(_lines(v, indent + 1, depth + 1, k, whole=whole))
    elif isinstance(value, (list, tuple)):
        for item in list(value)[:LIST_LIMIT]:
            if _is_scalar(item):
                out.append(f"{pad}- {scalar(key, item, whole=whole)}")
            elif isinstance(item, dict) and all(_is_scalar(v) for k, v in item.items() if k not in HIDDEN):
                out.append(f"{pad}- {_inline(item, whole)}")
            elif depth >= MAX_DEPTH + 2:        # (a plan's new entry sits at depth 4: its fields are shown, not "details in the log")
                out.append(f"{pad}- (details in the log)")
            else:
                nested = _lines(item, indent + 1, depth + 1, key, whole=whole)
                if nested:
                    nested[0] = f"{pad}- " + nested[0].lstrip()
                    out.extend(nested)
        if len(value) > LIST_LIMIT:
            out.append(f"{pad}- and {len(value) - LIST_LIMIT} more; full list in the log")
    else:
        out.append(f"{pad}{scalar(key, value, whole=whole)}")
    return out


def _says_its_command(reason: Any, action: str) -> bool:
    """True when the item's own words already hold its command, with or without ``--root FOLDER`` (a terminal's words carry it)."""
    if not isinstance(reason, str) or not action.startswith("forgecommand "):
        return False
    return action[len("forgecommand "):] in re.sub(r"--root (?:'[^']*'|\S+) ", "", reason)


def _find_actions(value: Any, found: list[str], depth: int = 0) -> None:
    """Every required action in a result: ``next`` lists, ``next_action`` of unhealthy items, remediation text."""
    if depth > 6:
        return
    if isinstance(value, dict):
        nxt = value.get("next")
        if isinstance(nxt, list):
            found.extend(str(line) for line in nxt if isinstance(line, str) and line)
        elif isinstance(nxt, str) and nxt:
            found.append(nxt)
        action = value.get("next_action")
        if isinstance(action, str) and action and value.get("state") not in {None, "HEALTHY"} and _says_its_command(value.get("reason"), action):
            found.append(f"{subject_words(value.get('subject'))}: choose one of the ways in its line above.")      # (its words already carry the command; not said a second time)
        elif isinstance(action, str) and action and value.get("state") not in {None, "HEALTHY"}:
            found.append(f"{value.get('reason', '').strip()} Run: {action}".strip() if value.get("reason") else f"Run: {action}")
        remediation = value.get("remediation")
        if isinstance(remediation, str) and remediation and value.get("status") not in {None, "HEALTHY", "PASS", "OK"}:
            found.append(remediation)
        for k, v in value.items():
            if k not in {"next"} and isinstance(v, (dict, list)):
                _find_actions(v, found, depth + 1)
    elif isinstance(value, list):
        for item in value[:50]:
            if isinstance(item, (dict, list)):
                _find_actions(item, found, depth + 1)


def actions(result: Any) -> list[str]:
    found: list[str] = []
    _find_actions(result, found)
    seen: set[str] = set()
    unique = []
    for line in found:
        if line not in seen:
            seen.add(line)
            unique.append(line)
    return unique


def _next_section(items: list[str], *, nothing: bool) -> list[str]:
    if items:
        shown = items[:LIST_LIMIT]
        out = ["", "What to do next:"] + [f"  {number}. {line}" for number, line in enumerate(shown, 1)]
        if len(items) > LIST_LIMIT:
            out.append(f"  ... and {len(items) - LIST_LIMIT} more; full list in the log")
        return out
    return ["", "Nothing needs your attention."] if nothing else []


# --- dedicated renderers ------------------------------------------------------------------------------------------------

_SUBJECT_WORDS = {
    "health:paused": "Dispatch", "health:workers_drain": "Workers", "health:capabilities": "Capability health",
    "health:qualification": "Qualification", "health:access_tokens": "Access tokens", "health:telemetry_grants": "Machine telemetry grants", "health:machine_certificates": "Machine certificates", "health:database": "Database", "health:emergency_stop": "Emergency stop",
    "health:planner": "Planner", "health:capacity_policy": "Capacity policy", "health:machines": "Machines", "health:failed_runtimes": "Failed worker runtimes",
}
# WAITING items for these two switches are the intended safe standby, not required actions.
_STANDBY_SUBJECTS = ("health:paused", "health:workers_drain")


def subject_words(subject: object) -> str:
    text = str(subject)
    if text in _SUBJECT_WORDS:
        return _SUBJECT_WORDS[text]
    kind, _, rest = text.partition(":")
    if rest:
        return f"{kind.replace('_', ' ').capitalize()} {rest}" if kind != "health" else rest.replace("_", " ").capitalize()
    return text


def _is_standby(item: Any) -> bool:
    return isinstance(item, dict) and item.get("state") == "WAITING" and item.get("subject") in _STANDBY_SUBJECTS


def _standby_lines(items: list[Any]) -> list[str]:
    subjects = {item.get("subject") for item in items if _is_standby(item)}
    if not subjects:
        return []
    paused, drained = "health:paused" in subjects, "health:workers_drain" in subjects
    if paused and drained:
        return ["", "Standby:", "  Dispatch is paused and workers are drained - safe standby. "
                "To start work: forgecommand workers resume, then forgecommand resume."]
    if paused:
        return ["", "Standby:", "  Dispatch is paused - safe standby. To start work: forgecommand resume."]
    return ["", "Standby:", "  Workers are drained - safe standby. To start work: forgecommand workers resume."]


def _without_standby(result: dict[str, Any]) -> dict[str, Any]:
    operator = result.get("operator")
    if not isinstance(operator, dict):
        return result
    return {**result, "operator": {**operator, "items": [i for i in operator.get("items") or [] if not _is_standby(i)]}}


def _operator_block(operator: dict[str, Any]) -> list[str]:
    counts = operator.get("counts") or {}
    state = str(operator.get("state", "UNKNOWN"))
    words = {"HEALTHY": "healthy", "DEGRADED": "degraded", "BLOCKED": "blocked", "WAITING": "waiting",
             "FAILED": "failed", "NEEDS_OPERATOR_ACTION": "needs your action"}
    out = [f"Overall: {words.get(state, state.lower())}"]
    tally = [f"{n} {words.get(s, s.lower())}" for s, n in counts.items() if n]
    if tally:
        out.append("Items: " + ", ".join(tally))
    items = [item for item in operator.get("items") or [] if not _is_standby(item)]
    for item in items[:LIST_LIMIT]:
        out.append(f"- {subject_words(item.get('subject'))}: {item.get('reason')} ({words.get(item.get('state'), item.get('state'))})")
    if len(items) > LIST_LIMIT:
        out.append(f"- and {len(items) - LIST_LIMIT} more; full list in the log")
    if operator.get("tasks_truncated"):
        out.append("More unfinished tasks exist than were classified; the worst are shown.")
    return out


_ALL_ROLES = {"implementation", "verification", "refactor", "bounded_repair"}


def _summary_lines(summary: Any) -> list[str]:
    if not isinstance(summary, dict):
        return []
    out: list[str] = []
    fleet = summary.get("fleet")
    if isinstance(fleet, dict) and fleet.get("fleet_id"):
        out.append(f"Fleet: {fleet['fleet_id']} - active since {when(str(fleet.get('activated_at', '')))}")
    elif "fleet" in summary:
        out.append("Fleet: none active")
    for item in summary.get("qualifications") or []:
        roles = list(item.get("roles") or [])
        role_text = "all four roles" if set(roles) == _ALL_ROLES else "roles " + ", ".join(role.replace("_", " ") for role in roles)
        left = item.get("days_left")
        tail = f" ({left} days left)" if isinstance(left, int) else ""
        out.append(f"Qualification: {str(item.get('capability_id', '')).split(':', 1)[-1]} - {str(item.get('kind', '')).lower()}, {role_text}, "
                   f"valid until {when(str(item.get('expires_at', '')))}{tail}")
    return out


def _status(result: dict[str, Any], root: str | None = None) -> tuple[list[str], list[str] | None]:
    operator = result["operator"]
    items = operator.get("items") or []
    out = ["ForgeCommand status"] + _operator_block(operator)
    out += _summary_lines(result.get("summary"))
    out += _standby_lines(items)
    out += ["", f"Controller version: {result['controller_version']}", f"Rollout mode: {result['rollout_mode']}",
            f"Database schema: {result['database_schema_version']}", f"Database integrity check: {result['database_integrity']}",
            f"Paused: {scalar('paused', result['paused'])}", f"Workers draining: {scalar('x', result['workers_drain'])}",
            f"Emergency stop: {scalar('x', result['emergency_stop'])}",
            f"Workers running: {result['active_worker_count']} of {result['configured_worker_limit']} allowed"]
    tasks = result.get("tasks_effective") or result.get("tasks") or {}
    out.append("Tasks: " + (", ".join(_count_words(tasks, result.get("tasks_stranded_rework"))) or "none"))
    if result.get("acp_failed_runtime_count"):
        out.append(f"Failed runtimes awaiting acknowledgment: {result['acp_failed_runtime_count']}")
    paused_repositories = result.get("repositories_paused")
    if isinstance(paused_repositories, int) and not isinstance(paused_repositories, bool) and paused_repositories > 0:
        out.append(f"Repositories paused: {paused_repositories}")
    todo = actions(_without_standby(result))
    count = result.get("attention_count")
    from .setup_endpoint_add_roles import command_start
    walk = f"{command_start(root)}attention"
    if isinstance(count, int) and not isinstance(count, bool) and count > 0:
        out.append(_attention_pointer(count, walk))
        todo = [f"Go through what is waiting for you: {walk}"] + [line for line in todo if ATTENTION_COMMAND not in line]
    if any("forgecommand task cancel" in line for line in todo):
        # A status view is read often and by habit, so it does not end on a command that cancels work: that stays in the list, and the last line says how to look further.
        walk = f"{command_start(root)}attention"
        todo = [line for line in todo if ATTENTION_COMMAND not in line and walk not in line] + [f"To look at what is waiting, one item at a time: {walk}"]
    return out, todo


def _listener_lines(evidence: Any) -> list[str]:
    """The authenticated listener's facts in words (no token, hash, or secret ever reaches this check)."""
    if not isinstance(evidence, dict):
        return []
    out = [f"    Authenticated listener enabled: {scalar('enabled', bool(evidence.get('enabled')))}"]
    if evidence.get("enabled"):
        origins = evidence.get("allowed_origins") or []
        out += [f"    Listener address: {scalar('address', evidence.get('address'))}",
                "    Allowed browser origins: " + (", ".join(str(item) for item in origins[:LIST_LIMIT]) if origins else "none (same-origin only)"),
                f"    Active read tokens: {scalar('active_read_tokens', evidence.get('active_read_tokens'))}"]
        if evidence.get("nearest_read_expiry"):
            out.append(f"    Next read token expires: {when(str(evidence['nearest_read_expiry']))}")
    return out


_DOCTOR_TITLES = {
    DOCTOR_CHECK_ID: DOCTOR_CHECK_TITLE,
    "scope.semantics": "Task file scopes",
    "repositories.none": "Repositories",
    "filesystem.disk_space": "Disk space",
    "sign_in.oidc": "Identity provider sign-in",
    "database.integrity": "Database integrity",
    "database.migration": "Database schema",
    "configuration.loaded": "Configuration",
    "backup.readiness": "Backup folder",
    "backup.schedule": "Backup schedule",
    "api.listener": "Authenticated listener",
    "gc.candidates": "Cleanup scan",
}


# Reasons that only repeat their title: the printed line keeps the one word that adds something (the JSON reason is unchanged).
_DOCTOR_SHORT_REASONS = {
    "the agent tool's program is available": "available",
    "the agent tool's program is unavailable": "unavailable",
}


def _doctor_title(check_id: str) -> str:
    return _DOCTOR_TITLES.get(check_id) or check_id.replace("_", " ").replace("-", " ").replace(".", " ").capitalize()


def _doctor(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    status = str(result["status"])
    out = [f"ForgeCommand readiness: {status.lower()}"]
    todo = []
    for check in result["checks"]:
        name = _doctor_title(str(check["check_id"]))
        reason = _DOCTOR_SHORT_REASONS.get(str(check["reason"]), check["reason"])
        if check["check_id"] == "repositories.none":
            out.append(f"- {name}: nothing to check yet. {reason} [{check['check_id']}]")
        elif check["status"] == "HEALTHY":
            out.append(f"- {name}: {reason} [{check['check_id']}]")
        else:
            out.append(f"- {name}: {reason} ({str(check['status']).lower()}) [{check['check_id']}]")
        if check.get("remediation") and check["status"] != "HEALTHY":
            todo.append(f"{name}: {check['remediation']}")
        if check["check_id"] == "api.listener":
            out += _listener_lines(check.get("evidence"))
    operator = result.get("operator")
    if isinstance(operator, dict):
        out += _standby_lines(operator.get("items") or [])
    return out, todo


def _fleet_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    fleets = result.get("fleets") or []
    out = [f"Fleets imported: {len(fleets)}"]
    active = result.get("active_fleet_id")
    out.append(f"Active Fleet: {active if active else 'none'}")
    for fleet in fleets[:LIST_LIMIT]:
        fid = fleet.get("fleet_id")
        out.append(f"- {fid}: {str(fleet.get('state', fleet.get('status', 'unknown'))).lower()}"
                   + (f", active since {when(fleet['activated_at'])}" if fleet.get("activated_at") else "")
                   + (f", content digest {digest(fleet['payload_sha256'])}" if fleet.get("payload_sha256") else ""))
    if len(fleets) > LIST_LIMIT:
        out.append(f"- and {len(fleets) - LIST_LIMIT} more; full list in the log")
    return out, None


_ROLE_WORDS = {"implementation": "implementation", "verification": "verification", "refactor": "refactor", "repair": "bounded repair"}


def _qualification_run(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    roles = result.get("roles") or {}
    passed, failed = list(roles.get("passed") or []), dict(roles.get("failed") or {})
    overall = {"PASS": "every role passed", "PARTIAL": "some roles passed and some failed", "FAIL": "no role passed"}.get(
        str(result.get("result")), str(result.get("result", "unknown")).lower())
    out = [f"Qualification run: {overall}"]
    if result.get("endpoint_id") or result.get("endpoint"):
        out.append(f"Endpoint: {result.get('endpoint_id') or result.get('endpoint')}")
    out.append("Roles that passed: " + (", ".join(_ROLE_WORDS.get(r, r) for r in passed) or "none"))
    health = str(result["health_failure"]) if result.get("health_failure") else None      # D8: said once, the roles it failed are names only
    if failed:
        if health:
            out.append(f"Health rule: {health}")
        out.append("Roles that failed:")
        out += [f"- {_ROLE_WORDS.get(r, r)}" + ("" if health and reason == health else f": {reason}") for r, reason in list(failed.items())[:LIST_LIMIT]]
    else:
        out.append("Roles that failed: none")
    plan = result.get("activation_plan") or {}
    if plan:
        out.append(f"Activation plan: {str(plan.get('status', 'unknown')).lower()}"
                   + (f" for Fleet {plan['fleet_id']}" if plan.get("fleet_id") else ""))
    activation = result.get("activation")
    if isinstance(activation, dict):
        words = {"ACTIVATED": "the Fleet was activated", "DECLINED": "you declined, nothing was activated",
                 "REFUSED": "activation was refused, nothing was activated", "NOT_OFFERED": "activation was not offered"}
        status = str(activation.get("status"))
        line = f"Activation: {words.get(status, status.lower())}"
        if activation.get("reason"):
            line += f" ({activation['reason']})"
        out.append(line)
        if activation.get("controller_words"):
            out.append(str(activation["controller_words"]))
    if result.get("record_error"):
        out.append(f"Recording problem: {result['record_error']}")
    evidence = result.get("evidence") or {}
    if evidence.get("path"):
        out.append(f"Evidence file: {evidence['path']}" + (f" (digest {digest(evidence['digest'])})" if evidence.get("digest") else ""))
    for note in (result.get("notes") or [])[:LIST_LIMIT]:
        out.append(f"Note: {note}")
    return out, None


def _upgrade_plan(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    status = str(result.get("status", "unknown"))
    words = {"UP_TO_DATE": "the database is already current", "UPGRADE_REQUIRED": "an upgrade is required",
             "FRESH_INSTALL": "no database exists yet (fresh install)"}
    out = [f"Upgrade plan: {words.get(status, status.lower())}",
           f"Current database schema: {result.get('current_schema') if result.get('current_schema') is not None else 'none'}",
           f"Schema this release needs: {result.get('target_schema')}"]
    pending = result.get("pending_migrations") or []
    if pending:
        out.append(f"Migrations to apply: {len(pending)}")
        out += [f"- {m.get('script', m.get('version'))}" + ("" if m.get("atomic", True) else " (cannot roll back; a backup is mandatory)") for m in pending[:LIST_LIMIT]]
        if len(pending) > LIST_LIMIT:
            out.append(f"- and {len(pending) - LIST_LIMIT} more; full list in the log")
    units = result.get("backup_units") or []
    if units:
        out.append(f"Backup units to change: {sum(1 for unit in units if unit.get('action') == 'REWRITE')}")
        out += [f"- {unit.get('path')}: {unit.get('reason')}; will run {unit.get('to')} instead of {unit.get('from')}" if unit.get("action") == "REWRITE"
                else f"- {unit.get('path')}: left as it is, because {unit.get('reason')}" for unit in units[:LIST_LIMIT]]
        if len(units) > LIST_LIMIT:
            out.append(f"- and {len(units) - LIST_LIMIT} more; full list in the log")
    for key in ("disk_space_sufficient", "quiesced", "paused", "workers_drain"):
        if key in result:
            out.append(f"{label(key)}: {scalar(key, result[key])}")
    if result.get("plan_digest"):
        out.append(f"Plan digest: {digest(result['plan_digest'])} (the full value is in the log and in the command below)")
    if result.get("warning"):
        out.append(f"Warning: {result['warning']}")
    if result.get("message"):
        out.append(str(result["message"]))
    return out, None


_FULL_DIGESTS = (("database_sha256", "Database digest in full"), ("manifest_sha256", "Manifest digest in full"), ("plan_digest", "Plan digest in full"))


def _full_digest_lines(result: dict[str, Any]) -> list[str]:
    """The backup and restore digests printed whole, in words (the shortened form alone cannot be copied or compared; ``--json`` carries the same values)."""
    return [f"{words}: {result[key]}" for key, words in _FULL_DIGESTS if isinstance(result.get(key), str) and _HEX.fullmatch(result[key])]


def _left_out_lines(result: dict[str, Any]) -> list[str]:
    """The files a backup left out (secret-looking content), one plain line each, and what to do about them."""
    items = result.get("excluded_files")
    if not isinstance(items, list) or not items:
        return []
    from .backups import CONFIG_LEFT_OUT_NEXT
    return [f"Left out of the backup ({len(items)}):"] + [f"  - {item.get('path')}: {item.get('reason')}" for item in items[:LIST_LIMIT]
                                                              if isinstance(item, dict)] + [CONFIG_LEFT_OUT_NEXT]


NOT_IN_BACKUP_HEADING = "Not in this backup (copy these yourself to restore on another machine):"


def _not_in_backup_lines(result: dict[str, Any]) -> list[str]:
    """USE-09: one plain list of what the backup does not hold, each item marked when it is a secret; an older backup says what it lacks."""
    from .backups import OLDER_BACKUP_LACKS
    out = [OLDER_BACKUP_LACKS] if result.get("runtime_folders_included") is False and "restored_into" not in result else []
    items = result.get("not_in_backup")
    if isinstance(items, list) and items:
        out += [NOT_IN_BACKUP_HEADING] + [f"  - {item.get('path')}" + (" (secret)" if item.get("secret") else "") for item in items if isinstance(item, dict)]
    return out


def _secret_reference_lines(result: dict[str, Any]) -> list[str]:
    """The credential names the backup refers to but never holds, in words (the JSON key stays ``missing_secret_refs``)."""
    if "missing_secret_refs" not in result:
        return []
    names = [str(name) for name in result.get("missing_secret_refs") or []]
    return [f"Credentials to set up again on this machine (a backup never holds secrets): {', '.join(names) if names else 'none'}"]


def _restore(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``restore plan`` and ``restore apply``: the usual plain lines, then the left-out files and the full digests."""
    shown = {k: v for k, v in result.items() if k not in ("excluded_files", "missing_secret_refs", "not_in_backup", "runtime_folders_included")}
    return ([f"Result of `forgecommand restore {'apply' if 'restored_into' in result else 'plan'}`:"] + _lines(shown) + _secret_reference_lines(result)
            + _left_out_lines(result) + _not_in_backup_lines(result) + _full_digest_lines(result)), None


def _schedule(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``backup schedule plan|apply|list|remove``: the unit files in full, in words."""
    status = result["status"]
    out = [f"Backup schedule: {status.replace('_', ' ').lower()} ({result.get('name')})"]
    if status == "PLAN" and "service_text" in result:
        out += [f"The unit files go in: {result['unit_folder']}", f"Command the schedule runs: {result['command']}", result["retention"], "",
                f"{result['service_path']}:", result["service_text"].rstrip(), f"{result['timer_path']}:", result["timer_text"].rstrip()]
    elif status == "PLAN":
        out += ["This will stop the timer and delete only these files:"] + [f"  {path}" for path in result["will_stop_and_remove"]] + [result["retention"]]
    elif status == "SCHEDULED" and "schedule" in result:
        out += [f"Runs: {result['schedule']} (systemd calendar time)", f"Command: {result['command']}", f"Timer: {result['timer_state']}; next run: {result['next_run']}",
                f"Unit files: {result['service_path']} and {result['timer_path']}"]
    elif status in ("SCHEDULED", "REMOVED"):
        out += [f"{k}: {result[k]}" for k in ("service_path", "timer_path", "folder", "retention") if result.get(k)] + [f"Removed: {p}" for p in result.get("removed", [])]
    if result.get("health") == "HEALTHY":
        out.append("Health: healthy")
    elif result.get("health") == "DEGRADED":
        out += ["Health: degraded"] + [f"- {cause}" for cause in result.get("causes") or []]
    if "plan_digest" in result:
        out.append(f"Plan digest in full: {result['plan_digest']}")
    return out, list(result.get("next") or [])


def _backup(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if "status" in result and result["status"] in ("PLAN", "SCHEDULED", "REMOVED", "INCOMPLETE", "NOT_SCHEDULED") and "name" in result and "backup" not in result:
        return _schedule(result)
    if "verified" in result:
        ok = bool(result["verified"])
        out = [f"Backup {'verified' if ok else 'NOT verified'}: {result.get('backup')}"]
        out.append(f"Database schema in the backup: {result.get('schema_version')}")
        out.append(f"Files checked: {result.get('file_count')}")
        out.append(f"Includes configuration files: {scalar('x', result.get('config_included'))}")
        auth = result.get("authentication")
        if isinstance(auth, dict):
            out.append("Authentication: " + ("authenticated with this controller's backup key" if auth.get("authenticated")
                                              else f"NOT authenticated ({auth.get('reason') or 'no reason recorded'})"))
        for key, words in (("database_sha256", "Database digest"), ("manifest_sha256", "Manifest digest")):
            if result.get(key):
                out.append(f"{words}: {digest(str(result[key]))}")
        out += _left_out_lines(result)
        out += _not_in_backup_lines(result)
        out += _full_digest_lines(result)
        return out, ([] if ok else ["This backup did not verify; do not restore from it. Make a new one: forgecommand backup create"])
    if "backup" in result and isinstance(result["backup"], str):
        out = [f"Backup written to: {result['backup']}"]
        if result.get("schema_version") is not None:
            out.append(f"Database schema in the backup: {result['schema_version']}")
        if "config_included" in result:
            out.append(f"Includes configuration files: {scalar('x', result['config_included'])}")
        held = result.get("runtime_folders")
        if isinstance(held, dict):
            out.append(f"Also holds: {held.get('requests', 0)} request record files, {held.get('documents', 0)} attached files and {held.get('skills', 0)} skill files")
        out.append("No password, token or key is copied in readable form. The backup does hold password hashes, digests of sign-in tokens and all work text, "
                   "so store it as you would store the controller's data." + (" It lists which secret references it left out." if result.get("excluded_secret_refs") else ""))
        if result.get("config_included") is False:
            out.append("The configuration was not included (add --include-config to include it); a restore onto a new volume or folder then needs the old install's config/ copied by hand.")
        out += _left_out_lines(result)
        out += _not_in_backup_lines(result)
        out += _full_digest_lines(result)
        retention = result.get("retention")
        if isinstance(retention, dict):
            out.append(f"Kept the newest {retention['keep']} scheduled backups in {retention['folder']}.")
            out += [f"Removed (older than the newest {retention['keep']} scheduled): {item['backup']}" for item in retention["removed"]] or ["Removed nothing."]
            out += [f"Kept {item['backup']}: {item['why']}" for item in retention["kept"]]
        return out, [f"Check it: forgecommand backup verify {result['backup']}"] if result.get("name") else None
    raise KeyError("backup")


def _machine_readiness(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    out = [f"machine {result['machine_id']}: {result['summary']}"]
    for line in result["lines"]:
        out.append(f"  {line['category']}: {line['status']} - {line['message']}")
        out.append(f"    next: {line['remediation']}")
    return out, []


_IDENTITY_ROWS = (("served_model_id", "Model served"), ("build", "Build"), ("catalog_digest", "Model catalog"), ("harness_digest", "Server program"), ("config_digest", "Server configuration"))


def _identity_lines(title: str, identity: Any) -> list[str]:
    if not isinstance(identity, dict):
        return [f"{title}: could not be observed"]
    return [f"{title}:"] + [f"  {words}: {digest(str(identity[key])) if _HEX.fullmatch(str(identity.get(key, ''))) else identity.get(key)}" for key, words in _IDENTITY_ROWS if identity.get(key) is not None]


def _problem_lines(problems: Any) -> list[str]:
    return [f"- {item.get('source')}: {item.get('reason')}" for item in (problems or [])[:LIST_LIMIT] if isinstance(item, dict)]


def mc_source_lines(result: dict[str, Any]) -> list[str]:
    from .model_change import source_change_lines
    return source_change_lines(result.get("source_changes") or [])


def _model_observe(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    words = {"UNCHANGED": "nothing changed - the running server shows exactly the recorded identity", "CHANGED": "the running server differs from the recorded identity",
             "UNOBSERVABLE": "the running server's identity could not be observed"}
    state = str(result["status"])
    out = [f"Model observation for endpoint {result['endpoint_id']}: {words.get(state, state.lower())}"]
    out += _identity_lines("Recorded", result.get("recorded"))
    out += _identity_lines("Observed", result.get("observed"))
    out += [f"- {item['summary']}" for item in (result.get("differences") or [])[:LIST_LIMIT]]
    out += [f"- {line}" for line in mc_source_lines(result)]
    if result.get("problems"):
        out += ["Sources that could not be read:"] + _problem_lines(result["problems"])
    return out, None


_MODEL_STATUS = {
    "UNCHANGED": "Nothing changed: the running server shows exactly the recorded identity, so nothing was recorded.",
    "PLAN_WRITTEN": "A model change plan was written. Nothing was changed.", "DECLINED": "You declined. Nothing was changed.",
    "APPLIED": "The change was recorded. Nothing is activated yet, so the endpoint cannot take work until it is qualified.",
    "APPLIED_NOT_QUALIFIED": "The change was recorded, but the new Fleet version is not qualified, so the endpoint cannot take work yet.",
    "APPLIED_NOT_ACTIVATED": "The change was recorded and qualified, but the new Fleet version is not active, so the endpoint cannot take work yet.",
    "ACTIVATED": "The change was recorded, the new Fleet version was qualified, and it is active.",
    "SOURCES_PLAN": "The identity sources would change. Nothing was changed.",
    "SOURCES_CHANGED": "The identity sources were recorded. The server is unchanged, so the Fleet and its qualification are untouched.",
    "ROLLED_BACK": "The previous endpoint configuration and Fleet version are restored.",
    "REVERT_SERVER_FIRST": "Not rolled back: the model server does not show the previous identity. Revert the model server first.",
    "NEEDS_REQUALIFICATION": "Not rolled back yet: the previous qualification can no longer be used.",
    "RESTORED_NOT_ACTIVATED": "The previous configuration is restored, but the previous Fleet version is not active yet.",
}


def _model_change(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    status = str(result["status"])
    out = [_MODEL_STATUS.get(status, f"Model change: {status.lower()}")]
    for key, words in (("endpoint_id", "Endpoint"), ("plan_id", "Plan"), ("plan_path", "Plan file"), ("changed_fleet", "Changed Fleet version")):
        if result.get(key):
            out.append(f"{words}: {result[key]}")
    if result.get("plan_digest"):
        out.append(f"Plan digest: {digest(result['plan_digest'])} (the full value is in the log and in the command below)")
    applied = result.get("applied") if isinstance(result.get("applied"), dict) else (result if result.get("fleet_id") and result.get("backup") else None)
    if isinstance(applied, dict) and applied.get("fleet_id"):
        out.append(f"Next Fleet version: {applied['fleet_id']} (content digest {digest(str(applied.get('manifest_digest', '')))})" + (f"; backup of the configuration: {applied['backup']}" if applied.get("backup") else ""))
    out += [f"- {item['summary']}" for item in (result.get("differences") or [])[:LIST_LIMIT]]
    out += [f"- {line}" for line in mc_source_lines(result)]
    qualification = result.get("qualification")
    if isinstance(qualification, dict):
        roles = qualification.get("roles") or {}
        if qualification.get("result"):
            out.append(f"Requalification: {str(qualification.get('result')).lower()}; roles that passed: {', '.join(roles.get('passed') or []) or 'none'}")
            health = str(qualification["health_failure"]) if qualification.get("health_failure") else None
            if health and roles.get("failed"):
                out.append(f"Health rule: {health}")
            for role, reason in list((roles.get("failed") or {}).items())[:LIST_LIMIT]:
                out.append(f"- {role} failed" + ("" if health and reason == health else f": {reason}"))
        if qualification.get("refused"):
            out.append(f"Requalification refused: {qualification['refused']}")
    activation = result.get("activation")
    if isinstance(activation, dict):
        line = {"ACTIVATED": "the Fleet is active", "DECLINED": "you declined, nothing was activated", "REFUSED": "refused, nothing was activated", "NOT_OFFERED": "not offered"}
        out.append(f"Activation: {line.get(str(activation.get('status')), str(activation.get('status')).lower())}" + (f" ({activation['reason']})" if activation.get("reason") else ""))
    if result.get("controller_words"):
        out.append(str(result["controller_words"]))
    for item in (result.get("previous_qualification_problems") or [])[:LIST_LIMIT]:
        out.append(f"- previous qualification: {item}")
    if result.get("observed") and status in {"REVERT_SERVER_FIRST", "NEEDS_REQUALIFICATION"}:
        out += _identity_lines("Observed now", result["observed"])
    out += _restore_lines(result)
    return out, None


def _restore_lines(result: dict[str, Any]) -> list[str]:
    steps = result.get("restore_steps")
    if not steps:
        return []
    return ["To restore the previous model server, follow these steps in order. You make the changes yourself; ForgeCommand changes nothing on the model server."] + [f"  {number}. {step}" for number, step in enumerate(steps, 1)]


def _model_restore_guide(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    return [f"Restore guide for endpoint {result['endpoint_id']}, change {result['plan_id']}", *_restore_lines(result)], []


def _model_history(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    changes = result.get("changes") or []
    out = [f"Model changes recorded{' for endpoint ' + str(result['endpoint_id']) if result.get('endpoint_id') else ''}: {result.get('count', len(changes))}"]
    for item in changes[:LIST_LIMIT]:
        what = f"served model {item.get('from_model')} -> {item.get('to_model')}" if item.get("event") == "change" else f"rolled back from {item.get('from_model')} to {item.get('to_model')}"
        out.append(f"- {when(str(item.get('occurred_at', '')))}: endpoint {item.get('endpoint_id')} {item.get('event')} ({what}), by {item.get('actor')}, Fleet {item.get('previous_fleet_id')} -> {item.get('next_fleet_id')}, plan {item.get('plan_id')}")
    if len(changes) > LIST_LIMIT:
        out.append(f"- and {len(changes) - LIST_LIMIT} more; full list in the log")
    return out, None


# --- Stage 14 renderers (D-019): daily-flow output ------------------------------------------------------------------------
ATTENTION_COMMAND = "forgecommand attention"
_ATTENTION_WORDS = {"NEEDS_OPERATOR_ACTION": "needs you", "BLOCKED": "blocked", "FAILED": "failed", "DEGRADED": "degraded"}
_DECISION_STATES = ("HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED")
_ACTION_STATES = {_ops.NEEDS_OPERATOR_ACTION, _ops.BLOCKED, _ops.FAILED}


def _words(value: Any) -> str:
    return str(value).lower().replace("_", " ")


# Stored event names whose words are not the name itself in lower case (the name keeps its spelling).
_EVENT_WORDS = {"TASK_CHECKS_NORMALISED": "task checks normalized"}


def _plural(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else (many or one + 's')}"


def _attention_pointer(count: int, command: str = ATTENTION_COMMAND) -> str:
    return f"{_plural(count, 'item needs', 'items need')} your attention - run `{command}`"


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _plain(value: Any) -> str:
    """Text a machine or a model wrote, with every control character (a terminal escape, a bell, a carriage return) replaced by a space before it reaches a terminal."""
    return _CONTROL.sub(" ", str(value if value is not None else ""))


def _short(value: Any, limit: int = 100) -> str:
    text = " ".join(_plain(value).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _whole(value: Any) -> str:
    """Text a person copies and runs (a command, a path), never cut: control characters become spaces and white space is folded, nothing else changes."""
    return " ".join(_plain(value).split())


def _attempts_words(used: Any, allowed: Any, stranded: Any = None) -> str:
    from . import stopped_work
    return stopped_work.attempts_words(used, allowed, stranded)


def _state_label(state: str, settled: bool = False, stranded: Any = None) -> str:
    """The state in words; a task a person approved in SHADOW mode reads as approved and not merged, never as waiting for approval; rework with nothing queued waits for the person."""
    if state == "REWORK" and stranded:
        return "waiting for you"
    return "approved, not merged (SHADOW mode)" if settled or state == "APPROVED_NOT_MERGED" else _words(state)


def _count_words(counts: dict[str, int], stranded: Any = None) -> list[str]:
    """``"2 ready"``-style pieces of a count by state, in the words `task list` uses: of the REWORK tasks, ``stranded`` (a count) read "waiting for you"; counts that share a label are added."""
    waiting = int(stranded) if isinstance(stranded, int) and not isinstance(stranded, bool) and stranded > 0 else 0
    by_label: dict[str, int] = {}
    for state, n in sorted(counts.items()):
        if state == "REWORK" and waiting:
            moved = min(waiting, int(n))
            if moved:
                by_label[_state_label(state, stranded=True)] = by_label.get(_state_label(state, stranded=True), 0) + moved
            n = int(n) - moved
            if n <= 0:
                continue
        by_label[_state_label(state)] = by_label.get(_state_label(state), 0) + int(n)
    return [f"{n} {label}" for label, n in by_label.items()]


def _task_state_lines(rows: list[Any], *, goal: bool) -> tuple[list[str], list[str]]:
    """(one line per task, the actions they need).  Tasks waiting for a person collapse into one pointer to `attention`."""
    out, todo, decisions, approved = [], [], 0, []
    for row in rows[:LIST_LIMIT * 5]:
        task_id, state = str(row["task_id"]), str(row["state"])
        settled = state in _DECISION_STATES and bool(row.get("approval_recorded"))   # F-086: a SHADOW approval is recorded; the task stays in this state
        item = _ops.classify_task(task_id, state, row.get("updated_at"), approval_recorded=settled, change_set=row.get("change_set"), stranded=row.get("stranded_rework"),
                                  attempts_spent=_ops.attempts_spent_of(row))
        line = f"- {task_id}: {_state_label(state, settled, row.get('stranded_rework'))}{' (part of a set decided together)' if row.get('change_set') and not settled else ''}"
        if goal and row.get("objective"):
            line += f" - {_short(row['objective'], 70)}"
        if row.get("risk_class"):
            line += f" (risk {_words(row['risk_class'])})"
        out.append(line)
        if row.get("waiting_words"):      # HO-RUN-12: a ready task no model here can take says what to do
            todo.append(f"Task {task_id}: {row['waiting_words']}")
        elif settled:
            approved.append(task_id)
        elif state in _DECISION_STATES:
            decisions += 1
        elif item["state"] in _ACTION_STATES:
            todo.append(f"Task {task_id}: {item['reason']} Run: {item['next_action']}")
    if len(rows) > LIST_LIMIT * 5:
        out.append(f"- and {len(rows) - LIST_LIMIT * 5} more; full list in the log")
    if decisions:
        todo.insert(0, f"{_plural(decisions, 'task is', 'tasks are')} waiting for your decision - run `{ATTENTION_COMMAND}`")
    if approved:
        todo.append(f"{len(approved)} approved in SHADOW mode (on their branches; nothing was merged; `forgecommand task show {approved[0]}` says where)")
    return out, todo


def _tasks(result: Any) -> tuple[list[str], list[str] | None]:
    rows = [dict(row) for row in result]
    if not rows:
        return ["There are no tasks."], []
    counts: dict[str, int] = {}
    for row in rows:
        state = "APPROVED_NOT_MERGED" if str(row["state"]) in _DECISION_STATES and row.get("approval_recorded") else str(row["state"])
        counts[state] = counts.get(state, 0) + 1
    stranded = sum(1 for row in rows if str(row["state"]) == "REWORK" and row.get("stranded_rework"))
    lines, todo = _task_state_lines(rows, goal=True)
    return [f"Tasks: {len(rows)} ({', '.join(_count_words(counts, stranded))})", *lines], todo


def _blockers(result: Any) -> tuple[list[str], list[str] | None]:
    rows = [dict(row) for row in result]
    if not rows:
        return ["No task is blocked."], []
    lines, todo = _task_state_lines(rows, goal=True)
    return [f"Blocked or waiting tasks: {len(rows)}", *lines], todo


def _workers(result: Any) -> tuple[list[str], list[str] | None]:
    summary = result if isinstance(result, dict) else {}
    rows = [dict(row) for row in (summary.get("workers", []) if summary else result)]
    show_all = bool(summary.get("showing_all"))
    out: list[str] = []
    if summary:
        out.append(f"Slots in use: {summary['active_worker_count']} of {summary['configured_worker_limit']}")
    live = [row for row in rows if row.get("state") in ("LEASED", "RUNNING", "WAITING_INFERENCE")]
    if not rows:
        out.append("No workers are registered." if show_all else "No worker is running now. To see finished ones too: forgecommand workers list --all")
    elif not show_all and not live:
        out.append("No worker is running now. To see finished ones too: forgecommand workers list --all")
    else:
        out.append(f"{'All workers' if show_all else 'Workers running now'}: {len(rows)}")
    for row in rows[:LIST_LIMIT]:
        line = f"- {row['worker_id']}: {_words(row['state'])}, {row.get('runtime_kind')} on machine {row.get('machine_id') or 'local'}"
        if row.get("task_id"):
            line += f", serving task {row['task_id']}"
            if row.get("lease_expires") and row.get("state") in ("LEASED", "RUNNING", "WAITING_INFERENCE"):
                line += f", lease ends {when(str(row['lease_expires']))}"
        if not row.get("task_id") and row.get("last_seen"):
            line += f", last seen {when(str(row['last_seen']))}"
        out.append(line)
    if len(rows) > LIST_LIMIT:
        out.append(f"- and {len(rows) - LIST_LIMIT} more; full list in the log")
    count = summary.get("attention_count")
    if isinstance(count, int) and not isinstance(count, bool) and count > 0:
        return out, [_attention_pointer(count)]
    if count == 0:
        out += ["", "Nothing needs your attention."]
    return out, []


def _capabilities(result: Any) -> tuple[list[str], list[str] | None]:
    rows = [dict(row) for row in result]
    if not rows:
        return ["No worker capability has been observed yet."], ["Observe them: forgecommand capabilities --refresh"]
    out, todo = [f"Worker capabilities: {len(rows)}"], []
    for row in rows[:LIST_LIMIT]:
        usable = row.get("availability") == "AVAILABLE" and bool(row.get("dispatchable"))
        gate = row.get("work_gate")
        verdict = ("can take work" if usable and not gate else f"cannot take work yet ({gate})" if usable else "cannot take work now")
        label = capability_label(row["capability_id"])
        out.append(f"- {label}: {_words(row.get('availability'))}, {verdict}; "
                   f"{row.get('slot_count')} slot(s), {row.get('current_load')} in use; model {row.get('model_identity')}; "
                   f"observed {when(str(row.get('observed_at')))}")
        if usable and gate:
            todo.append(f"{label} is healthy but policy requires qualified dispatch: {gate}. Run `forgecommand qualification run` for it, then activate the Fleet it prints")
        elif not usable:
            todo.append(f"{label} cannot take work: run `forgecommand capabilities --refresh`, then `forgecommand doctor` if it stays unavailable")
    if len(rows) > LIST_LIMIT:
        out.append(f"- and {len(rows) - LIST_LIMIT} more; full list in the log")
    return out, todo


def _approved_lines(approval: dict[str, Any]) -> list[str]:
    """The settled-approval facts for `task show`: who and when (never the reason), and where the approved change is."""
    mode = " (SHADOW mode: the approval is recorded and nothing was merged)" if approval.get("rollout_mode") == "SHADOW" else ""
    out = [f"Approved: by {_short(approval.get('approved_by'), 80)} at {when(str(approval.get('approved_at')))}{mode}"]
    if approval.get("branch"):
        commit = f", commit {str(approval['commit'])[:12]}" if approval.get("commit") else ""
        out.append(f"Where the change is: branch {approval['branch']}{commit}")
        if approval.get("checkout"):
            out.append(f"Repository checkout: {approval['checkout']}")
        elif approval.get("controller_worktree"):
            out.append(f"No local checkout is registered; the branch is in the controller's worktree: {approval['controller_worktree']}")
        else:
            out.append("No local checkout is registered for this repository; the branch lives in the controller's worktree.")
    else:
        out.append("Where the change is: no branch is recorded for this task.")
    return out


def _built_on_lines(result: dict[str, Any]) -> list[str]:
    """What a step was started from when it builds on earlier steps (D-042), and the set of group work it belongs to (D-041), in plain words."""
    out: list[str] = []
    member = result.get("change_set") if isinstance(result.get("change_set"), dict) else None
    if member:
        out.append(f"Part of the work set {member.get('set_id')} across the repository group {member.get('group_id')}: one decision covers every repository's change "
                   f"(forgecommand changeset show {member.get('set_id')}).")
    built = [item for item in (result.get("built_on") or []) if isinstance(item, dict)]
    if built:
        names = "; ".join(f"{_short(item.get('title'), 60) or item.get('task_id')} (branch {item.get('branch') or 'not recorded'})" for item in built[:LIST_LIMIT])
        out.append(f"Built on the change of earlier steps: {names}")
        if result.get("own_branch"):
            out.append(f"This step's own branch, {result['own_branch']}, holds all of them as well as its own change; its own change is what the review shows.")
    return out


def _who(actor: Any) -> str | None:
    """Who a recorded actor is, in words: a stored principal never reaches the screen."""
    value = str(actor or "").strip()
    if not value or value in {"None", "unknown"}:
        return None
    match = re.fullmatch(r"local[:-]uid[:-](\d+)", value)
    if match:
        return f"a local account on this machine (user id {match.group(1)})"
    if re.match(r"session[:-]", value):
        return "a person signed in with a password"
    match = re.fullmatch(r"machine[:-](.+)", value)
    return f"the machine {match.group(1)}" if match else value


def _task_detail_lines(detail: Any) -> list[str]:
    """What an administrator's web read of the task adds, in short lines (``task show`` without ``--json``).  Nothing is said about what is not recorded."""
    if not isinstance(detail, dict) or detail.get("unavailable"):
        return []
    def known(value: Any) -> bool:
        return value not in (None, "", [], {})
    out: list[str] = []
    project, step = detail.get("project"), detail.get("step")
    if isinstance(project, dict) and known(project.get("name")):
        out.append(f"Project: {_short(project['name'], 200)} ({_words(project.get('state'))})")
    if isinstance(step, dict) and known(step.get("name")):
        out.append(f"Step: {_short(step['name'], 200)}" + (f" (plan {step['plan_id']})" if known(step.get("plan_id")) else ""))
    holds = detail.get("holds") if isinstance(detail.get("holds"), dict) else {}
    hold = holds.get("task") if isinstance(holds.get("task"), dict) else None
    if hold is not None and (who := _who(hold.get("actor"))):
        out.append(f"Held by: {_short(who, 200)}")
    pause = holds.get("work_project") if isinstance(holds.get("work_project"), dict) else None
    if pause is not None:
        out.append("The project is paused." + (f" Reason: {_short(pause['reason'], 200)}" if known(pause.get("reason")) else ""))
    if holds.get("repository_paused") is True:
        out.append("This repository is paused.")
    problem = detail.get("problem") if isinstance(detail.get("problem"), dict) else {}
    stopped, refused = problem.get("stopped"), problem.get("refused_action")
    if isinstance(stopped, dict):
        for label, name in (("Why it stopped", "cause_label"), ("What happened", "what"), ("Reason", "why"), ("Failing check", "failing_check")):
            if known(stopped.get(name)):
                out.append(f"{label}: {_short(stopped[name], 300)}")
    if isinstance(refused, dict):
        did = "failed" if refused.get("outcome") == "failed" else "was refused"
        out.append(f"Last action that did not go through: {_words(str(refused.get('intent_type')).replace('.', ' '))} {did}." + (f" {_short(refused['reason'], 300)}" if known(refused.get("reason")) else ""))
    following = detail.get("next") if isinstance(detail.get("next"), dict) else {}
    steps = [str(item) for item in following.get("help") or []]
    if not steps and hold is not None and known(hold.get("next_step")):
        steps = [str(hold["next_step"])]
    out.extend(f"Next step: {_short(item, 300)}" for item in steps[:LIST_LIMIT])
    if known(following.get("command")):
        out.append(f"Command: {_whole(following['command'])}")
    scope = detail.get("write_scope") if isinstance(detail.get("write_scope"), dict) else {}
    if scope.get("items"):
        out.append("Files it may write: " + ", ".join(_short(item, 100) for item in scope["items"][:LIST_LIMIT]) + (" (the list is cut short)" if scope.get("truncated") else ""))
    files = detail.get("files") if isinstance(detail.get("files"), dict) else {}
    for item in (files.get("items") or [])[:LIST_LIMIT]:
        out.append(f"File location: {_short(item.get('label'), 60)}: {_whole(item.get('path'))}")
    if files.get("truncated"):
        out.append("The list of file locations is cut short.")
    return out


_WRITE_OUTSIDE_SCOPE_MEANS = "The worker asked to write outside its file scope and the runtime refused, so the controller ended the run. A person must decide what happens next."


def _task_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    task_id, state = str(result["task_id"]), str(result["state"])
    queued = result.get("queued_reason") if isinstance(result.get("queued_reason"), dict) else None
    approval = result.get("approval") if isinstance(result.get("approval"), dict) and state in _DECISION_STATES else None
    member = result.get("change_set") if isinstance(result.get("change_set"), dict) else None
    item = _ops.classify_task(task_id, state, result.get("updated_at"), queued_reason=queued, approval_recorded=approval is not None, change_set=None if member is None else member.get("set_id"),
                           stranded=result.get("stranded_rework"), attempts_spent=_ops.attempts_spent_of(result))
    detail_problem = (result.get("detail") or {}).get("problem") if isinstance(result.get("detail"), dict) else None
    detail_stopped = detail_problem.get("stopped") if isinstance(detail_problem, dict) else None
    if state == "STALLED" and isinstance(detail_stopped, dict) and detail_stopped.get("cause") == _stopped_work.RUNTIME_WRITE_OUTSIDE_SCOPE:
        item = {**item, "reason": _WRITE_OUTSIDE_SCOPE_MEANS}      # FUN-10: the worker was stopped by a refused write, not by silence
    out = [f"Task {task_id}: {_state_label(state, False, result.get('stranded_rework')) if state == 'REWORK' else _words(state)}", f"Goal: {_short(result.get('objective'), 300)}", f"Repository: {result.get('repository_id')}",
           f"Risk: {_words(result.get('risk_class'))}", f"Attempts used: {_attempts_words(result.get('current_attempt'), result.get('attempt_limit'), result.get('stranded_rework'))}",
           f"Created: {when(str(result.get('created_at')))}", f"Last changed: {when(str(result.get('updated_at')))}",
           f"What this means: {queued['words'] if queued and queued.get('words') else item['reason']}"]
    hold = result.get("hold") if isinstance(result.get("hold"), dict) else None
    if hold is not None:      # FC-22.3: a person's hold, in words (the mode says what became of the step that was running)
        how = "the running step was interrupted and its partial work kept" if hold.get("mode") == "INTERRUPT" else "the running step, if any, finishes"
        who, lifts = ("a plan template", "an administrator releases the plan") if _task_holds.is_template_high_risk(hold) else ("a person", "a person releases the hold")
        out.append(f"Held by {who} since {when(str(hold.get('since')))}: no new step starts until {lifts} ({how})."
                   + (f" Reason given: {_short(hold.get('reason'), 200)}" if hold.get("reason") else ""))
    out.extend(_task_detail_lines(result.get("detail")))
    out.extend(_built_on_lines(result))
    failed = result.get("acp_failed_runtimes") or []
    if failed:
        out.append(f"Failed worker runtimes: {len(failed)}")
        for failure in failed[:LIST_LIMIT]:
            out.append(f"- {failure.get('runner_id')} (attempt {failure.get('attempt_id')}): {_short(failure.get('reason') or 'no reason recorded', 200)} "
                       "(runtime output is evidence, not a decision)")
    todo: list[str] = []
    if approval is not None:
        out.extend(_approved_lines(approval))
        commands = [str(command) for command in approval.get("commands") or []]
        if len(commands) == 2:
            todo.append(f"Look at the change: {commands[0]}")
            todo.append(f"Take it into the repository yourself (the controller never merges in SHADOW mode; this is your own action): {commands[1]}")
        elif approval.get("branch"):
            todo.append("No local checkout is registered for this repository, so the commands to look at and take the change cannot be given here; "
                        "the branch lives in the controller's worktree")
    elif state in _DECISION_STATES and member is not None:
        todo.append(f"This step is decided together with the rest of its set of work - run `forgecommand changeset show {member.get('set_id')}` (or `{ATTENTION_COMMAND}`)")
    elif state in _DECISION_STATES:
        todo.append(f"This task is waiting for your decision - run `{ATTENTION_COMMAND}` (or `forgecommand task approve {task_id}`)")
    elif item["state"] != _ops.HEALTHY and item["state"] != _ops.WAITING:
        todo.append(f"{item['reason']} Run: {item['next_action']}")
    action = (queued or {}).get("action")
    if isinstance(action, dict) and action.get("command"):
        todo.append(f"{action['label']} when you are ready: {action['command']}")
    out.append(f"Follow its whole history: forgecommand trace {task_id}")
    return out, todo


def _trace(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    task = result["task"]
    operator = result.get("operator_state") or {}
    out = [f"Trace of task {task['task_id']}: {_words(task['state'])}", f"Repository: {task.get('repository_id')}; risk {_words(task.get('risk_class'))}; "
           f"attempt {task.get('current_attempt')} of {task.get('attempt_limit')}"]
    if operator:
        out.append(f"What this means: {operator.get('reason')}")
    for label, key in (("Attempts", "attempts"), ("Retry decisions", "retry_decisions"), ("Automated reviews", "review_decisions"),
                       ("Result transfers", "result_transfers"), ("Integration jobs", "integration_jobs"), ("Publication intents", "publication_intents")):
        out.append(f"{label}: {len(result.get(key) or [])}")
    for attempt in (result.get("attempts") or [])[:LIST_LIMIT]:
        out.append(f"- attempt {attempt.get('attempt_number')}: {_words(attempt.get('status'))}"
                   + (f", candidate {str(attempt['result_commit_sha'])[:12]}" if attempt.get("result_commit_sha") else ""))
    numbers = {attempt.get("attempt_id"): attempt.get("attempt_number") for attempt in (result.get("attempts") or []) if isinstance(attempt, dict) and attempt.get("attempt_id")}
    for review in (result.get("review_decisions") or [])[:LIST_LIMIT]:
        number = numbers.get(review.get("attempt_id"))      # each review names the attempt it judged, so an earlier attempt's review is never read as the newest one's
        out.append(f"- review{f' of attempt {number}' if number is not None else ''}: {_words(review.get('decision'))} ({_words(review.get('mode'))}, independence {_words(review.get('independence_basis'))})"
                   + (", needs a person" if review.get("human_gated") else ""))
    for job in (result.get("integration_jobs") or [])[:LIST_LIMIT]:
        out.append(f"- integration: {_words(job.get('status'))}" + (f", commit {str(job['integration_sha'])[:12]}" if job.get("integration_sha") else ""))
    for intent in (result.get("publication_intents") or [])[:LIST_LIMIT]:
        out.append(f"- publication {intent.get('intent_id')}: {_words(intent.get('root_receipt_state'))}")
    events = result.get("audit_events") or []
    out.append(f"Audit events shown: {len(events)}" + (" (older events are in the log)" if result.get("audit_events_truncated") else ""))
    for event in events[-5:]:
        out.append(f"- {when(str(event.get('occurred_at')))}: {_EVENT_WORDS.get(str(event.get('event_type'))) or _words(event.get('event_type'))} by {event.get('actor')}")
    todo: list[str] = []
    if str(task["state"]) in _DECISION_STATES:
        todo.append(f"This task is waiting for your decision - run `{ATTENTION_COMMAND}`")
    elif operator.get("state") in _ACTION_STATES:
        todo.append(f"{operator.get('reason')} Run: {operator.get('next_action')}")
    for note in (result.get("failure_remediation") or [])[:3]:
        if isinstance(note, dict) and note.get("remediation"):
            todo.append(str(note["remediation"]))
    return out, todo


def _review_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    attempt = str(result["attempt_id"])
    decision = result.get("review_decision")
    if not isinstance(decision, dict):
        return [f"No review decision is recorded for attempt {attempt}.", str(result.get("note") or "")], []
    words = {"PASS": "the reviewer passed the change", "REWORK": "the reviewer asked for rework", "ESCALATE": "the reviewer could not decide and left it to a person"}
    out = [f"Review of attempt {attempt}: {words.get(str(decision.get('decision')), _words(decision.get('decision')))}",
           f"Mode: {_words(decision.get('mode'))}; independence: {_words(decision.get('independence_basis'))}",
           f"Needs a person: {scalar('x', bool(decision.get('human_gated')))}"]
    if decision.get("reviewer_served_model_id"):
        out.append(f"Reviewer model (as recorded): {decision['reviewer_served_model_id']}")
    if decision.get("failure_class"):
        out.append(f"Failure class: {_words(decision['failure_class'])}")
    findings = [str(item) for item in (decision.get("findings") or [])]
    if findings:
        out.append("Reviewer's reasons (the reviewer's own words, shown as evidence):")
        out += [f"- {_short(item, 300)}" for item in findings[:5]]
    out.append(f"Recorded: {when(str(decision.get('created_at')))}")
    if result.get("decision_digest"):
        out.append(f"Decision digest: {digest(str(result['decision_digest']))}")
    todo = [f"The reviewer left this to you - run `{ATTENTION_COMMAND}`"] if decision.get("human_gated") or decision.get("decision") == "ESCALATE" else []
    return out, todo


_FLEET_REASONS = {"FLEET_INACTIVE": "the Fleet is not active", "UNQUALIFIED_NO_REQUIRED_SUITE": "no qualification suite is required for this role, so it cannot be trusted",
                  "QUALIFICATION_SNAPSHOT_UNAVAILABLE": "the qualification recorded at activation can no longer be used"}


def _reason_words(code: str) -> str:
    if code.startswith("MISSING_FRESH_PASS:"):
        return f"no fresh passing qualification for suite {code.split(':', 1)[1]}"
    return _FLEET_REASONS.get(code, _words(code))


def _fleet_status(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    state = str(result["activation"])
    fleet = str(result["fleet_id"])
    state_words = {"ACTIVE": "active", "INACTIVE": "not active", "INVALIDATED": "was active but its activation is no longer valid"}.get(state, _words(state))
    out = [f"Fleet {fleet}: {state_words}",
           f"Version digest: {digest(str(result.get('manifest_digest')))}"]
    todo: list[str] = []
    for capability, info in sorted((result.get("capabilities") or {}).items())[:LIST_LIMIT]:
        label = capability_label(capability)
        shown = label if label == str(info.get("endpoint_id")) else f"{label} (endpoint {info.get('endpoint_id')})"
        out.append(f"- {shown}: {_words(info.get('availability'))}")
        for role, role_info in sorted((info.get("roles") or {}).items()):
            reasons = ", ".join(_reason_words(code) for code in role_info.get("reason_codes") or [])
            out.append(f"    {role.replace('_', ' ')}: {_words(role_info.get('availability'))}" + (f" - {reasons}" if reasons else ""))
        if info.get("availability") != "AVAILABLE" and info.get("endpoint_id"):
            todo.append(f"Requalify endpoint {info['endpoint_id']}: {oc.qualification_run_command(None, str(info['endpoint_id']), fleet)}")
    if result.get("logical_only"):
        out.append("This shows what the Fleet allows; capacity and dispatch are decided separately by the controller.")
    for code, items in sorted((result.get("reasons") or {}).items())[:LIST_LIMIT] if isinstance(result.get("reasons"), dict) else []:
        out.append(f"- {code}: {', '.join(_reason_words(str(item)) for item in items)}")
    return out, todo


_RECEIPT_WORDS = {"PENDING": "complete locally, not published yet", "RECORDED": "you confirmed publication; not independently verified yet",
                  "VERIFIED": "verified: the expected branch was observed at the approved commit", "DIVERGED": "the remote shows a different commit than approved",
                  "UNKNOWN": "the remote state could not be verified"}


def _publication_status(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    intent, receipt, command_state = str(result["intent_id"]), str(result["receipt_state"]), str(result["command_state"])
    out = [f"Publication {intent}: {_RECEIPT_WORDS.get(receipt, _words(receipt))}", f"Remote and branch: {result.get('expected_remote')} {result.get('expected_ref')}",
           f"Approved commit: {str(result.get('integration_sha'))[:12]} (based on {str(result.get('base_sha'))[:12]})",
           f"Records in the chain: {len(result.get('chain_ids') or [])}",
           "Commands: " + {"ACTIVE": "still usable", "EXPIRED": "expired", "INVALIDATED": "no longer valid because local facts changed"}.get(command_state, _words(command_state)),
           "Published by ForgeCommand: no (publishing is always manual)"]
    out += [f"- {reason}" for reason in (result.get("invalidation_reasons") or [])[:LIST_LIMIT]]
    if result.get("message"):
        out.append(str(result["message"]))
    todo: list[str] = []
    if receipt in {"PENDING", "RECORDED", "UNKNOWN"} and command_state == "ACTIVE":
        todo.append(f"{'Publish it' if receipt == 'PENDING' else 'Verify it'}: forgecommand publication publish {intent}")
    elif receipt != "VERIFIED" and command_state != "ACTIVE":
        todo.append("The commands can no longer be used; plan the publication again before publishing.")
    elif receipt == "DIVERGED":
        todo.append("Compare the remote branch with the approved commit before doing anything else.")
    return out, todo


def _publication_commands(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    intent = str(result["intent_id"])
    out = [f"Commands to publish {intent} - ForgeCommand will not run them; you run them yourself:", ""]
    out += [f"  {line}" for line in str(result.get("posix") or "").splitlines()]
    return out, [f"After you have run them: forgecommand publication publish {intent}"]


def _publication_publish(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    out = [f"Publication {result['intent_id']}: {_words(result.get('status'))}"]
    if result.get("message"):
        out.append(str(result["message"]))
    if result.get("commit"):
        out.append(f"Commit: {str(result['commit'])[:12]}")
    verification = result.get("verification")
    if isinstance(verification, dict) and verification.get("idempotent_replay"):
        out.append("This repeated an earlier request, so nothing new was recorded.")
    return out, [str(line) for line in result.get("next") or []]


_SETUP_WORDS = {"APPLIED": "the setup plan was applied", "ALREADY_APPLIED": "this setup plan was already applied; nothing changed",
                "ROLLED_BACK": "the setup changes were rolled back", "ALREADY_ROLLED_BACK": "the setup was already rolled back; nothing changed",
                "ROLLBACK_INCOMPLETE": "the rollback did not finish"}


_SCOPE_WORDS = {
    "read": "read: see the dashboard and every status page (it cannot change anything)",
    "control:switch": "control:switch: pause, resume, drain, or stop dispatch",
    "task:review": "task:review: record human review decisions",
    "task:cancel": "task:cancel: cancel tasks",
    "work:submit": "work:submit: describe work in plain English, read the plan, and confirm or discard it",
    "machine:abandon": "machine:abandon: abandon a stuck machine run",
    "machine:approve": "machine:approve: approve or refuse a machine that enrolled and is waiting",
    "machine:restart-service": "machine:restart-service: ask for a declared model service on a remote machine to be restarted",
    "adapter:lifecycle": "adapter:lifecycle: turn worker adapters on or off (a signed-in administrator session can; turning one on needs a fresh confirmation)",
    "publication:approve": "publication:approve: approve and record publication",
    "admin:tokens": "admin:tokens: manage access tokens",
    "fleet:requalify": "fleet:requalify: requalify the active Fleet's models and activate the new qualification from the dashboard",
}
_TOKEN_STATUS_WORDS = {"ACTIVE": "active", "EXPIRED": "expired", "REVOKED": "revoked"}


def _token_issue(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """The one place a token is shown, and only once; the JSON log redacts it."""
    token, token_id = str(result["token"]), str(result["token_id"])
    scopes = [str(item) for item in result.get("scopes") or []]
    out = ["Access token created. Copy it now: it is shown only once and cannot be recovered.", "",
           f"    {token}", "",
           f"Issued to: {result.get('principal_id')} ({result.get('principal_kind')})",
           "What it allows:"]
    out += [f"  - {_SCOPE_WORDS.get(scope, scope)}" for scope in scopes]
    acts = sorted(set(scopes) & {"control:switch", "task:review", "task:cancel", "work:submit", "fleet:requalify"})
    out += [f"Expires: {when(str(result['expires_at']))}", f"Token ID: {token_id} (use this to revoke it)", ""]
    if result.get("token_link"):   # a link can be copied or tapped where a QR code cannot be scanned (for example on the same phone)
        out += [f"Sign-in link: {result['token_link']}", ""]
    if result.get("token_qr"):
        shows = str(result.get("token_qr_shows") or "the token")
        out += [f"Or scan this with the device's camera to sign in (the code holds {shows}); it is shown only now, like the text above:", "", *str(result["token_qr"]).split("\n"), ""]
        if not result.get("token_link"):
            out += ["The code holds the token only, because the dashboard's address is not known here. Add --origin https://your-dashboard-address to get a sign-in link that a phone camera opens directly.", ""]
    if acts:
        out += ["This token can ACT, not only read: anyone who holds it can use the dashboard's Act panel (" + ", ".join(acts) + ").",
                "Treat it like a password. It works only on the device you paste it into, for this browser tab, and you can revoke it at any time.", ""]
    out += ["How to use it:",
            "  - Dashboard: open the dashboard in your browser and paste the token into the \"Access token\" box.",
            f"  - Command line: curl -H \"Authorization: Bearer {token}\" http://ADDRESS:PORT/health   (replace ADDRESS:PORT with the address the dashboard is served on)"]
    todo = ["Store the token in your password manager now; ForgeCommand keeps only a hash and cannot show it again.",
            f"When it is no longer needed, revoke it: forgecommand token revoke {token_id} --reason \"no longer needed\""]
    return out, todo


def _token_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    tokens = [item for item in result.get("tokens") or [] if isinstance(item, dict)]
    active = [item for item in tokens if item.get("status") == "ACTIVE"]
    out = [f"Access tokens: {len(tokens)} ({len(active)} active)"]
    for item in tokens[:LIST_LIMIT]:
        out.append(f"- {item.get('token_id')}: {item.get('principal_id')} ({item.get('principal_kind')}), "
                   f"{_TOKEN_STATUS_WORDS.get(str(item.get('status')), _words(item.get('status')))}; allows {', '.join(str(x) for x in item.get('scopes') or []) or 'nothing'}; "
                   + ("revoked " + when(str(item["revoked_at"])) if item.get("revoked_at") else "expires " + when(str(item.get("expires_at")))))
    if len(tokens) > LIST_LIMIT:
        out.append(f"... and {len(tokens) - LIST_LIMIT} more; full list in the log")
    return out, []


def _token_grant(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    scope = str(result.get("scope"))
    who = f"token {result['token_id']} ({result.get('principal_id')})"
    status = str(result.get("status"))
    if status == "DECLINED":
        return [f"Nothing was changed: {who} keeps its scopes ({', '.join(result.get('scopes_before') or [])})."], []
    if status == "ALREADY_HELD":
        return [f"{who} already holds the {scope} scope; nothing changed."], []
    out = [f"{who} now holds the {scope} scope.", f"  Before: {', '.join(result.get('scopes_before') or [])}", f"  After:  {', '.join(result.get('scopes_after') or [])}",
           "The device uses it the next time it sends a request; it does not need a new token. The grant is recorded in the audit trail."]
    return out, [f"To take access away later, revoke the token: forgecommand token revoke {result['token_id']} --reason \"no longer needed\""]


_ROLE_NAMES = {"operator": "Operator", "admin": "Admin"}
_LEVEL_DETAIL = {"read": "see requests, plans, progress and results", "edit": "also cancel, clear and retry with directions, and change or discard plans before they start",
                 "review": "also record review findings and ask for changes", "approve": "also confirm plans and approve changed work"}


def _declined(result: dict[str, Any]) -> tuple[list[str], list[str]] | None:
    if result.get("status") == "DECLINED":
        return ["Nothing was changed: you did not answer yes."], []
    return None


def _account_create(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    out = [f"The account {result['name']} was created with the {_ROLE_NAMES.get(str(result.get('role')), str(result.get('role')))} role.",
           "It has no devices yet: a person's devices belong to an account once you attach them."]
    todo: list[str] = []
    if result.get("first_account"):
        out.append("This is the first account, so person-based access is now in force: a device that belongs to no account sees and changes only what it asked for itself.")
        loose = [str(item) for item in result.get("unattached_devices") or []]
        if loose:
            out.append("Devices that belong to nobody yet: " + ", ".join(loose[:LIST_LIMIT]) + ".")
            todo += [f"Attach {name}'s device so it keeps working as before: {command}" for name, command in zip(loose, result.get("attach_commands") or [])]
        else:
            todo.append(f"Give {result['name']} a way to sign in on a device (a one-time setup code): forgecommand account setup-code {shlex.quote(str(result['name']))}")
            todo.append(f"Or issue a token for the person's device, then attach it: {oc.token_issue_command(str(result['name']).lower())}")
    else:
        todo.append(f"Attach {result['name']}'s devices: {_acc.attach_command('reader-phone', str(result['name']))} (example device: list yours with: forgecommand token list)")
    return out, todo


def _account_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    accounts = [item for item in result.get("accounts") or [] if isinstance(item, dict)]
    if not accounts:
        return ["There are no accounts yet, so every signed-in device sees and can change every request."], \
               [f"Create the first account, for yourself: {_acc.example_account_create()}"]
    out = [f"Accounts: {len(accounts)}"]
    for item in accounts[:LIST_LIMIT]:
        devices = ", ".join(str(device) for device in item.get("devices") or []) or "no devices yet"
        shared = [f"{share['project']} ({share['level']})" for share in item.get("shared_with_it") or []]
        out.append(f"- {item.get('name')}: {_ROLE_NAMES.get(str(item.get('role')), item.get('role'))}, {item.get('state')}; devices: {devices}"
                   + ("; shared with it: " + ", ".join(shared[:LIST_LIMIT]) if shared else ""))
    if len(accounts) > LIST_LIMIT:
        out.append(f"... and {len(accounts) - LIST_LIMIT} more; full list in the log")
    loose = [str(device) for device in result.get("unattached_devices") or []]
    todo: list[str] = []
    if loose:
        out.append("Devices that belong to nobody yet (they see only what they asked for themselves): " + ", ".join(loose[:LIST_LIMIT]))
        todo = [f"Attach {device}: {_acc.attach_command(device, str(accounts[0].get('name')))}" for device in loose[:3]]
    return out, todo


def _folder_history(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """The whole summary and the full commit ids: ``--commit`` needs the 40 characters and the summary names the command to run, so none of it is cut."""
    out = [str(result["summary"]), f"Managed copy's main: {result.get('main')}", f"The folder is on: {result.get('head')}"]
    steps = result.get("open_steps") or []
    out += [f"Open step: {item.get('step')} ({_words(item.get('state'))})" for item in steps]
    if result.get("open_steps_more"):
        out.append(f"and {result['open_steps_more']} more open steps")
    return out, []


def _folder_accept_history(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    return [f"The managed copy's main moved from {result.get('from')} to {result.get('to')}." if result.get("from") != result.get("to") else f"The managed copy's files are main ({result.get('to')}) again.",
            str(result["stays"])], []


def _account_attach(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    if result.get("status") == "ALREADY_ATTACHED":
        return [f"{result['device']} already belongs to {result['account']}; nothing changed."], []
    return [f"{result['device']} now belongs to {result['account']}.", f"The requests it asked for are shown as {result['account']}'s on every device of the account; nothing was rewritten."], []


def _account_detach(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    if result.get("status") == "NOT_ATTACHED":
        return [f"{result['device']} did not belong to any account; nothing changed."], []
    return [f"{result['device']} no longer belongs to {result['account']}.", "It now sees and changes only the requests it asked for itself."], \
           [f"To give it back: {_acc.attach_command(str(result['device']), str(result['account']))}"]


def _account_change(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    status, name = str(result.get("status")), result.get("name")
    words = {"UNCHANGED": f"{name} was already like that; nothing changed.", "ROLE_CHANGED": f"{name} is now {_ROLE_NAMES.get(str(result.get('role')), result.get('role'))} (was {_ROLE_NAMES.get(str(result.get('was')), result.get('was'))}).",
             "RENAMED": f"The account {result.get('was')} is now called {name}.", "DISABLED": f"{name} is disabled: its devices are refused until it is enabled again. Nothing was deleted.",
             "ENABLED": f"{name} is enabled again: its devices work as before."}
    todo = [f"To undo: forgecommand account enable {oc._q(str(name))}"] if status == "DISABLED" else []
    return [words.get(status, f"{name}: {status.lower()}")], todo


def _setup_code_issued(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """The one place a setup code is shown, and only once; the JSON log redacts it."""
    if (declined := _declined(result)) is not None:
        return declined
    name, reset = str(result.get("account")), result.get("status") == "RESET"
    out = [f"The password of {name} was reset. Their old password no longer works" + (f" and {result.get('sessions_ended', 0)} sign-in(s) ended." if result.get("sessions_ended") else ".")
           if reset else f"A setup code was issued for {name}.",
           f"Give {name} this one-time setup code now: it is shown only once, works once and expires {when(str(result['expires_at']))}.", "", f"    {result['setup_code']}", ""]
    if result.get("authenticator_cleared"):
        out += [f"Their authenticator was cleared; {name} sets it up again on the Account page after signing in.", ""]
    if result.get("setup_code_link"):   # a link can be copied or tapped where a QR code cannot be scanned (for example on the same phone)
        out += ["Or open this sign-in link on their device; it fills in the code (shown only now, like the code above):", "", f"    {result['setup_code_link']}", ""]
    if result.get("setup_code_qr"):
        shows = str(result.get("setup_code_qr_shows") or "the setup code")
        out += [f"Or let them scan this with another device's camera (the code holds {shows}); it is shown only now:", "", *str(result["setup_code_qr"]).split("\n"), ""]
        if not result.get("setup_code_link"):
            out += ["The QR code holds the setup code only, because the dashboard's address is not known here. Add --origin https://your-dashboard-address to get a sign-in link.", ""]
    out += [f"What happens next: {name} opens the sign-in page, chooses 'Set up with a code', enters the code and picks their own password. You never see or set it."]
    todo = ["Hand the code over privately (in person, or a message only they can read). It cannot be shown again; if it is lost, issue a new one (that replaces this one).",
            f"To see their sign-ins: forgecommand account sessions {oc._q(name)}"]
    return out, todo


def _account_sessions(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    name = str(result.get("account"))
    sessions = [item for item in result.get("sessions") or [] if isinstance(item, dict)]
    out = [f"{name}: {'has a password' if result.get('password') else 'no password yet'}"
           + (", authenticator on" if result.get("authenticator") == "active" else "")
           + (f", a setup code is waiting until {when(str(result['setup_code']['expires_at']))}" if result.get("setup_code") else "")
           + f". Active password sign-ins: {len(sessions)}"]
    for item in sessions[:LIST_LIMIT]:
        out.append(f"- {item.get('device')} from {item.get('address')}: signed in {when(str(item.get('signed_in_at')))}, last used {when(str(item.get('last_seen_at')))}"
                   + (", remembered" if item.get("remembered") else "") + f", ends {when(str(item.get('expires_at')))} at the latest")
    if len(sessions) > LIST_LIMIT:
        out.append(f"... and {len(sessions) - LIST_LIMIT} more; full list in the log")
    return out, ([f"End them all: forgecommand account end-sessions {oc._q(name)}"] if sessions else [f"Give {name} a way to sign in: forgecommand account setup-code {oc._q(name)}"] if not result.get("password") else [])


def _sessions_ended(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    count = int(result.get("sessions_ended") or 0)
    return [f"{count} password sign-in{'s' if count != 1 else ''} of {result.get('account')} ended." if count else f"{result.get('account')} had no password sign-in to end."], []


def _share_change(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    status, project, who = str(result.get("status")), result.get("project"), result.get("account")
    if status == "SHARED":
        level = str(result.get("level"))
        was = f" (it was {result['was']})" if result.get("was") else ""
        return [f"{project} is now shared with {who} at the {level} level{was}.", f"At that level {who} can {_LEVEL_DETAIL.get(level, level)}."], \
               [f"To take it away: forgecommand share revoke --project {oc._q(str(project))} --to {oc._q(str(who))}"]
    if status == "REVOKED":
        return [f"{project} is no longer shared with {who} (they had {result.get('was')} access)."], []
    if status == "NOT_SHARED":
        return [f"{project} was not shared with {who}; nothing changed."], []
    if status == "OWNER_ASSIGNED":
        return [f"{who} is now the owner of {project}."], []
    return [f"{project} was already set up that way for {who}; nothing changed."], []


def _share_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    shares = [item for item in result.get("shares") or [] if isinstance(item, dict)]
    owners = result.get("assigned_owners") or {}
    out = [f"Shared projects: {len(shares)} grant(s)" + (f" for {result['project']}" if result.get("project") else "")]
    for item in shares[:LIST_LIMIT * 3]:
        out.append(f"- {item.get('project')}: {item.get('account')} can {item.get('level')}" + (" (account disabled)" if item.get("state") != "active" else ""))
    if owners:
        out.append("Owners named by an administrator: " + ", ".join(f"{project} -> {name}" for project, name in sorted(owners.items())[:LIST_LIMIT]))
    out.append("Unless named above, a project's owner is the account that created it (an administrator names the owner of an existing project).")
    return out, ([] if shares else [f"Share a project: {_acc.example_share_grant(None, None)}"])


def _emergency_secret(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """The one place the emergency passphrase is shown, and only once; the JSON log redacts it."""
    if (declined := _declined(result)) is not None:
        return declined
    first = result.get("status") == "CREATED"
    out = ["The emergency administrator is set up." if first else "The emergency administrator's passphrase was replaced; the old one no longer works.",
           "Copy the passphrase now: it is shown only once, and ForgeCommand keeps only a hash of it.", "", f"    {result['passphrase']}", ""]
    if result.get("passphrase_qr"):
        out += ["The same passphrase as a QR code, for printing or for storing in a password manager on another device:", "", *str(result["passphrase_qr"]).split("\n"), ""]
    out += ["What it is for: signing in as an administrator when nobody can sign in any other way. It works only in a browser on this workstation, never over the network.",
            f"How to use it: open {result.get('address') or 'http://127.0.0.1:PORT/admin (PORT is the port the controller is started with; the controller is not running now)'} in a browser on this workstation and choose Emergency sign-in."]
    todo = ["Store the passphrase offline now (on paper in a safe place, or in a password manager that is not on this machine). It cannot be shown again.",
            "After any use the passphrase is spent: replace it with `forgecommand admin emergency rotate` before the next use. Every use is recorded and shown as a red notice on Status until an administrator acknowledges it."]
    return out, todo


def _emergency_link(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """The one place an emergency link is shown, and only once; the JSON log redacts it."""
    if (declined := _declined(result)) is not None:
        return declined
    link = str(result["emergency_link_secret"])
    out = ["A one-time emergency sign-in link was issued." + (" The earlier unused link no longer works." if result.get("replaced_earlier_link") else ""),
           f"It works once, and until {when(str(result.get('expires_at')))} ({result.get('minutes')} minutes). It is shown only now; only a digest of it is kept.", "", f"    {link}", ""]
    if result.get("link_form") == "link":
        todo = ["Open the link in a browser that reaches this controller. It signs in as the emergency administrator and the address bar is cleared at once.",
                "Afterward an administrator acknowledges the use: forgecommand admin emergency acknowledge"]
    else:
        out.append("No dashboard address is known, so this is the secret alone. Open the sign-in page of the controller and paste it into the emergency link box, or run this again with --origin https://forge.example.test.")
        todo = ["Open the controller's sign-in page and paste the secret under Emergency link.", "Afterward an administrator acknowledges the use: forgecommand admin emergency acknowledge"]
    return out, todo


def _emergency_status(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if not result.get("set_up"):
        words = [f"A one-time emergency link is outstanding until {when(str(result['link_expires_at']))}." if result.get("link_outstanding") else "No one-time emergency link is outstanding."]
        todo = ["Set it up now: forgecommand admin emergency init"]
        if result.get("waiting_for_acknowledgement"):
            words.append("A use of an emergency link has not been acknowledged yet, so Status shows a red notice to everyone.")
            todo.insert(0, "If you know about that use, acknowledge it: forgecommand admin emergency acknowledge")
        return ["The emergency administrator is not set up.", *words], todo
    out = [f"The emergency administrator is set up (since {when(str(result.get('created_at')))}"
           + (f", passphrase replaced {when(str(result['rotated_at']))}" if result.get("rotated_at") else "") + ").",
           "Its passphrase is spent: it was used and must be replaced before the next use." if result.get("spent") else "Its passphrase is ready to use."]
    out.append(f"Last used: {when(str(result['last_used_at']))}." if result.get("last_used_at") else "It has never been used.")
    out.append(f"A one-time emergency link is outstanding until {when(str(result['link_expires_at']))}." if result.get("link_outstanding") else "No one-time emergency link is outstanding.")
    todo: list[str] = []
    if result.get("waiting_for_acknowledgement"):
        out.append("That use has not been acknowledged yet, so Status shows a red notice to everyone.")
        todo.append("If you know about that use, acknowledge it: forgecommand admin emergency acknowledge")
    if result.get("spent"):
        todo.append("Set a new passphrase: forgecommand admin emergency rotate")
    return out, todo


def _emergency_acknowledge(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    if result.get("status") == "NOTHING_WAITING":
        return ["No use of the emergency administrator was waiting to be acknowledged; nothing changed."], []
    return [f"The use at {when(str(result.get('last_used_at')))} is acknowledged. The red notice on Status is gone; the use stays in the audit trail."], []


def _cloud_state_words(cloud: dict[str, Any]) -> str:
    state, count = str(cloud.get("state")), int(cloud.get("granted_repositories") or 0)
    if state == "locked":
        return "The air-gapped lock is on: every cloud connection is forbidden and cloud connections stay off."
    if state == "unreadable":
        return "The cloud settings could not be read, so cloud connections are treated as off."
    if state == "on":
        return (f"Cloud connections are on. {count} {'repository' if count == 1 else 'repositories'} may use them; every other repository stays local-only."
                if count else "Cloud connections are on, but no repository has been granted cloud access yet, so every repository still works locally only.")
    return "Cloud connections are off. Nothing is sent to an agent command-line tool or a hosted API; planning and review use the local route, or a person."


def _repository_access_lines(repositories: Any) -> list[str]:
    items = [item for item in repositories or [] if isinstance(item, dict)]
    if not items:
        return ["Repositories: none registered yet."]
    out = [f"Repositories: {len(items)}"]
    out += [f"- {item.get('repository_id')}: {item.get('words')}" for item in items[:LIST_LIMIT * 3]]
    if len(items) > LIST_LIMIT * 3:
        out.append(f"... and {len(items) - LIST_LIMIT * 3} more; full list in the log")
    return out


def _cloud_next(cloud: dict[str, Any], repositories: Any) -> list[str]:
    state = str(cloud.get("state"))
    items = [item for item in repositories or [] if isinstance(item, dict)]
    if state == "locked":
        return ["To remove the lock (at the workstation only): forgecommand settings set cloud.air_gapped_lock false"]
    if state == "unreadable":
        return ["Restore the controller database from a backup: forgecommand backup verify, then forgecommand restore"]
    if state == "off":
        return ["To allow cloud connections: forgecommand settings set cloud.connections on"]
    ungranted = [str(item.get("repository_id")) for item in items if not item.get("granted")]
    if ungranted:
        return [f"To let a repository use cloud connections: forgecommand repo cloud grant {oc._q(ungranted[0])}"]
    return []


def _settings_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    version = int(result.get("version") or 0)
    head = (f"Settings version {version}, changed {when(str(result['changed_at']))} by {result.get('changed_by')}." if version
            else "Settings version 0: the built-in defaults. Nothing has been changed yet.")
    values = result.get("settings") or {}
    cloud = result.get("cloud") or {}
    out = [head, "", _cloud_state_words(cloud),
           f"Cloud connections setting: {'on' if values.get('cloud.connections') == 'on' else 'off'}", f"Air-gapped lock: {'on' if values.get('cloud.air_gapped_lock') else 'off'}",
           f"New projects on the request form: {'cloud planning and review is pre-selected' if values.get('cloud.new_projects_default') == 'cloud' else 'cloud is not pre-selected (the person chooses)'}",
           (f"Sign-in with an identity provider: on ({(values.get('sign_in.oidc') or {}).get('label')})" if isinstance(values.get('sign_in.oidc'), dict) else "Sign-in with an identity provider: off"),
           f"Entering a key on the Admin page: {'on (an administrator who is a person can add or rotate a key there)' if values.get('keys.admin_entry') == 'on' else 'off (keys are entered at the workstation)'}",
           f"Key store: {values['keys.openbao'].get('address') if isinstance(values.get('keys.openbao'), dict) else 'none'}", ""]
    if result.get("problem"):
        out += [f"Problem: {result['problem']}", ""]
    out += _repository_access_lines(result.get("repositories"))
    return out, _cloud_next(cloud, result.get("repositories"))


def _setup_setting_list(result: dict[str, Any]) -> tuple[list[str] | None, list[str] | None]:
    """`setup setting list` shows every setting: the generic words stop after LIST_LIMIT rows, which hid keys a person needs.
    Any other `setup setting` result (a plan, a change, a refusal) has no "settings" rows and keeps the generic words."""
    rows = result.get("settings")
    if not isinstance(rows, list):
        return None, None
    out = [f"Controller settings ({len(rows)}):"]
    for row in rows:
        out.extend(_lines([row], 1, 1, "settings"))
    if result.get("note"):
        out += ["", f"{label('note')}: {scalar('note', result['note'])}"]
    return out, None


def _oidc_config_lines(config: dict[str, Any]) -> list[str]:
    return [f"Provider address (issuer): {config.get('issuer')}", f"Client id: {config.get('client_id')}",
            f"The client secret is read from: {config.get('client_secret_source')} (the secret is never stored or shown)",
            f"Button on the sign-in page: Sign in with {config.get('label')}", f"Groups that become Admin: {', '.join(config.get('admin_groups') or []) or 'none'}",
            f"Groups that become Operator: {', '.join(config.get('operator_groups') or []) or 'none'}", f"Claim that holds the groups: {config.get('groups_claim')}",
            f"Scopes asked for: {', '.join(config.get('scopes') or [])}"] + ([f"Private CA file: {config.get('ca_file')}"] if config.get("ca_file") else []) + \
           ([f"Extra hosts the controller may contact: {', '.join(config.get('extra_hosts') or [])}"] if config.get("extra_hosts") else [])


_OIDC_EXAMPLE = ("forgecommand sign-in oidc configure --issuer https://id.example.test --client-id forgecommand --secret systemd:forgecommand-oidc-secret "
                 "--admin-group forgecommand-admins --operator-group forgecommand-operators --label Example")


def _redirect_words(result: dict[str, Any]) -> str | None:
    addresses = [str(item) for item in result.get("redirect_addresses") or [] if item] or ([str(result["redirect_address"])] if result.get("redirect_address") else [])
    if not addresses:
        return None
    return f"Register {'this return address' if len(addresses) == 1 else 'these return addresses'} with the provider: {', '.join(addresses)}"


def _oidc_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if not result.get("readable", True):
        return [f"The stored settings could not be read safely, so sign-in with an identity provider is off. {result.get('problem') or ''}".strip()], \
               ["Restore the controller database from a backup: forgecommand backup verify, then forgecommand restore"]
    if not result.get("configured"):
        return ["Sign-in with an identity provider is off. People sign in with a password or an access token.", "Nothing about an identity provider is assumed until you set one up.",
                _redirect_words(result) or "The return address (your dashboard address followed by /sign-in) is not known yet: no dashboard address is allowed. "
                                           "Allow one by starting the controller with --api-allow-origin https://dashboard.example.test (your own dashboard address); this command then shows it.",
                *([f"A secret file or a private CA file goes directly inside {result['secret_directory']} (a directory only the controller's user can enter)."] if result.get("secret_directory") else [])], \
               [f"To set one up: {_OIDC_EXAMPLE}"]
    out = ["Sign-in with an identity provider is on.", *_oidc_config_lines(result.get("config") or {}), "",
           f"People who have signed in through it: {result.get('people', 0)}. Their role comes from their groups at every sign-in; people in neither group list are refused."]
    out.append(_redirect_words(result) or
               "The return address (your dashboard address followed by /sign-in) is known once the controller runs with --api-allow-origin; register it with the provider.")
    if result.get("secret_directory"):
        out.append(f"A secret file or a private CA file goes directly inside {result['secret_directory']} (a directory only the controller's user can enter).")
    return out, ["To check it again without changing anything: forgecommand sign-in oidc test", "To turn it off: forgecommand sign-in oidc disable"]


def _oidc_steps(result: dict[str, Any]) -> list[str]:
    return [f"- {'OK' if step.get('ok') else 'Problem'}: {step.get('name')}: {step.get('message')}" for step in result.get("steps") or [] if isinstance(step, dict)]


def _oidc_test(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    passed = result.get("ok") is True
    out = ["The test passed. Nothing was saved." if passed else "The test did not pass. Nothing was saved.", *_oidc_steps(result), "", str(result.get("summary") or "")]
    if _redirect_words(result):
        out.append(str(_redirect_words(result)))
    return out, (["To save these settings: forgecommand sign-in oidc configure (with the same options)"] if passed else
                 ["Fix the problem named above, then test again: forgecommand sign-in oidc test"])


def _oidc_change(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    if result.get("status") == "FAILED":
        return ["The settings were not saved because the test did not pass. Nothing was changed.", *_oidc_steps(result)], ["Fix the problem named above, then run the command again."]
    if result.get("status") == "UNCHANGED":
        return [str(note) for note in result.get("notes") or []] or ["Nothing was changed."], []
    out = [f"The settings are now version {result.get('version')} (they were version {result.get('was_version')})."]
    out += [str(line) for line in result.get("lines") or []] + [str(note) for note in result.get("notes") or []]
    if result.get("sessions_ended"):
        out.append(f"Sign-ins ended: {result['sessions_ended']}.")
    if result.get("test"):
        out.append(f"The test passed: {(result.get('test') or {}).get('summary')}")
    if _redirect_words(result):
        out.append(str(_redirect_words(result)))
    return out, (["Check what is set: forgecommand sign-in oidc show"] if result.get("configured") else [])


def _oidc_placed(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    what = "The client secret" if result.get("source") else "The certificate authority file"
    return [f"{what} was placed in {result.get('path')}.", *[str(note) for note in result.get("notes") or []]], [str(line) for line in result.get("next") or []]


def _settings_history(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    versions = [item for item in result.get("versions") or [] if isinstance(item, dict)]
    if not versions:
        return ["The settings were never changed: the built-in defaults apply (cloud connections off, air-gapped lock off, cloud not pre-selected for new projects, no identity provider)."], ["To allow cloud connections: forgecommand settings set cloud.connections on"]
    out = [f"Settings versions (newest first): {len(versions)}"]
    for item in versions:
        changes = "; ".join(item.get("changes") or []) or "no difference"
        out.append(f"- Version {item.get('version')} ({when(str(item.get('changed_at')))}, {item.get('changed_by')}): {changes}. Reason: {item.get('reason')}")
        if not item.get("readable"):
            out.append(f"    Problem: {item.get('problem')}")
    return out, []


def _settings_change(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    cloud = result.get("cloud") or {}
    if result.get("status") == "UNCHANGED":
        return ["The settings already have these values; nothing was changed."] + [str(note) for note in result.get("notes") or []], []
    out = [f"The settings are now version {result.get('version')} (they were version {result.get('was_version')})."]
    out += [str(line) for line in result.get("lines") or []]
    out += [str(note) for note in result.get("notes") or []]
    out += ["", _cloud_state_words(cloud)]
    return out, _cloud_next(cloud, result.get("repositories"))


def _settings_export(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    return [f"The settings (version {result.get('version')}) were written to {result.get('file')}. The file holds no secret.",
            "To change them in bulk: edit the values in the file, then import it. An import is refused if the settings changed after this export."], \
           [f"Import the edited file: forgecommand settings import {oc._q(str(result.get('file')))}"]


def _cloud_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    cloud, repositories = result.get("cloud") or {}, result.get("repositories")
    return [_cloud_state_words(cloud), "", *_repository_access_lines(repositories)], _cloud_next(cloud, repositories)


def _cloud_change(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    cloud = result.get("cloud") or {}
    changed, same = [str(item) for item in result.get("changed") or []], [str(item) for item in result.get("unchanged") or []]
    grant = bool(result.get("grant"))
    if not changed:
        return [f"{', '.join(same[:LIST_LIMIT])}: already {'granted cloud access' if grant else 'local only'}; nothing was changed."], []
    out = [(f"Granted cloud access: {', '.join(changed[:LIST_LIMIT * 3])}." if grant else f"Cloud access revoked, now local only: {', '.join(changed[:LIST_LIMIT * 3])}.")]
    if same:
        out.append(f"Already {'granted' if grant else 'local only'}, so unchanged: {', '.join(same[:LIST_LIMIT])}.")
    out += [str(note) for note in result.get("notes") or []]
    out += [] if grant else [ASSESSMENT_KEEPS_GOING]
    out += ["", _cloud_state_words(cloud)]
    todo = [f"To take it away again: forgecommand repo cloud revoke {' '.join(oc._q(name) for name in changed[:5])}"] if grant else []
    if grant and cloud.get("state") == "off":
        todo.append("Cloud connections are off, so this has no effect yet: forgecommand settings set cloud.connections on")
    return out, todo


def _requalify_status(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``qualification requalify-status``: whether one requalification can renew the qualification, then the current or newest job."""
    eligibility = result.get("eligibility") or {}
    job = result.get("job") or {}
    out = [str(eligibility.get("reason") or ("A requalification can renew the qualification now." if eligibility.get("eligible") else "No requalification is needed or possible now."))]
    if not job:
        out.append("No requalification job is running or recent.")
        return out, ["Start one with `forgecommand qualification requalify-fleet` when the qualification needs renewing."] if eligibility.get("eligible") else []
    out.append(f"Fleet requalification {job.get('job_id', '')}: {job.get('state_words', 'unknown')}.")
    for model in job.get("endpoints") or []:
        roles = model.get("roles") or []
        passed = sum(1 for role in roles if role.get("result") == "PASS")
        out.append(f"  {model.get('endpoint_id')}: {_words(model.get('state'))} ({passed} of {len(roles)} roles passed)")
    if job.get("message"):
        out.append(str(job["message"]))
    if job.get("state") == "READY_TO_ACTIVATE":
        return out, [f"Activate it with `forgecommand agent-tool activate {job.get('job_id')}` at a terminal, or press Activate on the Fleet and qualification card."]
    return out, []


def _requalify_fleet(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if "job" not in result and "state" in result:   # --no-activate prints the job itself, and the job waits for a person
        job_only = result
        out, _ = _requalify_fleet({"job": job_only, "activation": None})
        if job_only.get("state") == "READY_TO_ACTIVATE":
            return out, [f"The requalification waits for a person. Activate it with `forgecommand agent-tool activate {job_only.get('job_id')}` at a terminal, or press Activate on the Fleet and qualification card."]
        return out, None
    job = result.get("job") or {}
    activation = result.get("activation") or {}
    out = [f"Fleet requalification {job.get('job_id', '')}: {job.get('state_words', 'unknown')}."]
    for model in job.get("endpoints") or []:
        roles = model.get("roles") or []
        passed = sum(1 for role in roles if role.get("result") == "PASS")
        out.append(f"  {model.get('endpoint_id')}: {_words(model.get('state'))} ({passed} of {len(roles)} roles passed)" + (f" - {model['reason']}" if model.get("reason") else ""))
    if job.get("message"):
        out.append(str(job["message"]))
    status = str(activation.get("status") or "")
    todo: list[str] = []
    if status == "ACTIVATED":
        out.append(f"Fleet {job.get('fleet_id')} is active with the new qualification.")      # the job's own message above says what happened to the pause
    elif status == "DECLINED":
        out.append("Not activated. The new results are recorded as evidence and the previous Fleet is still active.")
        todo.append("When you are ready, run `forgecommand qualification requalify-fleet` again.")
    elif status == "NOT_OFFERED":
        out.append(str(activation.get("reason")))
    elif job.get("state") in {"FAILED", "CANCELED", "INTERRUPTED"}:
        todo.append("The previous Fleet is still active. Fix the cause named above, then run `forgecommand qualification requalify-fleet` again.")
    return out, todo


def _token_revoke(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if result.get("already_revoked"):
        return [f"Token {result['token_id']} ({result.get('principal_id')}) was already revoked; nothing changed."], []
    return [f"Token {result['token_id']} ({result.get('principal_id')}) is revoked. It stops working on the next request; this cannot be undone."], []


# The listener commands print these whole: a start line, a put-back command and the problems that name one.
_START_LINE_WHOLE = frozenset({"exec_before", "exec_after", "rollback_command", "problems", "restored", "failed", "adopt_note"})


def _worker_listener(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``setup worker-listener``: the listener settings --adopt does not keep come first, each command whole on a line of its own so it can be copied."""
    from .setup_worker_listener import NOT_KEPT_HEADER
    out = ["Result of `forgecommand setup worker-listener`:"]
    notes = result.get("listeners_not_kept")
    if notes:
        out.append(NOT_KEPT_HEADER)
        for note in notes:
            out.append(f"  {note['what']}")
            out.extend(f"    {command}" for command in note["commands"])
    rest = {key: value for key, value in result.items() if key != "listeners_not_kept"}
    return out + _lines(rest, whole=_START_LINE_WHOLE), None


def _flat(value: Any) -> str:
    return " ".join(str(value).split())


def _setup_reset(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """The reset plan and the reset result, one line for each entry.  Digests, device and inode numbers and the service manager's own steps stay in ``--json``."""
    from . import setup_reset
    out = ["Result of `forgecommand setup reset`:"]
    entries = result.get("entries")
    listed = bool(result.get("verbose"))        # without --verbose, the paths an older setup record names that are already gone are counted in one line
    if isinstance(entries, list):       # a plan: every entry gets its own line, with what it is and why it goes or stays
        out.append("Status: PLAN")
        out.append("What reset would do:")
        gone = [entry for entry in entries if setup_reset.is_recorded_gone(entry)]
        for entry in entries:
            if gone and not listed and entry in gone:
                continue
            out.append(f"  {_flat(entry.get('action')):<9} {_flat(entry.get('path'))}  ({_flat(entry.get('what'))}: {_flat(entry.get('reason'))})")
            out += [f"            {_flat(line)}" for line in setup_reset.annotation_lines(entry)]
        if gone and not listed:
            out.append("  " + _flat(setup_reset.gone_line(len(gone), "Add --verbose to list them.")))
        found = [entry.get("action") for entry in entries]
        out.append(f"In total: {found.count('REMOVE')} to remove, {found.count('KEEP')} kept")
        if result.get("data"):
            out.append(f"Data: {_flat(result['data'])}")
        return out, None
    removed, kept, problems = list(result.get("removed") or []), list(result.get("kept") or []), list(result.get("problems") or [])
    if problems:
        out.append(f"Reset did not finish: {len(removed)} removed, {len(kept)} kept, {_plural(len(problems), 'problem', 'problems')}.")
    else:
        out.append(f"Reset finished: {len(removed)} removed, {len(kept)} kept.")
    out += [f"  Removed  {_flat(path)}" for path in removed]
    gone_kept = [item for item in kept if isinstance(item, dict) and setup_reset.is_recorded_gone(item)]
    out += [f"  Kept     {_flat(item.get('path'))}  ({_flat(item.get('reason'))})" for item in kept if isinstance(item, dict) and (listed or item not in gone_kept)]
    if gone_kept and not listed:
        out.append("  " + _flat(setup_reset.gone_line(len(gone_kept), "Add --verbose to list them.")))
    out += [f"  Problem  {_flat(text)}" for text in problems]
    state = result.get("state")
    if isinstance(state, dict) and state.get("set_aside_to"):
        out.append(f"The setup records were set aside to {_flat(state['set_aside_to'])}.")
    if result.get("data"):
        out.append(f"Data: {_flat(result['data'])}")
    return out, None


def _setup_result(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    status = str(result["status"])
    out = [f"Setup: {_SETUP_WORDS.get(status, _words(status))}"]
    record = result.get("record")
    payload = record.get("payload") if isinstance(record, dict) else None
    todo: list[str] = []
    if isinstance(payload, dict):
        artifacts = payload.get("artifacts") or []
        out.append(f"Files written: {len(artifacts)}")
        out += [f"- {item.get('path')}" for item in artifacts[:LIST_LIMIT] if isinstance(item, dict)]
        if payload.get("journal_path"):
            out.append(f"Journal: {payload['journal_path']}")
        if isinstance(record, dict) and record.get("payload_sha256"):
            todo.append(f"To undo this: forgecommand setup rollback --plan PLAN --record RECORD --confirm {record['payload_sha256']}")
    if result.get("plan_digest"):
        out.append(f"Plan digest: {digest(str(result['plan_digest']))}")
    if status == "ROLLBACK_INCOMPLETE":
        todo.append("Check the setup journal named in the log before changing anything else.")
    return out, todo


def _machine_list(result: Any) -> tuple[list[str], list[str] | None]:
    rows = [dict(row) for row in result]
    out, todo = [f"Machines: {len(rows)}"], []
    for row in rows[:LIST_LIMIT]:
        cluster = isinstance(row.get("enrollment"), dict) and row["enrollment"].get("kind") == "KUBERNETES"
        kind = ("this controller host" if row.get("kind") == "controller-host" else "Kubernetes cluster" if cluster else "enrolled, no manifest yet" if row.get("kind") == "enrolled"
                else "imported")
        line = f"- {row['machine_id']}: {row.get('display_name') or 'no name'} ({kind}), {'enabled' if row.get('enabled') else 'disabled'}"
        if row.get("manifest_digest"):
            line += f", manifest {digest(str(row['manifest_digest']))}"
        out.append(line)
        enrolled = row.get("enrollment")
        if isinstance(enrolled, dict):
            out.append(f"    Enrollment: {enrolled.get('status')}; last heard from {enrolled.get('last_contact')}; certificate "
                       f"{'expires ' + when(str(enrolled['certificate_expires_at'])) if enrolled.get('certificate_expires_at') else 'none'}; {_plural(int(enrolled.get('running_jobs') or 0), 'job running', 'jobs running')}")
            if enrolled.get("state") == "QUARANTINED" and enrolled.get("qualification") in {"NONE", "FAILED"}:
                todo.append(f"Machine {row['machine_id']} is waiting for approval: forgecommand machine show --machine-id {row['machine_id']}")
        if row.get("problem"):
            out.append(f"    Problem: {_short(row['problem'], 200)}")
            todo.append(f"Machine {row['machine_id']} has a problem: run `forgecommand machine readiness --machine-id {row['machine_id']}`")
    if len(rows) > LIST_LIMIT:
        out.append(f"- and {len(rows) - LIST_LIMIT} more; full list in the log")
    return out, todo


def _machine_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    machine = str(result["machine_id"])
    out = [f"Machine {machine} ({'this controller host' if result.get('kind') == 'controller-host' else 'imported'})"]
    if result.get("display_name"):
        out.append(f"Name: {result['display_name']}")
    manifest = result.get("manifest")
    if isinstance(manifest, dict):
        out.append(f"Manifest digest: {digest(str(manifest.get('payload_sha256')))}; versions imported: {result.get('manifest_versions')}")
    enrolled = result.get("enrollment")
    if isinstance(enrolled, dict):
        out += _enrolled_lines(enrolled)
    observations = result.get("observations") or []
    out.append(f"Readiness observations: {len(observations)}")
    for item in observations[-LIST_LIMIT:]:
        out.append(f"- {_words(item.get('category'))}: {_words(item.get('outcome'))} (observed {when(str(item.get('observed_at')))})")
    todo = [f"Check what to fix: forgecommand machine readiness --machine-id {machine}"] if result.get("kind") not in {"controller-host", "enrolled"} else []
    if isinstance(enrolled, dict) and enrolled.get("state") == "QUARANTINED" and enrolled.get("qualification") in {"NONE", "FAILED"}:
        todo.append(_approve_hint(machine, enrolled.get("isolation") if isinstance(enrolled, dict) else None))
        todo.append(f"Or refuse it: forgecommand machine refuse --machine-id {machine} --actor operator --reason 'not ours'")
    return out, todo


def _approve_hint(machine: str, isolation: str | None = None) -> str:
    if isolation == "pod-only":
        return (f"To approve it (an administrator only; this cluster cannot give a pod its own user namespace, so its agents run without the worker's sandbox - lower trust, and no "
                f"documents reach it): forgecommand machine approve --machine-id {machine} --trust-zone untrusted --repository REPOSITORY --concurrency 1 --actor admin --reason 'a cluster we set up'")
    return (f"To approve it: forgecommand machine approve --machine-id {machine} --trust-zone restricted --repository REPOSITORY --concurrency 1 "
            "--actor operator --reason 'a machine we set up' (managed instead of restricted also gives it a request's documents; only an administrator may choose that)")


def _check_lines(self_test: dict[str, Any], role: object = None) -> list[str]:
    """One line per self-test check.  For a machine that enrolled as a model host (FC-44m3e), a check it does not need is shown as not needed rather than FAILED: the agent
    program always (a model host runs no work), and any check whose detail is the model host's own "not needed" words.  Only the words change: approval and readiness still
    judge the stored report as it is, so a check shown as not needed never counts as a pass."""
    model_host = role == ROLE_MODEL_HOST
    lines = []
    for name in ("sandbox", "network", "read_only_root", "git", "model_runtime"):
        check = self_test.get(name)
        if not isinstance(check, dict):
            continue
        if model_host and check.get("ok") is not True and (name == "model_runtime" or check.get("detail") == NOT_NEEDED_ON_MODEL_HOST["detail"]):
            lines.append(f"    not needed: {name.replace('_', ' ')} (a model host serves a model and runs no work" + (", so it has no agent program)" if name == "model_runtime" else ")"))
            continue
        lines.append(f"    {'passed' if check.get('ok') else 'FAILED'}: {name.replace('_', ' ')}" + (f" ({_short(check.get('detail'), 120)})" if check.get("detail") else ""))
    return lines


def _enrolled_lines(enrolled: dict[str, Any]) -> list[str]:
    """What a person needs to decide about a machine: who it is, how it is doing, what it proved about itself and which models it serves."""
    out = [f"Enrollment: {enrolled.get('status')} (enrolled {when(str(enrolled.get('enrolled_at')))})",
           f"Last heard from: {enrolled.get('last_contact')}; certificate {'expires ' + when(str(enrolled['certificate_expires_at'])) if enrolled.get('certificate_expires_at') else 'none'}; "
           f"{_plural(int(enrolled.get('running_jobs') or 0), 'job running', 'jobs running')}"]
    if enrolled.get("kind") == "KUBERNETES":
        out.insert(0, f"Kubernetes cluster ({enrolled.get('isolation') or 'isolation not yet approved'}); see it with: forgecommand cluster show --cluster-id {enrolled.get('machine_id')}")
    if enrolled.get("kind") == "SSH":
        out.insert(0, f"SSH machine (reached over SSH, no certificate); see it with: forgecommand ssh-machine show --machine-id {enrolled.get('machine_id')}")
    if enrolled.get("trust_zone"):
        out.append(f"Approved as {enrolled['trust_zone']}: up to {enrolled.get('concurrency')} steps at once on {', '.join(enrolled.get('repositories') or []) or 'no repository'}"
                   + (" - LOWER TRUST: no user namespace; the agent runs without the worker's sandbox and no documents reach it" if enrolled.get("lower_trust") else ""))
    facts = enrolled.get("facts") or {}
    if facts:
        out.append("Facts it reported (its own words): " + ", ".join(_short(part, 80) for part in (facts.get("os"), facts.get("arch"), f"{facts.get('cpu_cores')} cores", f"{facts.get('memory_mib')} MiB memory",
                                                                                     f"{facts.get('gpu_count')} GPU", f"worker {facts.get('worker_version')}") if part))
    if enrolled.get("role") == ROLE_MODEL_HOST:
        out.append("Enrolled as: a model host (it serves a model to ForgeCommand; it is approved for work only once its sandbox checks pass)")
    checks = _check_lines(enrolled.get("self_test") or {}, enrolled.get("role"))
    if checks:
        out += ["Its self-test:"] + checks
    for endpoint in enrolled.get("endpoints") or []:
        out.append(f"Model it serves: {_short(endpoint.get('name'), 80)} is {_short(endpoint.get('model_identity'), 120)} ({'answering' if endpoint.get('healthy') else 'not answering'})")
    evidence = enrolled.get("qualification_evidence")
    if isinstance(evidence, dict) and evidence.get("summary"):
        out.append(f"Its test job: {_short(evidence['summary'], 200)}")
    return out


def _machine_code_created(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """The one place a new code is shown, and only once; the JSON log redacts it."""
    machine = str(result["machine_id"])
    out = [f"Enrollment code created for {machine}. Copy it now: it is shown only once and cannot be recovered.", "",
           f"    {result['enrollment_secret']}", "",
           f"It works once and is valid until {when(str(result['expires_at']))}.",
           "The machine starts quarantined: you can see it, but it gets no work until an administrator or an operator approves it and its test job passes. A machine that only reports telemetry needs no approval."]
    commands = result.get("worker_commands") or []
    if len(commands) > 1:
        run = [f"On the machine {machine}, run the command whose address that machine reaches this controller by:", *[f"    {item}" for item in commands]]
    elif commands:
        run = [f"On the machine {machine}, run: {commands[0]}"]
    else:
        run = [f"On the machine {machine}, run: {result['secret_worker_command']} (replace worker.example.test:PORT with this controller's worker listener address: "
               "the controller was not running here, so it is not known; the Admin page's Connected machines card shows the command with it while the controller runs)"]
    todo = [*run,
            "Then look at what enrolled: forgecommand machine pending",
            f"If the code is lost or not needed: forgecommand machine code revoke --token {result['token_id']}"]
    return out, todo


def _machine_code_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    codes = result.get("codes") or []
    out = [f"Enrollment codes: {len(codes)} (the secrets are never shown)"]
    todo = []
    for item in codes[:LIST_LIMIT]:
        line = f"- {item['token_id']} for {item['machine_id']}: {str(item['state']).lower()}, made {when(str(item['created_at']))} by {item['created_by']}, valid until {when(str(item['expires_at']))}"
        out.append(line)
        if item["state"] == "ACTIVE":
            todo.append(f"Unused code {item['token_id']} for {item['machine_id']}: use it on the machine, or revoke it: forgecommand machine code revoke --token {item['token_id']}")
    if len(codes) > LIST_LIMIT:
        out.append(f"- and {len(codes) - LIST_LIMIT} more; full list in the log")
    return out, todo


def _machine_code_revoked(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    return [f"The code {result['token_id']} for {result['machine_id']} is revoked: no machine can enroll with it."], ["To let that machine join, make a new code: forgecommand machine code create --machine-id " + str(result["machine_id"])]


def _machine_pending(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    machines = result.get("machines") or []
    if not machines:
        return ["No machine is waiting for approval."], []
    out, todo = [f"Machines waiting for approval: {len(machines)}"], []
    for machine in machines[:LIST_LIMIT]:
        out += ["", f"{machine['machine_id']}"] + [f"  {line}" for line in _enrolled_lines(machine)]
        if machine.get("qualification") in {"NONE", "FAILED"}:
            todo.append(f"{machine['machine_id']}: " + _approve_hint(machine["machine_id"], machine.get("isolation")))
            todo.append(f"{machine['machine_id']}: or refuse it: forgecommand machine refuse --machine-id {machine['machine_id']} --actor operator --reason 'not ours'")
    return out, todo


def _machine_approved(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    machine = str(result["machine_id"])
    approval = result.get("approval") or {}
    out = [f"Approval of {machine} is recorded ({approval.get('trust_zone')}, up to {approval.get('concurrency')} steps at once on {', '.join(approval.get('repositories') or [])}).",
           result.get("message") or "The machine now runs one small test job that the controller checks; it gets real work only when that passes."]
    return out, [f"Watch its test job: forgecommand machine show --machine-id {machine}"]


def _machine_refused(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    machine = str(result["machine_id"])
    return [f"{machine} is refused. Its certificate no longer works and it gets no work."], [f"To use that machine, enroll it again under a new ID: forgecommand machine code create --machine-id {machine}-2"]


def _machine_revoked(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    machine = str(result["machine_id"])
    out = [f"{machine} is revoked: its certificate is refused from now on and it is offered no work."]
    if result.get("stopping"):
        out.append(f"{_plural(len(result['stopping']), 'running step was', 'running steps were')} asked to stop: " + ", ".join(str(item) for item in result["stopping"][:LIST_LIMIT]))
    if result.get("withdrawn"):
        out.append(f"{_plural(len(result['withdrawn']), 'job that had not started was', 'jobs that had not started were')} withdrawn.")
    todo = list(result.get("next") or [])
    if result.get("session") == "closed":
        out.append(f"Its SSH session is closed and the controller will not connect to {machine} again.")
        todo.append(str(result.get("authorized_keys") or "Remove the controller's key from that account's authorized_keys on the machine."))
    return out, todo


LOWER_TRUST = "lower trust: no user namespace"


def _ssh_added(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    machine = str(result["machine_id"])
    out = [f"SSH machine {machine} is added (configuration version {result.get('version')}). Its host key {result.get('host_key_fingerprint')} is pinned: the controller connects to no other. "
           "It is quarantined: it gets no work until it has passed its check and is approved."]
    return out, list(result.get("next") or [])


def _ssh_changed(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    machine = str(result["machine_id"])
    if not result.get("changed"):
        return [f"SSH machine {machine} already has exactly this configuration (version {result.get('version')}); nothing was changed."], []
    out = [f"SSH machine {machine} now has configuration version {result.get('version')}." + (" Its pinned host key changed." if result.get("host_key_changed") else ""), result.get("words") or ""]
    return out, list(result.get("next") or [])


def _ssh_checked(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    machine = str(result["machine_id"])
    out = [f"Check of SSH machine {machine} (configuration version {result.get('configuration_version')}): " + ("passed." if result.get("passed") else "did NOT pass.")]
    todo: list[str] = []
    for item in result.get("findings") or []:
        out.append(f"- {'passed' if item.get('ok') else 'FAILED'}: {item.get('name')}: {item.get('words')}")
        if not item.get("ok") and item.get("fix"):
            todo.append(f"{item.get('name')}: {item['fix']}")
    todo += list(result.get("next") or [])
    return out, todo


def _ssh_line(item: dict[str, Any]) -> list[str]:
    machine = str(item["machine_id"])
    out = [f"{machine}: {str(item.get('state', '')).lower()}, {item.get('user')}@{item.get('host')}:{item.get('port')}, configuration version {item.get('configuration_version')}",
           f"  pinned host key: {item.get('host_key_type')} {item.get('host_key_fingerprint')}; sign-in key: {item.get('key')}"]
    session = item.get("session")
    if session:
        out.append(f"  session: {str(session.get('state')).lower()} since {when(str(session.get('started_at')))}" + (f"; last contact {when(str(session['last_contact_at']))}" if session.get("last_contact_at") else "")
                   + (f"; {_short(session.get('words'), 160)}" if session.get("words") and session.get("state") != "CONNECTED" else ""))
    else:
        out.append("  session: none yet (the controller's service opens it once the machine is added)")
    check, test = item.get("last_check"), item.get("last_test")
    out.append(f"  last check: {'passed' if check and check.get('outcome') == 'PASSED' else 'failed' if check else 'none yet'}" + (f" {when(str(check['checked_at']))}" if check else "")
               + "; test job: " + ("passed" if test and test.get("outcome") == "PASSED" else "failed" if test else "none yet for this version"))
    out.append(f"  steps: {item.get('steps_running', 0)} running" + (f" of at most {item['limit']}" if item.get("limit") else "") + f", {item.get('steps_waiting', 0)} waiting to start")
    if item.get("approval_note"):
        out.append("  " + str(item["approval_note"]))
    if item.get("ready"):
        out.append("  it is ready for work")
    elif item.get("not_ready_because"):
        out.append("  not ready: " + "; ".join(item["not_ready_because"]))
    return out


def _ssh_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    items = result.get("machines")
    if items is not None:
        if not items:
            return ["No SSH machine has been added. SSH stays off until an administrator adds one."], [
                "To store the machine's key: forgecommand secrets add machine-key --purpose ssh --source encrypted --host ssh.example.test --key-file ~/example-machine-key",
                "Then add the machine: forgecommand ssh-machine add --machine-id example-machine --host ssh.example.test --user forgecommand-worker --key machine-key --host-key-fingerprint SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"]
        out = [f"SSH machines: {len(items)}"]
        for item in items[:LIST_LIMIT]:
            out += _ssh_line(item)
        return out, []
    out = _ssh_line(result)
    out.append(f"  approved as {result.get('trust_zone') or 'not yet'}; repositories: {', '.join(result.get('repositories') or []) or 'none'}")
    for endpoint in result.get("model_endpoints") or []:
        out.append(f"  model {endpoint.get('name')}: {_short(endpoint.get('model_identity'), 100)} ({'answering' if endpoint.get('healthy') else 'not shown to answer'})")
    versions = result.get("versions") or []
    if versions:
        out.append("  versions: " + "; ".join(f"{item['version']} ({when(str(item['created_at']))})" for item in versions[:5]))
    machine = str(result["machine_id"])
    return out, ([f"Check it: forgecommand ssh-machine check --machine-id {machine}"] if not result.get("ready") else [])


def _ssh_key_line(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    machine = str(result["machine_id"])
    out = [f"The authorized_keys line for the worker's account on {machine} (the key `{result.get('key')}`):", str(result["line"])]
    out += [str(note) for note in result.get("notes") or []]
    return out, []


def _service_declared(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if result.get("declared") is False:
        return [f"{result['service']} is no longer declared restartable on {result['machine_id']}."], []
    return [f"{result['service']} is declared restartable on {result['machine_id']} (it serves the model endpoint {result['endpoint']}). Nothing restarts by itself: a person still has to ask."], list(result.get("next") or [])


def _service_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    out = [f"Restarting model services is {'on' if result.get('enabled') else 'OFF'} on this controller."]
    todo: list[str] = []
    if not result.get("enabled") and result.get("switch_words"):
        out.append(str(result["switch_words"]))
    services = result.get("services") or []
    if not services:
        out.append("No model service is declared restartable. Nothing can be restarted.")
        todo.append("To declare one (an administrator, with the switch on): forgecommand machine service declare --machine-id example-machine --service model-a --endpoint local-model --actor admin --reason 'a model server of its own'")
    for item in services[:LIST_LIMIT]:
        state = item.get("unit_state") or {}
        out.append(f"{item['machine_id']} / {item['service']}: serves {item['endpoint']}; machine's own list {'allows it (' + str(item.get('unit')) + ', ' + str(item.get('scope')) + ' unit)' if item.get('machine_lists_it') else 'does NOT list it yet'}"
                   + (f"; unit {state.get('active')}" if state else "") + ("; endpoint held (no new work)" if item.get("held") else ""))
        restart = item.get("restart")
        if restart:
            out.append(f"  newest restart {restart['restart_id']}: {str(restart['state']).lower().replace('_', ' ')} - {restart.get('words') or ''}")
        if item.get("can_restart"):
            todo.append(f"Restart {item['service']} on {item['machine_id']}: forgecommand machine service restart --machine-id {item['machine_id']} --service {item['service']} --actor operator --reason 'the model server hung'")
        elif item.get("held") and restart and restart.get("state") == "KEPT_HELD":
            todo.append(f"{item['service']} on {item['machine_id']} stays held until a restart works: fix the cause, then ask again with forgecommand machine service restart --machine-id {item['machine_id']} --service {item['service']} --actor operator --reason 'fixed'")
    return out, todo


def _service_restart(result: dict[str, Any], root: str | None = None) -> tuple[list[str], list[str] | None]:
    if result.get("state") == "CANCELED":
        return [f"The restart {result['restart_id']} was canceled before anything was sent to the machine; the endpoint is released."], []
    from .service_cli import show_lines     # the same "Show this task in full" line the --json terminal prints on standard error
    return [f"Restart {result['restart_id']} of {result['service']} on {result['machine_id']} is {str(result['state']).lower()}.", str(result.get("words") or ""), *show_lines(result, root)], list(result.get("next") or [])


def _cluster_added(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    cluster = str(result["cluster_id"])
    out = [f"Cluster {cluster} is added (configuration version {result.get('version')}, {result.get('isolation')} isolation). It is quarantined: it gets no work until it has passed its check and is approved."]
    if result.get("isolation") == "pod-only":
        out.append(f"This cluster cannot give a pod its own user namespace, so its agents would run without the worker's sandbox ({LOWER_TRUST}). Only an administrator can approve it, and it is given no documents.")
    return out, [f"Print what the controller's account needs in the cluster: forgecommand cluster rbac --print --cluster-id {cluster}",
                 f"Print the network policy the cluster's operator applies: forgecommand cluster policy --print --cluster-id {cluster}",
                 f"Then check it: forgecommand cluster check --cluster-id {cluster}"]


def _cluster_changed(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    cluster = str(result["cluster_id"])
    if not result.get("changed"):
        return [f"Cluster {cluster} already has exactly this configuration (version {result.get('version')}); nothing was changed."], []
    return ([f"Cluster {cluster} now has configuration version {result.get('version')}.", result.get("words") or ""], [f"Check the new version: forgecommand cluster check --cluster-id {cluster}"])


def _cluster_checked(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    cluster = str(result["cluster_id"])
    out = [f"Check of cluster {cluster} (configuration version {result.get('version')}): " + ("passed." if result.get("passed") else "did NOT pass.")]
    todo: list[str] = []
    for item in result.get("findings") or []:
        out.append(f"- {'passed' if item.get('ok') else 'FAILED'}: {item.get('name')}: {item.get('words')}")
        if not item.get("ok") and item.get("fix"):
            todo.append(f"{item.get('name')}: {item['fix']}")
    standing = result.get("standing") or {}
    if result.get("passed") and not standing.get("ready"):
        out.append("It is not ready for work yet: " + "; ".join(standing.get("reasons") or []))
    todo += list(result.get("next") or [])
    return out, todo


def _cluster_line(item: dict[str, Any]) -> list[str]:
    cluster = str(item["cluster_id"])
    out = [f"{cluster}: {str(item.get('state', '')).lower()}, {item.get('isolation')} isolation, configuration version {item.get('configuration_version')}"
           + (f" ({LOWER_TRUST})" if item.get("lower_trust") else "")]
    check, test = item.get("last_check"), item.get("last_test")
    out.append(f"  last check: {'passed' if check and check.get('outcome') == 'PASSED' else 'failed' if check else 'none yet'}"
               + (f" {when(str(check['checked_at']))}" if check else "") + "; test job: " + ("passed" if test and test.get("outcome") == "PASSED" else "failed" if test else "none yet for this version"))
    limit = item.get("pods_limit")
    out.append(f"  pods: {item.get('pods_running', 0)} running" + (f" of at most {limit}" if limit else "") + f", {item.get('pods_waiting', 0)} waiting to start; namespace {item.get('namespace')}")
    if item.get("approval_note"):
        out.append("  " + str(item["approval_note"]))
    if item.get("ready"):
        out.append("  it is ready for work")
    elif item.get("not_ready_because"):
        out.append("  not ready: " + "; ".join(item["not_ready_because"]))
    return out


def _cluster_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    items = result.get("clusters")
    if items is not None:
        if not items:
            return ["No Kubernetes cluster has been added. Kubernetes stays off until an administrator adds one."], ["To add one: forgecommand cluster add --cluster-id example-cluster (it asks for each setting at a terminal, shows a plan and a digest, and stores nothing until you run it again with --confirm and that digest). To give a whole configuration file instead: forgecommand cluster example > cluster.json, edit it, then forgecommand cluster add --cluster-id example-cluster --config cluster.json"]
        out = [f"Clusters: {len(items)}"]
        for item in items[:LIST_LIMIT]:
            out += _cluster_line(item)
        return out, []
    out = _cluster_line(result)
    out += [f"  reached {result.get('access')}; image {result.get('image')}", f"  approved as {result.get('trust_zone') or 'not yet'}; repositories: {', '.join(result.get('repositories') or []) or 'none'}"]
    for endpoint in result.get("model_endpoints") or []:
        out.append(f"  model {endpoint.get('name')}: {_short(endpoint.get('model_identity'), 100)} ({'answering' if endpoint.get('healthy') else 'not shown to answer yet'})")
    out.append(f"  network policy to apply: {result.get('network_policy')} (digest {digest(str(result.get('network_policy_digest')))})")
    versions = result.get("versions") or []
    if versions:
        out.append("  versions: " + "; ".join(f"{item['version']} ({when(str(item['created_at']))})" for item in versions[:5]))
    cluster = str(result["cluster_id"])
    return out, ([f"Check it: forgecommand cluster check --cluster-id {cluster}"] if not result.get("ready") else [])


def _plan_summary(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """`run` and `objective submit`: what was planned and what will be dispatched, from controller records."""
    from .run import PLAN_CONFIRMED_NOT_DISPATCHED, PLAN_CONFIRMED_NOT_DISPATCHED_NAMES   # (imported here: run.py loads the whole controller)
    status = str(result.get("status") or "")
    if status in PLAN_CONFIRMED_NOT_DISPATCHED_NAMES:
        status = PLAN_CONFIRMED_NOT_DISPATCHED      # ECO-D-253: the deprecated name means the same thing
    plan_id = result.get("plan_id")
    tasks = result.get("tasks")
    if tasks is None and isinstance(result.get("watch"), dict):
        tasks = (result["watch"].get("final") or {}).get("tasks")
    if not plan_id and not tasks:
        raise KeyError("plan")  # blocked, clarification and confirmation results have no plan to summarize: the generic renderer shows them
    if result.get("replayed") is True and plan_id:
        # FUN-06: the same request as a plan already stored.  Nothing was planned or started, so the words never say "Planned" or promise work.
        state = _words(result.get("plan_state")) or "state unknown"
        where = f"which has already finished ({state})" if result.get("plan_finished") else f"which is already under way ({state})"
        return [f"This is the same request as plan {plan_id}, {where}. Nothing new was started."], [f"Follow it: forgecommand objective show {plan_id}"]
    if status == "PLANNED":
        out = [f"Planned: plan {plan_id}"]
    elif status == PLAN_CONFIRMED_NOT_DISPATCHED:
        out = [f"Planned and confirmed; nothing was started in this call. {_after_confirming(result)}: plan {plan_id}"]
    elif status == "APPROVED_NOT_MERGED":
        approved = [str(item) for item in result.get("approved_tasks") or []][:5]
        out = [f"Plan {plan_id}: approved by a person; nothing was merged (SHADOW mode records the approval and leaves the changes on their branches)"]
        if approved:
            out.append("Where each approved change is: " + ", ".join(f"forgecommand task show {item}" for item in approved))
    else:
        out = [f"Plan {plan_id}: {_words(status) or 'status unknown'}"]
    if result.get("repository_id"):
        out.append(f"Repository: {result['repository_id']}")
    if tasks:
        out.append(f"Tasks in the plan: {len(tasks)}")
        for task in tasks[:LIST_LIMIT]:
            deps = task.get("dependencies") or []
            out.append(f"- {task.get('task_id')}: {_short(task.get('title'), 70)} ({_words(task.get('task_state'))}"
                       + (f", after {', '.join(str(d) for d in deps)}" if deps else ", can start first") + ")")
    ready = result.get("ready")
    dispatches = result.get("dispatches")
    if isinstance(ready, list):
        out.append(f"Ready to start now: {len(ready)}")
    if isinstance(dispatches, list):
        out.append(f"Dispatched now: {len(dispatches)}" + ("" if dispatches else " (nothing started yet; the controller starts work when capacity allows)"))
    if result.get("reason"):
        out.append(f"Why: {_short(result['reason'], 300)}")
    watch = result.get("watch")
    if isinstance(watch, dict) and watch.get("bounded") and watch.get("stopped_after_seconds") is not None:
        out.append(f"Stopped watching after {watch['stopped_after_seconds']} seconds; the work continues. Follow it: forgecommand objective show {plan_id}")
    todo = [f"Follow it: forgecommand objective show {plan_id}"] if plan_id else []
    if status == PLAN_CONFIRMED_NOT_DISPATCHED:
        held = result.get("template_held")
        if held is True:
            todo.append(f"Nothing more to approve; {_RELEASE_WORDS}, and `forgecommand objective show {plan_id}` shows the tasks as they start")
        elif held is False:
            todo.append(f"Nothing more to approve; the tasks start on the next scheduling pass, and `forgecommand objective show {plan_id}` shows them as they do")
        else:
            todo.append(f"Nothing more to approve; {_BOTH_WORDS}, and `forgecommand objective show {plan_id}` shows the tasks as they start")
    return out, todo


_RELEASE_WORDS = "an administrator releases the plan in the Agent Map (Release plan)"
_PASS_WORDS = "start on the controller's next scheduling pass"
_BOTH_WORDS = f"a person-confirmed plan's tasks {_PASS_WORDS}; a template-confirmed plan's tasks wait until {_RELEASE_WORDS}"


def _after_confirming(result: dict[str, Any]) -> str:
    """What happens to a confirmed high-risk plan's tasks, by who confirmed it (``template_held``); a result without the field (an older one) gets both cases, never a guess."""
    held = result.get("template_held")
    if held is True:
        return f"Its tasks wait until {_RELEASE_WORDS}"
    if held is False:
        return f"Its tasks {_PASS_WORDS}"
    return _BOTH_WORDS[0].upper() + _BOTH_WORDS[1:]


def advice_lines(advice: Any) -> list[str]:
    """The approval recommender's advice in words, under its label.  It is advice from a model, shown as text; the person decides, and nothing here changes what Approve and Reject do."""
    if not isinstance(advice, dict):
        return []
    label = _short(advice.get("label"), 80)
    if advice.get("status") != "ADVICE":
        return [f"{label}: {_short(advice.get('words'), 400)}"]
    where = "a cloud connection" if advice.get("cloud_route") else "a local model"
    out = [f"{label}: the advisor ({_short(advice.get('route'), 60)}, {where}) suggests: {_short(advice.get('recommendation_words'), 40)}."]
    out += [f"  - {_short(reason, 400)}" for reason in (advice.get("reasons") or [])[:5]]
    if advice.get("risks_checked"):
        out.append("  What it checked: " + "; ".join(_short(item, 200) for item in advice["risks_checked"][:4]))
    return out


def approval_view_lines(summary: dict[str, Any], *, effects: bool = True) -> list[str]:
    """The approval view: everything a person needs to decide one change, from controller records (D-019).  ``effects=False`` leaves out the two "What ... does" lines,
    for an item whose choices below it already say what each does."""
    out = [f"{task_names.in_sentence(summary['task_id'], summary.get('step_name'), start=True)} is waiting for your decision.", f"Goal: {summary['goal']}",
           f"Repository: {summary['repository_id']}" + (f"   Branch: {summary['branch']}" if summary.get("branch") else "") + f"   Risk: {_words(summary['risk'])}"]
    if summary.get("candidate_sha"):
        out.append(f"Candidate commit: {str(summary['candidate_sha'])[:12]} (based on {str(summary.get('base_sha'))[:12]})")
    total = summary.get("files_total") or 0
    lines = f", +{summary['lines_added']} lines -{summary['lines_removed']} lines" if summary.get("lines_available") else (", line counts unavailable" if total else "")
    out.append(f"Files changed: {total}{lines}")
    for item in (summary.get("files") or [])[:LIST_LIMIT * 2]:
        counts = f" (+{item['added']} -{item['removed']})" if item.get("added") is not None and item.get("removed") is not None else ""
        out.append(f"  - {item['path']}{counts}")
    if summary.get("files_truncated"):
        out.append(f"  ... and {total - len(summary.get('files') or [])} more")
    checks = summary.get("checks") or []
    if summary.get("verified"):
        out.append(f"Checks the controller ran: {len(checks)}" + (" (the task required none)" if not checks else ""))
        out += [f"  - {'passed' if check.get('passed') else 'FAILED'}: {check.get('command')}" for check in checks[:LIST_LIMIT]]
    else:
        out.append("Checks the controller ran: none recorded")
    review = summary.get("review")
    if isinstance(review, dict):
        verdict = {"PASS": "passed the change", "REWORK": "asked for rework", "ESCALATE": "could not decide and left it to you"}.get(review.get("decision"), _words(review.get("decision")))
        out.append(f"Independent reviewer: {verdict} (independence: {_words(review.get('independence'))})")
        if review.get("reasons"):
            out.append("  Reviewer's reasons (the reviewer's own words, shown as evidence):")
            out += [f"    - {reason}" for reason in review["reasons"][:5]]
    else:
        out.append("Independent reviewer: no review was recorded for this attempt")
    out += advice_lines(summary.get("advice"))
    ran = summary.get("execution")
    if isinstance(ran, dict) and ran.get("lower_trust"):
        out.append(f"LOWER TRUST: this step ran on {ran.get('machine_id')} in a pod with no user namespace - the agent ran without the worker's sandbox; read the change with extra care.")
    if summary.get("worker_claim"):
        out.append(f"Worker's own summary (the worker's claim, not verified): {summary['worker_claim']}")
    if effects:
        out += ["", f"What approving does: {summary['approving']}", f"What rejecting does: {summary['rejecting']}"]
    out += [f"Note: {note}" for note in (summary.get("notes") or [])[:3]]
    return out


def work_plan_lines(plan: dict[str, Any]) -> list[str]:
    """A prepared plan in words: what was asked, where, how risky, what the tasks are, and exactly what confirming does (D-022)."""
    view = plan.get("view") if isinstance(plan.get("view"), dict) else {}
    out = [f"Plan {plan.get('plan_id')} is ready for you to read.", f"You asked for: {_short(plan.get('request'), 400)}",
           f"Repository: {', '.join(str(item) for item in view.get('repositories') or []) or 'unknown'}   Risk: {_words(plan.get('risk'))}",
           f"Tasks in the plan: {view.get('task_count', 'unknown')}"]
    for task in (view.get("tasks") or [])[:LIST_LIMIT]:
        after = f", after {', '.join(task['depends_on'])}" if task.get("depends_on") else ", can start first"
        out.append(f"  - {task.get('title')}{after}")
        if task.get("writes"):
            out.append(f"    may change: {', '.join(task['writes'][:4])}")
    if len(view.get("tasks") or []) > LIST_LIMIT:
        out.append(f"  ... and {len(view['tasks']) - LIST_LIMIT} more")
    out.append("Checks it must pass: " + (", ".join(view.get("checks") or []) or "none named"))
    out.append("Capabilities it needs: " + (", ".join(view.get("capabilities") or []) or "none named"))
    if view.get("assessments"):      # FC-27.2 (D-077): only when a step names one, so a plan without them reads as it always did
        out.append("Assessments after verification (the controller runs each against the named target once the step is verified; the assessment service scans that target, not this change):")
        out += [f"  - {_short(item, 300)}" for item in view["assessments"][:LIST_LIMIT]]
    out.append(f"What confirming does: {view.get('dispatch')}")
    out.append(f"This plan expires at {plan.get('expires_at')}; after that it must be described again.")
    return out


def stopped_detail_lines(details: dict[str, Any], indent: str = "   ") -> list[str]:
    """The "Show details" block of a stopped task, in words (Stage 16g): what the controller recorded, the failing check, attempts, partial work."""
    out = [f"{indent}Details ({details.get('cause_label', 'cause not recorded')}):"]
    if details.get("failing"):
        out.append(f"{indent}  The check that cannot run: {details['failing']}")
    if details.get("worker_said"):
        out.append(f"{indent}  The worker's own words (not verified): {details['worker_said']}")
    out.append(f"{indent}  Attempts used: {details.get('attempts', 'unknown')}")
    if details.get("partial_work"):
        out.append(f"{indent}  Partial work: {details['partial_work']}")
    if details.get("note"):
        out.append(f"{indent}  The controller's note: {details['note']}")
    timeline = details.get("timeline") or []
    if timeline:
        out.append(f"{indent}  What the controller recorded, oldest first:")
        out += [f"{indent}    {entry.get('at', '')}  {entry.get('text', '')}" for entry in timeline]
    return out


def attention_item_lines(item: dict[str, Any], *, number: int | None = None, total: int | None = None, show_choices: bool = True, details: bool = False, root: str | None = None) -> list[str]:
    """One attention item in words.  ``root`` (a terminal on a controller with a non-default root) goes into the cancel, max-risk and add-roles commands shown; a page passes none."""
    lines = _attention_item_lines(item, number=number, total=total, show_choices=show_choices, details=details)
    return [oc.words_with_root(line, root) for line in lines] if root else lines


def _attention_item_lines(item: dict[str, Any], *, number: int | None, total: int | None, show_choices: bool, details: bool) -> list[str]:
    head = f"[{number} of {total}] {item['title']}" if number is not None and total is not None else str(item["title"])
    summary = item.get("summary")
    if item.get("kind") == "APPROVAL" and isinstance(summary, dict):
        body = approval_view_lines(summary, effects=not (show_choices and item.get("choices")))      # (row 150: the choices below say it, once)
    elif item.get("kind") == "WORK_PLAN" and isinstance(summary, dict) and isinstance(summary.get("plan"), dict):
        body = work_plan_lines(summary["plan"])
    else:
        body = [f"{fact['label']}: {fact['value']}" for fact in item.get("facts") or []]
        body += [f"{ev['label']}: {ev['value']}" for ev in item.get("evidence") or []]
    out = [head, *body]
    if details and isinstance(item.get("details"), dict):
        out += stopped_detail_lines(item["details"], indent="")
    choices = item.get("choices") or []
    if show_choices and choices:
        out += ["", "You can:"] + [f"  {c['key']} - {c['label']}: {c['effect']}" for c in choices]
    elif show_choices and item.get("command"):
        out += ["", f"To handle it, run: {item['command']}"]
    return out


def _attention(result: dict[str, Any], root: str | None = None) -> tuple[list[str], list[str] | None]:
    from .setup_endpoint_add_roles import command_start
    walk = f"{command_start(root)}attention"
    items = result["items"] if "items" in result else []
    if "walked" in result:  # a walk-through just finished
        decisions, refused = result.get("decisions") or [], result.get("refused") or []
        out = [f"Walk-through finished: {_plural(int(result['walked']), 'item')} shown, {len([d for d in decisions if d.get('decided')])} decided, {len(refused)} refused."]
        for decision in decisions[:LIST_LIMIT]:
            out.append(f"- {decision.get('choice')} - {decision.get('subject')}: " + ("done" if decision.get("decided") else "nothing was decided"))
        out += [f"- Refused: {item.get('choice')} - {item.get('subject')}: {item.get('reason')}" for item in refused[:LIST_LIMIT]]
        remaining = int(result.get("remaining") or 0)
        return out, [f"{_attention_pointer(remaining, walk)} again"] if remaining else []
    if not items:
        standby = result.get("standby") or {}
        extra = _standby_lines([{"state": "WAITING", "subject": "health:paused"} if standby.get("paused") else {},
                                {"state": "WAITING", "subject": "health:workers_drain"} if standby.get("workers_drain") else {}])
        return extra, []
    out = [f"{_plural(len(items), 'item')} waiting on you, most urgent first:"]
    for number, item in enumerate(items[:LIST_LIMIT], 1):
        out.append(f"{number}. {item['title']} ({_ATTENTION_WORDS.get(item.get('state'), _words(item.get('state')))})")
        out += [f"   {fact['label']}: {fact['value']}" for fact in (item.get("facts") or [])[:8]]
        if result.get("show_details") and isinstance(item.get("details"), dict):
            out += stopped_detail_lines(item["details"])
        out.append(f"   Run: {item['command']}")
    if len(items) > LIST_LIMIT:
        out.append(f"... and {len(items) - LIST_LIMIT} more; full list in the log")
    return out, [f"Go through them one by one in a terminal: {walk}"]


def _runners_clean(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    dry = bool(result["dry_run"])
    verb = "would remove" if dry else "removed"
    out = [f"Worker runner directories: {verb} {result['removed_count']} ({_bytes_words(result['bytes_freed'])}), kept {result['kept_count']}."]
    for item in result.get("removed", [])[:LIST_LIMIT]:
        out.append(f"  {verb}: {item['runner_id']} ({_bytes_words(item['bytes'])}): {item['reason']}")
    for item in result.get("kept", [])[:LIST_LIMIT]:
        out.append(f"  kept: {item['runner_id']} ({str(item['verdict']).lower()}): {item['reason']}")
    for problem in result.get("problems", [])[:LIST_LIMIT]:
        out.append(f"  problem: {problem}")
    if result.get("evidence_preserved_for"):
        out.append(f"Diagnostic logs of {len(result['evidence_preserved_for'])} removed runners were saved under the runtime directory's runner-evidence folder.")
    from .runner_cleanup import NOTHING_OF_ITS_OWN, other_controller_reason
    for item in result.get("other_controllers", [])[:LIST_LIMIT]:
        out.append(f"  not ours: {item['runner_id']} ({_bytes_words(item['bytes'])}): {other_controller_reason(item)}")
    if int(result.get("other_controllers_count") or 0) > LIST_LIMIT:
        out.append(f"  ... and {int(result['other_controllers_count']) - LIST_LIMIT} more that are not ours")
    if not (result["removed_count"] or result["kept_count"] or result.get("problems")):
        out.append(NOTHING_OF_ITS_OWN if result.get("other_controllers_count") else "No worker runner directories were found; nothing needs cleaning.")
    return out, list(result.get("next", []))


def _work_projects_pending(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    pending = result.get("shadow_pending")
    if not isinstance(pending, dict):
        return ["Nothing is waiting: this controller is not in SHADOW mode, so a request here builds on the project's default branch."], None
    out = [_plain(pending["line"])] if pending.get("line") else ["This request will build on the project's default branch: no approved change is waiting to be published."]
    out += [f"  - {_plain(title)}" for title in (pending.get("titles") or [])[:LIST_LIMIT * 5]]
    return out, None


def _work_projects_backfill(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    dry, totals = bool(result["dry_run"]), result["totals"]
    count = totals["would_mark"] if dry else totals["marked"]
    out = [("Dry run, nothing was changed. " if dry else "") + f"Group projects from before schema 75: {totals['examined']} looked at, {count} {'would be marked' if dry else 'marked'}, "
           f"{totals['skipped']} skipped, {totals['already_following']} already follow their group."]
    for item in result.get("projects", [])[:LIST_LIMIT * 5]:
        if item["mark"]:
            out.append(f"  {'would mark' if dry else 'marked'} {_plain(item['work_project_id'])} (group {_plain(item['group_id'])}): {_plain(', '.join(item['mark']))}")
            follow = item.get("then_follow") or {}
            if follow.get("link"):
                out.append(f"    {'the next pass would also link' if dry else 'the controller will also link, on its next pass'}: {_plain(', '.join(follow['link']))}")
            if follow.get("cap_message"):
                out.append(f"    {_plain(follow['cap_message'])}")
        else:
            out.append(f"  skipped {_plain(item['work_project_id'])}" + (f" (group {_plain(item['group_id'])})" if item.get("group_id") else "") + f": {_plain(item['skipped_reason'])}")
    shown = min(len(result.get("projects", [])), LIST_LIMIT * 5)
    hidden = len(result.get("projects", [])) - shown + int(result.get("not_listed") or 0)
    if hidden:
        out.append(f"  ... and {hidden} more; the JSON output (--json) lists up to 500")
    return out, list(result.get("next", []))


def _bytes_words(number: Any) -> str:
    value = float(number)
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{int(value)} bytes" if unit == "bytes" else f"{value:.1f} {unit}"
        value /= 1024
    return str(number)


def _changeset_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``changeset show`` (Stage 17b.3b, D-041): the set in plain words, each repository's steps side by side, the decisions so far and what the reader may do."""
    set_id = str(result["set_id"])
    lines = [f"Set {set_id} across the group {result['group_id']}: {result['state_label']}", str(result.get("words") or ""), f"Round {result.get('round')} (the first round is 1; each rejection starts a new one)."]
    for member in (result.get("members") or [])[:LIST_LIMIT]:
        steps = member.get("steps") or []
        lines.append(f"- {member['repository_id']}: " + (_plural(len(steps), "step") if steps else "nothing to change here"))
        for step in steps[:LIST_LIMIT]:
            note = " (approved)" if step.get("approved") else ""
            lines.append(f"    * {_short(step.get('title'), 80)}: {_words(step.get('state'))}{note} [task {step.get('task_id')}]")
    for blocked in (result.get("blocked") or [])[:LIST_LIMIT]:
        lines.append(f"A step needs you: {_short(blocked.get('title'), 80)} in {blocked.get('repository_id')} is {_words(blocked.get('state'))} (task {blocked.get('task_id')}).")
    decisions = result.get("decisions") or []
    if decisions:
        lines.append("Decisions so far:")
        for item in decisions[-LIST_LIMIT:]:
            lines.append(f"  - round {item.get('round')}: {_words(item.get('decision'))} by {_short(item.get('actor'), 60)} at {when(str(item.get('occurred_at')))}")
    lines.append(f"Set digest: {result.get('set_digest')} (a decision is bound to it; if the set changes it no longer applies)")
    can = result.get("can") or {}
    todo: list[str] = []
    if can.get("approve"):
        todo.append(f"Approve every repository's change together: forgecommand changeset approve {set_id} --digest {result.get('set_digest')}")
    if can.get("reject"):
        todo.append(f"Or send them all back: forgecommand changeset reject {set_id} --directions \"What the next attempt should do differently\" --digest {result.get('set_digest')}")
    if result.get("state") == "BLOCKED":
        for blocked in (result.get("blocked") or [])[:3]:
            task_id = str(blocked.get("task_id"))
            todo.append(f"Look at the stopped step: forgecommand task show {task_id}")
            todo.append(f"Plan or retry it with your directions: forgecommand task retry-with-directions {task_id} --directions \"What to do differently\"  (or cancel it: forgecommand task cancel {task_id} {oc.reason_argument('cancel')})")
        if not result.get("blocked"):
            todo.append("Check forgecommand status: this set has no step to decide.")
    return lines, todo


def _changeset_decided(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``changeset approve|reject``: what was decided for the whole set, in words."""
    set_id = str(result.get("set_id"))
    if result.get("state") == "APPROVED":
        steps = result.get("approved_steps") or []
        if result.get("already_approved"):
            return [f"Set {set_id} was already approved; nothing more was done."], []
        words = "Nothing was merged: ForgeCommand is in SHADOW mode, so each repository's branch waits for you to take it." if result.get("rollout_mode") == "SHADOW" else "The steps move on to integration together."
        return [f"Approved the whole set {set_id}: {_plural(len(steps), 'step')} in every repository, decided together.", words], [f"See where each change is: forgecommand changeset show {set_id}"]
    sent = result.get("sent_back") or []
    lines = [f"Rejected the whole set {set_id}: {_plural(len(sent), 'step')} sent back, a new round (round {result.get('round')}) started."]
    if result.get("queued_again"):
        lines.append(f"{_plural(len(result['queued_again']), 'step')} queued again with your directions.")
    if result.get("out_of_attempts"):
        stopped = ", ".join(str(item) for item in result["out_of_attempts"][:3])
        lines.append(f"{_plural(len(result['out_of_attempts']), 'step')} used all attempts and stay stopped ({stopped}): plan that repository again with directions "
                     f"(forgecommand task retry-with-directions {str(result['out_of_attempts'][0])} --directions \"What to do differently\").")
    return lines, [f"Watch it come back: forgecommand changeset show {set_id}"]


def _requests_action(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``requests clear|clear-finished|restore`` (D-032): what changed in words, and how to see or undo it."""
    lines = [str(result.get("message") or "Done.")]
    for request_id in (result.get("cleared") if isinstance(result.get("cleared"), list) else [])[:LIST_LIMIT]:
        lines.append(f"  cleared: {request_id}")
    if result.get("request_id"):
        lines.append(f"  request: {result['request_id']}")
    if isinstance(result.get("cleared"), list):
        todo = ["See the cleared requests with `Show cleared` on the dashboard's Work page, or bring one back with `forgecommand requests restore REQUEST_ID`."] if result["cleared"] else []
    elif result.get("cleared"):
        todo = [f"Bring it back with `forgecommand requests restore {result.get('request_id')}`, or `Show cleared` then Restore on the dashboard."]
    else:
        todo = []
    return lines, todo


def _connection_line(item: dict[str, Any]) -> str:
    """One connection in words: its label and id, what it is, and which jobs use it.  The program path stays in the JSON log."""
    used = ", ".join(item.get("used_by") or []) or "no job yet"
    name = f"{item.get('label') or item.get('id')} ({item.get('id')})"
    if item.get("kind") == "local-model":
        return f"  {name}: a local model, Fleet endpoint {item.get('endpoint_id')}; used by: {used}"
    model = f"model {item['model']}" if item.get("model") else "no model named"
    effort = f", effort {item['effort']}" if item.get("effort") else ""
    if item.get("kind") == "hosted-api":
        version = f" (version {item['key_version']})" if item.get("key_version") else ""
        return f"  {name}: a hosted API ({item.get('api')}) at {item.get('host') or item.get('base_url')}, {model}{effort}, key `{item.get('key')}`{version}; a cloud route; used by: {used}"
    program = "set at the workstation" if str(item.get("program") or "").startswith("set at the workstation") else "found on the controller's PATH"
    return f"  {name}: an agent command-line tool ({item.get('kind')}), {model}{effort}; a cloud route; program {program}; used by: {used}"


def _models_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    items = result.get("connections") or []
    if result.get("problem"):
        return [f"The model connections could not be read: {result['problem']}"], ["Restore the controller database from a backup (forgecommand backup verify, then forgecommand restore)."]
    if not items:
        return (["No model connections exist yet, so no job uses a model. A fresh install has none: you add the ones you want."],
                ["Add a local model that is in this controller's configuration (example: forgecommand models add local-one --kind local-model --endpoint your-endpoint-id)",
                 "Or add an agent command-line tool (example: forgecommand models add tool-one --kind " + str(next((k for k in result.get("kinds") or [] if k not in {"local-model", "hosted-api"}), "your-tool-kind")) + " --model your-model-name)",
                 "Or add a hosted API called with a stored key (add the key first: forgecommand secrets add hosted-one --source encrypted --host api.example.test; then forgecommand models add hosted-api-one "
                 "--kind hosted-api --api your-api --base-url https://api.example.test/v1 --model your-model-name --key hosted-one)"])
    out = [f"{_plural(len(items), 'model connection')} (settings version {result.get('version')}):"]
    out += [_connection_line(item) for item in items]
    unused = [item for item in items if not item.get("used_by")]
    if not unused:
        return out, []
    first = unused[0]
    if first.get("kind") == "local-model":
        return out, [f"{first['id']} is not used by any job yet. Put it to work: forgecommand jobs assign planner {first['id']}  (a local model must hold the job's role in the Fleet first)"]
    if first.get("kind") == "hosted-api":
        return out, [f"{first['id']} is not used by any job yet. Check the key and the address: forgecommand models test {first['id']}", f"Then qualify it for a job: forgecommand jobs qualify {first['id']} reviewer",
                     f"Then put it to work: forgecommand jobs assign reviewer {first['id']}"]
    return out, [f"{first['id']} is not used by any job yet. Qualify it for a job: forgecommand jobs qualify {first['id']} reviewer", f"Then put it to work: forgecommand jobs assign reviewer {first['id']}"]


def _models_change(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    if result.get("status") == "UNCHANGED":
        return ["Nothing would change; nothing was done."] + [str(note) for note in result.get("notes") or []], []
    out = [f"Done. The settings are now version {result.get('version')}."]
    out += [str(line) for line in result.get("lines") or []]
    out += [str(note) for note in result.get("notes") or []]
    if result.get("jobs"):
        out += ["", *_jobs_lines(result)]
    return out, ["See the result with: forgecommand models list, and forgecommand jobs show"]


_CONNECTION_DONE = {"Add": "added", "Change": "changed", "Remove": "removed"}


def _connection_outcome(result: dict[str, Any]) -> list[str]:
    """One outcome line per changed model connection, from the change lines that were shown before the question (not shown again)."""
    from .settings_store import display_lines
    found: list[str] = []
    for line in display_lines(result.get("lines")):
        match = re.match(r"(Add|Change|Remove) the connection (\S+)", line)
        if match:
            found.append(f"The connection {match.group(2)} is {_CONNECTION_DONE[match.group(1)]}.")
    return found


def _local_when(value: str) -> str:
    """An ISO timestamp in this machine's local time with its zone and its date, as ``2026-10-07 2:04 AM CEST`` (the one format of issue row 79, :mod:`time_words`);
    anything unparseable is returned unchanged."""
    return time_words.words(value, exact=True)


def _connections_change(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``models add``, ``models edit``, ``models remove`` and ``jobs assign``: after Done, one outcome line (the summary was shown before the question), never the summary again
    or a full report.  A next step appears only when an entry of a changed job cannot be used."""
    if (declined := _declined(result)) is not None:
        return declined
    if result.get("status") == "UNCHANGED":
        return ["Nothing would change; nothing was done."] + [str(note) for note in result.get("notes") or []], []
    version = f"Settings version {result.get('version')}."
    if not result.get("jobs"):
        outcome = _connection_outcome(result) or ["The change is made."]
        return [f"Done. {outcome[0]} {version}", *outcome[1:]], []
    from .settings_store import display_lines
    shown = display_lines(result.get("lines"))
    out: list[str] = []
    steps: list[str] = []
    for job in result.get("jobs") or []:
        if not any(line.startswith(f"{job['title']}: ") for line in shown):
            continue
        entries = [entry for entry in job.get("entries") or [] if isinstance(entry, dict)]
        chosen = next((entry for entry in entries if entry.get("in_use")), None)
        if not entries:
            out.append(f"{job['title']}: nobody is assigned now.")
        elif chosen is not None:
            ending = f", qualified until {_local_when(str(chosen['expires_at']))}" if chosen.get("expires_at") else ""
            out.append(f"{job['title']} now uses {chosen['connection_id']} (usable{ending}).")
        else:
            out.append(f"{job['title']}: nothing in this list can be used, so the end of the list applies.")
        for entry in entries:
            if not entry.get("usable"):
                out.append(f"{entry['label']} ({entry['connection_id']}), entry {entry['position'] + 1}, cannot be used: {entry['words']}.")
                steps.append(f"{job['title']}: {_entry_fix(entry, str(job.get('job')))}")
    out = out or ["The change is made."]
    return ["Done. " + out[0] + " " + version, *out[1:]], steps


def _models_test(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    name = str(result.get("id"))
    if "key" in result:      # a hosted API: one model-list call with the stored key
        out = [f"Test of the model connection {name}: " + ("found, and the key was accepted. " if result.get("ok") else "not usable. ") + str(result.get("words")), "No prompt was sent; one model-list call was made with the stored key."]
        if result.get("ok"):
            return out, []
        key = result.get("key")
        return out, [f"Check the key with the provider, then replace it: forgecommand secrets rotate {key}", f"Or test the key on its own: forgecommand secrets test {key}",
                     f"Then test the connection again: forgecommand models test {name}"]
    out = [f"Test of the model connection {name}: " + ("found and identified. " if result.get("ok") else "not usable. ") + str(result.get("words")), "No model was asked and no account was used."]
    if result.get("ok"):
        return out, []
    if "a local model" in str(result.get("description")):
        return out, [f"Check that its endpoint is in this controller's configuration (forgecommand fleet status), or point it at one that is: forgecommand models edit {name} --endpoint your-endpoint-id",
                     f"Then test it again: forgecommand models test {name}"]
    return out, [f"Install the program, or tell the controller where it is: forgecommand models edit {name} --executable /full/path/to/the/program",
                 f"Then test it again: forgecommand models test {name}"]


_CLOUD_WORDS = {"on": "on", "off": "off, so agent command-line tools are skipped", "locked": "off: the air-gapped lock is on, so agent command-line tools are skipped",
                "unreadable": "unreadable, so they are treated as off"}


def _entry_fix(entry: dict[str, Any], job: str) -> str:
    """The exact next command for an entry that cannot be used (its reason is already in the entry's words)."""
    connection, kind, state, words = entry.get("connection_id"), entry.get("kind"), entry.get("state"), str(entry.get("words") or "")
    if kind == "unknown":
        return f"Take it out of the list: forgecommand jobs assign {job} followed by the connection ids you still want (forgecommand models list shows them)"
    if state == "CLOUD_OFF":
        if "air-gapped lock" in words:
            return "At the workstation, remove the lock: forgecommand settings set cloud.air_gapped_lock false  (then turn cloud connections on)"
        if "could not be read" in words:
            return "Check the stored settings: forgecommand settings show"
        return "Turn cloud connections on: forgecommand settings set cloud.connections on"
    if state == "UNREADABLE":
        return "Check the stored settings: forgecommand settings show"
    if state == "KEY_REFUSED":
        return f"Replace the key (the provider refused it): forgecommand secrets rotate {entry.get('key')}"
    if state in {"KEY_NOT_USABLE", "KEY_UNREADABLE"}:
        return f"Check the key and its hosts: forgecommand secrets show {entry.get('key')}"
    if kind == "local-model":
        return "Once its endpoint holds the job's role in a Fleet, requalify the Fleet: forgecommand qualification requalify-fleet"
    from .adapter_builtins import TOOL_KINDS
    if kind in TOOL_KINDS and not TOOL_KINDS[str(kind)].isolated:
        return f"This kind of tool cannot be used for a job. Replace it: forgecommand jobs assign {job} followed by the other connection ids (forgecommand models list shows them)"
    if state == "IDENTITY_UNREADABLE":
        return f"Check that the program is found: forgecommand models test {connection}"
    return f"Qualify it for this job: forgecommand jobs qualify {connection} {job}"


def _jobs_lines(result: dict[str, Any], *, with_fix: bool = True) -> list[str]:
    """Each job in a few lines: what it does, its list in words, which entry is in use, and every entry that cannot be used with its reason (and, unless the caller lists the fixes
    itself under "What to do next", the next command)."""
    out: list[str] = []
    for job in result.get("jobs") or []:
        if out:
            out.append("")
        out.append(f"{job['title']} - {job['does']}")
        out.append(f"  List: {job['list_words']}.")
        entries = [entry for entry in job.get("entries") or [] if isinstance(entry, dict)]
        waiting = " Work is waiting for it." if job.get("work_waiting") else ""
        if entries:
            chosen = next((entry for entry in entries if entry.get("in_use")), None)
            if chosen is not None:
                ending = f", qualification ends {when(str(chosen['expires_at']))}" if chosen.get("expires_at") else ""
                out.append(f"  Now: usable. {chosen['label']} ({chosen['connection_id']}) is in use{ending}.{waiting}")
            else:
                out.append(f"  Now: nothing in this list can be used, so the end of the list applies.{waiting}")
        elif waiting:
            out.append(f"  Now: nobody is assigned.{waiting}")
        for entry in entries:
            if entry.get("usable"):
                continue
            out.append(f"  Cannot be used: {entry['label']} ({entry['connection_id']}), entry {entry['position'] + 1}: {entry['words']}.")
            if with_fix:
                out.append(f"    Next: {_entry_fix(entry, str(job.get('job')))}")
    return out


def _jobs_actions(result: dict[str, Any]) -> list[str]:
    """What needs doing: the fix for every entry that cannot be used, and a job with work waiting but nothing to do it."""
    found: list[str] = []
    for job in result.get("jobs") or []:
        entries = [entry for entry in job.get("entries") or [] if isinstance(entry, dict)]
        for entry in entries:
            if not entry.get("usable"):
                found.append(f"{job['title']}: {entry['label']} ({entry['connection_id']}) cannot be used. " + _entry_fix(entry, str(job.get("job"))))
        if job.get("work_waiting") and not job.get("usable"):
            found.append(f"{job['title']} has work waiting and nothing that can do it. " + ("Fix the entries above." if entries else
                         f"Assign a connection: forgecommand jobs assign {job.get('job')} followed by a connection id (forgecommand models list shows them)."))
    return found


def _jobs_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    cloud = _CLOUD_WORDS.get(str(result.get("cloud_state")), str(result.get("cloud_state")))
    out = [f"Cloud connections are {cloud}. Each job tries its list in order. If nothing on the list can be used, Planner, Reviewer and Answerer turn to a person. "
           "Approval advice is different: no advice is shown, and the person deciding on the work does so without it.", ""]
    jobs = result.get("jobs") or []
    out += _jobs_lines(result, with_fix=False) if jobs else ["No jobs to show."]
    if not (result.get("connections") or []):
        out += ["", "No model connections exist yet, so Planner, Reviewer and Answerer turn to a person, and Approval advice shows no advice."]
        return out, ["Add a model connection first: forgecommand models list explains how."]
    first_job, first_connection = (jobs[0].get("job") if jobs else "planner"), (result.get("connections") or [{}])[0].get("id")
    out += ["", f"Change a list by naming the connections in the order to try them (example: forgecommand jobs assign {first_job} {first_connection}). forgecommand models list shows the connection ids."]
    return out, _jobs_actions(result)


def _jobs_qualify(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if result.get("status") == "DECLINED":
        return ["Nothing was asked of the tool: you did not answer yes."], []
    if result.get("status") == "NOTHING_NEEDED":
        return [str(result.get("message"))], []
    if "outcomes" in result:    # the last record of a run of several jobs (FC-31.4): one line for every job
        words = {"QUALIFIED": "qualified", "NOT_QUALIFIED": "not qualified", "NOT_RUN": "not run (the tool could not be asked)"}
        passed = result.get("status") == "ALL_QUALIFIED"
        out = [("Every job passed." if passed else "Not every job passed.")] + [f"  {item.get('job')}: {words.get(str(item.get('status')), str(item.get('status')))}" for item in result.get("outcomes") or []]
        return out, [] if passed else \
            _qualify_failed_steps(str(result.get("connection_id") or "CONNECTION"), [str(item.get("job")) for item in result.get("outcomes") or [] if item.get("status") != "QUALIFIED"])
    head = f"Job {result['step']}, {result.get('job')}: " if result.get("step") else ""
    if result.get("status") == "NOT_RUN":
        return [head + str(result.get("message"))], []
    passed = result.get("result") == "PASS"
    cases = [item for item in result.get("cases") or [] if isinstance(item, dict)]
    out = [head + ("Qualified. " if passed else "Not qualified. ") + f"{sum(1 for item in cases if item.get('passed'))} of {len(cases)} cases passed."]
    for item in [item for item in cases if not item.get("passed")][:LIST_LIMIT]:
        out.append(f"  failed: {item.get('name')}: {_short(item.get('detail') or item.get('reason') or '', 160)}")
        if item.get("reply"):      # what the model said (bounded and scrubbed when it was recorded)
            out.append(f"    reply: {_short(item.get('reply'), 600)}")
    if passed and result.get("expires_at"):
        out.append(f"The qualification lasts until {when(str(result['expires_at']))} and only for this exact model, effort and tool version.")
    if result.get("step"):     # the closing record of a run of several jobs carries the next steps
        return out, []
    return out, [] if passed else \
        _qualify_failed_steps(str(result.get("connection_id") or "CONNECTION"), [str(result.get("job") or "JOB")])


def _qualify_failed_steps(connection: str, jobs: list[str]) -> list[str]:
    """What to do after a job did not qualify: real steps only (R17-PLANNER-CLARIFY), never "adjust" with nothing named to adjust."""
    return [f"Try again: forgecommand jobs qualify {connection} {' '.join(jobs) or 'JOB'} (a model can answer differently on another try).",
            f"Or choose another model or effort for this connection: forgecommand models edit {connection} --model MODEL or --effort EFFORT, then qualify it again.",
            "Keep the jobs that passed: a job that did not qualify changes nothing else (forgecommand jobs show lists the jobs and who does them)."]


def _key_line(item: dict[str, Any]) -> str:
    """One stored key in words.  Never a value."""
    source = {"systemd": "a systemd credential of the controller's service", "encrypted": "kept encrypted in the controller's database", "openbao": "read from the key store"}.get(str(item.get("source")), str(item.get("source")))
    ref = item.get("source_ref") or {}
    where = f" ({ref.get('mount')}/{ref.get('path')}, field {ref.get('field')})" if item.get("source") == "openbao" and ref else ""
    version = f"version {item['version']}" if item.get("version") else "no version recorded yet"
    expires = f"stated expiry {item['expires_on']}" if item.get("expires_on") else "no stated expiry"
    users = ", ".join(item.get("users") or []) or "nothing yet"
    purpose = "an SSH key (signs in to a machine; never an API key): " if item.get("purpose") == "ssh" else ""
    return f"  `{item.get('name')}`: {purpose}{source}{where}; may be {'used with' if item.get('purpose') == 'ssh' else 'sent only to'} {', '.join(item.get('hosts') or [])}; {version}; {expires}; used by: {users}; status: {item.get('status_words')}"


def _secrets_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    items = result.get("keys") or []
    if result.get("problem"):
        return [f"The settings could not be read: {result['problem']}"], ["Restore the controller database from a backup (forgecommand backup verify, then forgecommand restore)."]
    entry = "on: an administrator who is a person can enter or rotate a key on the Admin page" if result.get("admin_entry") else "off: keys are entered at the workstation only"
    store = result.get("store")
    store_words = "none" if not store else f"{store.get('address')} (AppRole)"
    if not items:
        return ([f"No keys are stored, so no hosted API can be called. A fresh install has none: you add the ones you want. Entering keys on the Admin page is {entry}. Key store: {store_words}."],
                ["Add a key (the value is typed with hidden input, never an argument): forgecommand secrets add hosted-one --source encrypted --host api.example.test",
                 "Then connect a hosted API to it: forgecommand models add hosted-api-one --kind hosted-api --api your-api --base-url https://api.example.test/v1 --model your-model-name --key hosted-one"])
    out = [f"{_plural(len(items), 'stored key')}. Entering keys on the Admin page is {entry}. Key store: {store_words}."]
    out += [_key_line(item) for item in items]
    todo = [f"`{item['name']}`: {item['status_words']}. {item['fix']}" for item in items if item.get("status") not in {"ok", None} and item.get("fix")]
    return out, todo


def _secrets_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    out = [_key_line(result).lstrip()]
    if result.get("connections"):
        out.append(f"Connections that use it: {', '.join(result['connections'])}.")
    versions = result.get("versions") or []
    if versions:
        out.append("Versions, newest first:")
        for item in versions[:10]:
            how = {"command-line": "typed at the workstation", "admin-page": "entered on the Admin page", "source": "read from its source"}.get(str(item.get("entered_via")), str(item.get("entered_via")))
            proof = f", proved present by {str(item['presence']).replace('-', ' ')}" if item.get("presence") else ""
            out.append(f"  {item.get('version_id')}: {str(item.get('state')).lower()}, {how}{proof}, {when(str(item.get('created_at')))}")
    return out, ([f"{result['status_words']}. {result['fix']}"] if result.get("status") not in {"ok", None} and result.get("fix") else [])


def _secrets_added(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    name = result.get("name")
    out = [f"Done. The stored key `{name}` was added.", _key_line(result).lstrip(), "Its value is not shown anywhere and cannot be shown again."]
    if result.get("purpose") == "ssh":
        return out, [f"Print the line the machine needs: forgecommand ssh-machine authorized-key --print --machine-id example-machine --worker-root WORKER-ROOT --from CONTROLLER-ADDRESS (after adding the machine: "
                     f"forgecommand ssh-machine add --machine-id example-machine --host {(result.get('hosts') or ['ssh.example.test'])[0]} --user forgecommand-worker --key {name} --host-key-fingerprint SHA256:...)"]
    return out, [f"Connect a hosted API to it: forgecommand models add hosted-api-one --kind hosted-api --api your-api --base-url https://{(result.get('hosts') or ['api.example.test'])[0]}/v1 --model your-model-name --key {name}"]


def _secrets_rotated(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    if result.get("status") == "FAILED":
        out = [str(result.get("message"))]
        return out, [f"Check the new key with the provider, then run the rotation again: forgecommand secrets rotate {result.get('name', 'hosted-one')}"]
    name = result.get("name")
    proved = result.get("proved") or []
    out = [f"Done. The stored key `{name}` now uses version {result.get('version')} (it was {result.get('was_version')}). The old version is retired and its value wiped."]
    out.append(f"The new value was checked with one small call for {_plural(len(proved), 'connection')}: {', '.join(proved)}. Their qualification is unchanged." if proved else "No connection uses this key yet, so the new value was not checked against any provider.")
    if result.get("hosts_changed"):
        out.append(f"It may now be sent only to {', '.join(result.get('hosts') or [])}.")
    out += [str(note) for note in result.get("notes") or []]
    return out, []


def _secrets_removed(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    return [f"Done. The stored key `{result.get('name')}` was removed and its value wiped."], []


def _secrets_test(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    name = result.get("name")
    out = [f"Test of the stored key `{name}`: the value was read from its source (version {result.get('version')}). It was not shown."]
    if result.get("unrecorded_change"):
        out.append(f"The credential changed since the last recorded version ({result.get('recorded_version')}). Record the new one with: forgecommand secrets rotate {name}")
    connections = result.get("connections") or []
    if not connections:
        out.append("No connection uses this key, so no provider was asked.")
    for item in connections:
        out.append(f"  `{item.get('connection')}`: " + ("ok, " if item.get("ok") else "failed, ") + str(item.get("words")))
    if result.get("cleared"):
        out.append("The provider accepted the key again, so it is no longer marked refused.")
    if result.get("ok"):
        return out, []
    return out, [f"Replace the key: forgecommand secrets rotate {name}", f"Then test it again: forgecommand secrets test {name}"]


def _secrets_store_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    store = result.get("store")
    if not store:
        return (["No key store is set up. Keys are kept encrypted in the controller's database or read from systemd credentials."],
                ["To read keys from an OpenBao/Vault-compatible key store: forgecommand secrets store set --address https://bao.example.test:8200 --role-id-key store-role --secret-id-key store-secret"])
    out = [f"Key store: {store.get('address')}, reached with AppRole (mount {store.get('approle_mount')}).",
           f"The role ID is the stored key `{store.get('role_id_key')}` and the secret ID is `{store.get('secret_id_key')}`." + (f" Certificate authority file: {store['ca_file']}." if store.get("ca_file") else "")]
    return out, ["Check that the controller can log in: forgecommand secrets store test"]


def _secrets_store_test(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    out = [str(result.get("words"))]
    return out, ([] if result.get("ok") else ["Check the key store's address and AppRole, and the two stored keys: forgecommand secrets list"])


_DOCUMENT_WORDS = {"policies": "policies", "retry": "retry rules", "capacity": "capacity pools"}


def _policy_changed(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``policy set ...``, ``policy import`` and ``limits set-pool|remove-pool`` (Stage 17b.3a): what is now in force, what changed, every weakened rule."""
    if (declined := _declined(result)) is not None:
        return declined
    out: list[str] = []
    for key, version in sorted((result.get("versions") or {}).items()):
        was = (result.get("was_versions") or {}).get(key)
        out.append(f"The {_DOCUMENT_WORDS.get(key, key)} are now version {version}" + (f" (they were version {was})." if was is not None else "."))
    if result.get("assigned"):
        out.append(f"{_plural(len(result['assigned']), 'repository now uses', 'repositories now use')} the policy profile {result.get('profile')}: {', '.join(result['assigned'])}.")
    out += [str(line) for line in result.get("changes") or result.get("lines") or []]
    out += [str(line) for line in result.get("weakened") or []]
    if result.get("workstation_only"):
        out.append("This was a change only the workstation may make; the Admin page would have refused it.")
    out += [str(note) for note in result.get("notes") or []]
    return out, []


def _policy_history(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    versions = result.get("versions") or []
    out = [f"History of the {_DOCUMENT_WORDS.get(str(result.get('document')), 'documents')} (newest first):"]
    for item in versions:
        out.append(f"Version {item.get('version')}, {when(str(item.get('changed_at')))} by {item.get('changed_by')} ({item.get('source')}): {item.get('reason')}")
        out += [f"    {line}" for line in item.get("changes") or []]
    if not versions:
        out.append("Nothing is recorded yet.")
    return out, []


def _policy_exported(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    return ([f"The {_DOCUMENT_WORDS.get(str(result.get('document')), 'document')} (version {result.get('version')}) were written to {result.get('file')}. The file holds no secret."],
            [f"Change the values in the file, then import it: forgecommand policy import {oc._q(str(result.get('file')))}"])


def _pool_lines(pools: list[Any]) -> list[str]:
    return [f"- {pool.get('pool_id')}: at most {pool.get('limit')} {'slot' if pool.get('limit') == 1 and pool.get('unit', 'slots') == 'slots' else pool.get('unit', 'slots')} for {pool.get('words')}" + (f" ({pool['in_use']} in use)" if pool.get("in_use") is not None else "")
            for pool in pools or [] if isinstance(pool, dict)]


def _limits_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    pools = result.get("pools") or []
    out = [f"Capacity pools: version {result.get('version')}, changed {when(str(result.get('changed_at')))} by {result.get('changed_by')}."]
    out += _pool_lines(pools) if pools else ["There are no capacity pools. The worker limit, each machine's concurrency and each model server's own slots still limit how much runs at once."]
    how = result.get("how_to_change") or {}
    out += ["", f"Worker limit: {result.get('worker_limit')} (read-only here). {how.get('worker_limit')}",
            f"Inference slots: {result.get('inference_slots')} (read-only here). {how.get('inference_slots')}",
            f"Machine concurrency is read-only here. {how.get('machine_concurrency')}"]
    return out, ([] if pools else ["Limit a repository's work: forgecommand limits set-pool example-pool 1 --repository example/repo"])


def _groups_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    groups = result.get("groups") or []
    if not groups:
        return (["There are no repository groups yet. A group names several repositories for a change that is previewed first; it grants nobody anything."],
                ["Create one: forgecommand groups create example-group --label 'Example group'"])
    out = [f"Repository groups: {len(groups)}"]
    for item in groups:
        out.append(f"- {item.get('group_id')} ({item.get('label')}): {_plural(len(item.get('members') or []), 'member', 'members')}" + (f": {', '.join(item['members'])}" if item.get("members") else ""))
        for action in item.get("actions") or []:
            out.append(f"    applied {when(str(action.get('at')))}: {action.get('words')}")
    return out, []


def _groups_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    out = [f"The group {result.get('group_id')} ({result.get('label')}) has {_plural(len(result.get('members') or []), 'member', 'members')}" + (f": {', '.join(result['members'])}." if result.get("members") else ".")]
    if result.get("pools"):
        out.append(f"Capacity pools that limit it: {', '.join(result['pools'])}.")
    if result.get("assignments"):
        out.append(f"Repositories whose policy profile was assigned through it: {', '.join(result['assignments'])}.")
    for action in result.get("actions") or []:
        out.append(f"Applied {when(str(action.get('at')))} by {action.get('by')} to {_plural(len(action.get('members') or []), 'repository', 'repositories')}: {action.get('action_type')}")
    out.append("A group grants nobody anything, and a repository added later gets nothing until someone applies it.")
    return out, []


def _groups_changed(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if (declined := _declined(result)) is not None:
        return declined
    group = result.get("group_id")
    if result.get("deleted"):
        return [f"The group {group} was deleted. Nothing else changed: a group grants nothing, so deleting it takes nothing away."], []
    if "added" in result:
        names = result.get("changed") or []
        return ([f"{_plural(len(names), 'repository was', 'repositories were')} {'added to' if result['added'] else 'removed from'} the group {group}: {', '.join(names) or 'none'}.",
                 "A repository added to a group gains nothing from it." if result["added"] else "Everything already applied to a removed repository stays."], [])
    if "account" in result:
        names = result.get("changed") or []
        return [f"{'Shared' if result.get('level') else 'Stopped sharing'} {_plural(len(names), 'repository', 'repositories')} with {result['account']}"
                + (f" at the {result['level']} level" if result.get("level") else "") + f": {', '.join(names) or 'none'}. Only the group's current members were changed."], []
    if "grant" in result:
        names = result.get("changed") or []
        return [f"{_plural(len(names), 'repository', 'repositories')} {'may now use cloud connections' if result['grant'] else 'are local-only again'}: {', '.join(names) or 'none'}. "
                "Only the group's current members were changed." + ("" if result["grant"] else " " + ASSESSMENT_KEEPS_GOING)], []
    return [f"The group {group} ({result.get('label')}) is saved."], []


# --- the skill and tool-server registry (FC-20.2) ---------------------------------------------------------------------------

def _scope_words(scope: Any) -> str:
    text = str(scope or "deployment")
    return "everywhere in this deployment" if text == "deployment" else f"only repository {_short(text[len('project:'):], 80)}" if text.startswith("project:") else _short(text, 80)


def _skill_reach(item: dict[str, Any], assignments: Any) -> str:
    """Where a skill is given.  The entry's own scope says where it is registered (the whole deployment unless it was limited to one repository); who gets it is what the assignments say."""
    if assignments is None:
        text = str(item.get("scope") or "deployment")
        return "registered for the whole deployment" if text == "deployment" else _scope_words(text)
    allowed = [_target_words(entry.get("target")) for entry in assignments if entry.get("effect") == "allow"]
    return "given to " + ", ".join(allowed[:LIST_LIMIT]) + (f" and {len(allowed) - LIST_LIMIT} more" if len(allowed) > LIST_LIMIT else "") if allowed else "not given to anyone yet"


def _skill_line(item: dict[str, Any], assignments: Any = None) -> str:
    version = _short(item.get("version"), 32) if item.get("version") else "no version stated"
    return f"  {_short(item.get('id'), 48)}: {_short(item.get('name'), 80)}, version {version}, {item.get('status')}, {_skill_reach(item, assignments)}, package {digest(str(item.get('digest') or ''))}"


def _connection_registry_line(item: dict[str, Any]) -> str:
    where = "started by the controller" if item.get("kind") == "managed-stdio" else "reached at a web address"
    key = f", key `{_short(item['auth_key'], 48)}`" if item.get("auth_key") else ", no key"
    return f"  {_short(item.get('id'), 48)}: {_short(item.get('name'), 80)}, {where}, {item.get('status')}, {_scope_words(item.get('scope'))}{key}"


def _target_words(target: Any) -> str:
    kind, _, value = str(target).partition(":")
    return {"deployment": "the whole deployment", "project": f"the project {_short(value, 80)}", "role": f"the role {_short(value, 48)}", "account": f"the account {_short(value, 48)}",
            "agent": f"the agent connection {_short(value, 48)}"}.get(kind, _short(target, 80))


def _assigned_lines(assignments: Any) -> list[str]:
    if not assignments:
        return ["", "Assigned: to no one. An item that is not assigned is not effective anywhere."]
    out = ["", f"Assigned ({len(assignments)}):"]
    out += [f"  {'allowed' if item.get('effect') == 'allow' else 'denied'} for {_target_words(item.get('target'))}" for item in assignments[:LIST_LIMIT * 3]]
    if len(assignments) > LIST_LIMIT * 3:
        out.append(f"  ... and {len(assignments) - LIST_LIMIT * 3} more; full list in the log")
    return out


def _assign_hint(group: str, item: dict[str, Any]) -> str:
    where = str(item.get("scope") or "deployment")
    return f"Assign it: forgecommand {group} assign {_short(item.get('id'), 48)} --to {where} --plan"


def _skills_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if result.get("problem"):
        return [f"The skills could not be read: {_short(result['problem'], 200)}"], ["Check the stored settings: forgecommand settings show", "Restore the controller database from a backup if they cannot be read (forgecommand backup verify, then forgecommand restore)."]
    items = result.get("skills") or []
    if not items:
        return (["No skills are registered yet. A fresh install has none, and a registered skill is only a record: it grants no permission and nothing loads it into an agent."],
                ["Register one from a folder that holds a SKILL.md, and review it first: forgecommand skill add skills/example-skill --id example-skill --name \"Example skill\" --plan"])
    out = [f"{_plural(len(items), 'skill')} (settings version {result.get('version')}):"] + [_skill_line(item, (result.get('assignments') or {}).get(str(item.get('id')), []) if 'assignments' in result else None) for item in items[:LIST_LIMIT * 3]]
    if len(items) > LIST_LIMIT * 3:
        out.append(f"  ... and {len(items) - LIST_LIMIT * 3} more; full list in the log")
    waiting = next((item for item in items if item.get("status") in ("registered", "validated", "disabled")), None)
    first = _short(items[0].get("id"), 48)
    return out, ([f"{_short(waiting['id'], 48)} is {waiting['status']}, not enabled. Decide, then record it: forgecommand skill enable {_short(waiting['id'], 48)} --plan"] if waiting else []) + [f"Look at one: forgecommand skill inspect {first}"]


def _skill_inspect(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    item = result.get("skill") or {}
    name = _short(item.get("id"), 48)
    provenance = item.get("provenance") or {}
    out = [f"Skill {name}: {_short(item.get('name'), 80)}", _skill_line(item, result.get("assignments") if "assignments" in result else None).strip(),
           f"  Owner: {_short(item.get('owner'), 80)}. Came from: {str(provenance.get('kind', '?')).replace('-', ' ')} {_short(provenance.get('ref'), 120)}."]
    for label, key in (("Adapter kinds", "adapter_kinds"), ("Declared tools (names only)", "declared_tools"), ("Declared programs (names only)", "declared_executables")):
        if item.get(key):
            out.append(f"  {label}: {', '.join(_short(value, 60) for value in item[key][:LIST_LIMIT])}")
    package = result.get("package") or {}
    todo = [f"Change it: forgecommand skill edit {name} --name \"A new name\" --plan"]
    if not package.get("ok"):
        out += ["", f"Its package cannot be shown: {_short(package.get('problem'), 300)}"]
        return out, [f"Store the package again: forgecommand skill edit {name} --package skills/example-skill --plan"]
    out += ["", f"Package: {_plural(len(package.get('files') or []), 'file')}, {package.get('total_bytes')} bytes"]
    out += [f"  {_short(entry.get('path'), 120)} ({entry.get('bytes')} bytes)" for entry in (package.get("files") or [])[:LIST_LIMIT * 3]]
    if package.get("excerpt"):
        out += ["", "The start of SKILL.md:"] + [f"  {_short(line, 120)}" for line in package["excerpt"]]
    out += _assigned_lines(result.get("assignments"))
    checked = _checks_lines(result.get("checks"))
    out += checked
    out += _fixture_summary_lines(result.get("fixtures"), name)
    out += _variant_lines(result.get("variants"), name)
    out.append("")
    out.append("This is a record only: it grants no permission and nothing loads the skill into an agent yet.")
    return out, todo + ([f"Record the decision to use it: forgecommand skill enable {name} --plan"] if item.get("status") != "enabled" else [f"Record the decision not to use it: forgecommand skill disable {name} --plan"]) \
        + [_assign_hint("skill", item)] + [f"Check it against the agent tool now: forgecommand skill validate {name} --plan"]


def _skill_offers(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if result.get("problem"):
        return [f"The skills could not be read: {_short(result['problem'], 200)}"], ["Check the stored settings: forgecommand settings show"]
    offers = result.get("offers") or []
    words = {"on": "already turned on", "off": "not turned on", "id-in-use": "not turned on (another skill already uses this id)"}
    out = [f"{_plural(len(offers), 'starter skill')} ForgeCommand ships:"]
    for item in offers:
        out.append(f"  {_short(item.get('id'), 48)}: {_short(item.get('name'), 80)}, version {_short(item.get('version'), 16)}, {words.get(item.get('state'), 'unknown')}" + (f" ({item['status']})" if item.get("status") else ""))
        if item.get("summary"):
            out.append(f"      {_short(item['summary'], 200)}")
    out += ["", "A starter skill is written guidance only. Turning one on grants no permission."]
    first = next((item for item in offers if item.get("state") == "off"), None)
    return out, ([f"Turn one on (an administrator's decision): forgecommand skill add-starter {_short(first['id'], 48)} --target deployment --plan"] if first else ["Every starter is turned on or its id is in use. See your skills: forgecommand skill list"])


def _variant_lines(variants: Any, name: str) -> list[str]:
    """The adopted derived variants of a skill in ``skill inspect`` (FC-24); nothing for a skill with none."""
    if not isinstance(variants, list) or not variants:
        return []
    out = ["", f"{_plural(len(variants), 'adopted variant')} (a step for that agent tool is given an active variant in place of the format adapter's output; a stale one is never placed):"]
    for row in variants[:LIST_LIMIT]:
        out.append(f"  variant {_short(row.get('id'), 16)} for {_short(row.get('adapter_kind'), 48)} ({_short(row.get('adapter'), 40)}): {_short(row.get('status'), 60)}; source {_short(row.get('source_digest'), 12)}, "
                   f"variant {_short(row.get('variant_digest'), 12)}, task {_short(row.get('task_id'), 60)}")
    out.append(f"  Details: forgecommand skill variants {name}")
    return out


def _fixture_summary_lines(summary: Any, name: str) -> list[str]:
    """The short fixture summary of ``skill inspect`` (FC-23.3); nothing for a skill with no fixtures and no fixture problem."""
    if not isinstance(summary, dict):
        return []
    if summary.get("ok") is False:
        return ["", f"Fixtures: could not be read ({_short(summary.get('problem'), 200)})."]
    if not summary.get("fixtures") and not summary.get("problems"):
        return []
    out = ["", f"Fixtures: {_plural(int(summary.get('fixtures') or 0), 'fixture')}" + (f", {_plural(int(summary['problems']), 'problem')} (a fixture that cannot be read cannot be run)" if summary.get("problems") else "") + "."]
    for row in (summary.get("latest") or [])[:LIST_LIMIT]:
        out.append(f"  {_short(row.get('fixture'), 48)} on {_short(row.get('adapter_kind'), 48)}: {_short(row.get('result'), 12)}" + ("" if row.get("current") else " (for an earlier version of the skill)"))
    out.append(f"  Details: forgecommand skill fixtures {name}")
    return out


def _skill_fixtures(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``skill fixtures``: each fixture with its latest results for each agent tool and whether two agree (FC-23.3).  Reading only."""
    name = _short(result.get("skill"), 48)
    if result.get("ok") is False:
        return [f"The fixtures of the skill {name} cannot be shown: {_short(result.get('problem'), 300)}"], [f"Store the package again: forgecommand skill edit {name} --package skills/example-skill --plan"]
    fixtures, problems = result.get("fixtures") or [], result.get("problems") or []
    if not fixtures and not problems:
        return ([f"The skill {name} carries no fixtures. A fixture is a small throwaway repository with an objective and an expected outcome, kept inside the skill's package as fixtures/<name>/fixture.json with its seed files."],
                ["The format is described in docs/guides/skills.md, in the section on checking a skill with fixtures."])
    out = [f"{_plural(len(fixtures), 'fixture')} for the skill {name}:"] if fixtures else [f"The skill {name} has no fixture that can be run:"]
    for item in fixtures[:LIST_LIMIT * 3]:
        expects = "no file change" if item.get("expects") == "no change" else ", ".join(_short(path, 60) for path in item.get("expects") or [])
        out += [f"  {_short(item.get('name'), 48)}: {_short(item.get('objective'), 120)}", f"    Expects: {expects}; {_plural(int(item.get('assertions') or 0), 'assertion')}, {_plural(int(item.get('behaviour_checks') or 0), 'behavior check')}."]
        latest = item.get("latest") or []
        if not latest:
            out.append("    Not run yet.")
        for row in latest:
            line = (f"    {_short(row.get('adapter_kind'), 48)}: {_short(row.get('result'), 12)}, {_short(row.get('created_at'), 40)} by {_short(row.get('created_by'), 60)}, outcome {_short(row.get('outcome_digest'), 12)}"
                    + ("" if row.get("current") else "; for an earlier version of the skill or fixture"))
            out.append(line + ("" if row.get("evidence_verifies") else f"; its evidence file does not verify ({_short(row.get('evidence_problem'), 160)})"))
        out.append(f"    {_short((item.get('equivalence') or {}).get('words'), 300)}")
    out += [f"  Problem: {_short(text, 300)}" for text in problems[:LIST_LIMIT * 2]]
    out += ["", "A result is evidence for a person to read. It changes no status, setting or permission."]
    return out, [f"Run one (this uses the agent tool and its model endpoint, so it is a deliberate act): forgecommand skill fixture-run {name} --endpoint your-endpoint-id --reason \"why you are checking\""]


def _skill_fixture_run(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``skill fixture-run``: the outcome of each run (FC-23.3)."""
    name, adapter = _short(result.get("skill"), 48), result.get("adapter") or {}
    out = [f"Fixture check of the skill {name} on endpoint {_short(result.get('endpoint_id'), 60)} ({_short(adapter.get('kind'), 48)} agent tool, format adapter {_short(adapter.get('id'), 40)}@{adapter.get('version')}): {_short(result.get('result'), 12)}"]
    for run in (result.get("runs") or [])[:LIST_LIMIT * 2]:
        out.append(f"  {_short(run.get('fixture'), 48)}: {_short(run.get('result'), 12)} (outcome {_short(run.get('outcome_digest'), 12)})")
        if run.get("result") != "PASS" and run.get("reason"):
            out.append(f"    {_short(run.get('reason'), 300)}")
        out.append(f"    Evidence: {_short(run.get('evidence'), 200)}")
    out.append("PASS means the controller reached its human gate on verified work that satisfies the fixture. FAIL means the controller judged the work and it does not. ERROR means the check could not be judged.")
    out.append("The result is evidence only. It changes no status, setting or permission.")
    return out, [f"See the results: forgecommand skill fixtures {name}"]


def _finding_lines(findings: Any, *, indent: str = "      ") -> list[str]:
    """The failures and warnings of a verdict, one line each (notes are only context)."""
    shown = [item for item in findings or [] if item.get("severity") in ("failure", "warning")]
    out = [f"{indent}{'Problem' if item.get('severity') == 'failure' else 'Warning'}: {_short(item.get('message'), 240)}" for item in shown[:LIST_LIMIT * 2]]
    if len(shown) > LIST_LIMIT * 2:
        out.append(f"{indent}... and {len(shown) - LIST_LIMIT * 2} more; full list in the log")
    return out


def _verdict_line(item: dict[str, Any]) -> str:
    passed = item.get("verdict") == "PASS"
    old = " (made by an older version of the checks, so it is checked again when a step needs it)" if item.get("stale") else ""
    return (f"  Agent tool {_short(item.get('adapter_kind'), 48)} (identity {str(item.get('adapter_identity') or '')[:12]}): "
            f"{'passed its checks' if passed else 'did not pass its checks'}{old}" + (f", checked {_short(item.get('created_at'), 40)}" if item.get("created_at") else ""))


def _checks_lines(checks: Any) -> list[str]:
    """The latest check of a skill for each agent tool, for ``skill inspect``."""
    if not isinstance(checks, dict):
        return []
    lead = ["", *_kind_lines(checks)] if checks.get("kinds") else []
    if checks.get("ok") is False:
        return [*lead, "", f"Checks: could not be read ({_short(checks.get('problem'), 200)})."]
    verdicts = checks.get("verdicts") or []
    if not verdicts:
        return [*lead, "", "Checks: not checked yet. A skill is checked once for each agent tool, when it is registered or changed, with `skill validate`, or when a step first needs it. "
                "A step is given it only after it passes."]
    out = [*lead, "", "Checks (the latest for each agent tool):"]
    for item in verdicts[:LIST_LIMIT]:
        out.append(_verdict_line(item))
        out += _finding_lines(item.get("findings"))
    return out


def _kind_lines(checks: dict[str, Any]) -> list[str]:
    """For each kind of agent tool: the format adapter that prepares the skill for it, and whether the skill is declared for it (FC-23.2)."""
    declared = [str(item) for item in checks.get("declared_adapter_kinds") or []]
    out = ["Agent tools and their format adapters (a skill that names no agent tool works with any):" if not declared else
           f"Agent tools and their format adapters (the skill is declared for: {_short(', '.join(declared), 160)}):"]
    for item in (checks.get("kinds") or [])[:LIST_LIMIT * 2]:
        adapter = _short(item.get("adapter"), 40) if item.get("adapter") else "no adapter"
        out.append(f"  {_short(item.get('adapter_kind'), 48)}: adapter {adapter}, " + ("compatible" if item.get("compatible") else "not compatible: a step on this agent tool is not given the skill"))
    if checks.get("kinds_note"):
        out.append(_short(checks.get("kinds_note"), 300))
    return out


def _skill_validate(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``skill validate``: the plan, a declined check, or the findings for each agent tool."""
    if result.get("status") != "CHECKED":
        return _registry_changed(result)
    name = _short(result.get("id"), 48)
    out = [f"Checked the skill {name} (version {result.get('linter_version')} of the checks). Nothing in the registry changed."]
    problems = False
    for item in result.get("verdicts") or []:
        out.append(_verdict_line({**item, "created_at": None}))
        out += _finding_lines(item.get("findings"))
        problems = problems or item.get("verdict") != "PASS"
    out += [str(note) for note in result.get("notes") or []]
    out.append("A result is kept for each agent tool. A step is given the skill only when it passes for the agent tool that runs the step.")
    if problems:
        return out, [f"Fix what is listed, then check again: forgecommand skill edit {name} --package skills/example-skill --plan (or change what it declares with --tool and --executable)",
                     f"See its latest checks: forgecommand skill inspect {name}"]
    return out, [f"See its latest checks: forgecommand skill inspect {name}", f"Record the decision to use it: forgecommand skill enable {name} --plan"]


def _effective_rows(title: str, rows: list[dict[str, Any]]) -> list[str]:
    out = ["", f"{title}:"]
    if not rows:
        return out + ["  none registered"]
    out += [f"  {_short(row.get('id'), 48)}: {'allowed' if row.get('allowed') else 'not allowed'} - {_short(row.get('reason'), 120)}" for row in rows[:LIST_LIMIT * 3]]
    if len(rows) > LIST_LIMIT * 3:
        out.append(f"  ... and {len(rows) - LIST_LIMIT * 3} more; full list in the log")
    return out


def _skill_effective(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    context = result.get("context") or {}
    who = [f"the project {_short(context.get('project'), 80)}"] + [f"the {label} {_short(context[key], 80)}" for label, key in (("role", "role"), ("account", "account"), ("agent connection", "agent")) if context.get(key)]
    skills, connections = result.get("skills") or [], result.get("connections") or []
    out = [f"What would be effective for {', '.join(who)} (settings version {result.get('version')}):", *_effective_rows("Skills", skills), *_effective_rows("Tool-server connections", connections),
           "", "An item is allowed only when it is enabled, its project (if it has one) is this project, something allows it for this context and nothing denies it; a deny always wins.",
           "This only shows the result. Nothing loads a skill into an agent or starts a connection yet."]
    project = _short(context.get("project"), 80)
    first = (skills or connections or [{}])[0].get("id")
    group = "skill" if skills else "mcp"
    return out, ([f"Allow one for this project: forgecommand {group} assign {_short(first, 48)} --to project:{project} --plan"] if first else
                 ["Register one first: forgecommand skill add skills/example-skill --id example-skill --name \"Example skill\" --plan"])


def _health_line(health: Any, *, indent: str = "  ") -> str:
    """The health of a connection in one line, from the kept checks (FC-20.5b)."""
    if not isinstance(health, dict):
        return f"{indent}Health: not checked yet."
    words = _short(health.get("words") or "not checked yet", 220)
    when = f" (checked {_short(health.get('checked_at'), 40)})" if health.get("checked_at") else ""
    return f"{indent}Health: {words}{when}"


def _health_fix(name: str, item: dict[str, Any], health: Any) -> list[str]:
    """What to do next about a connection's health, as exact commands."""
    started = item.get("kind") == "managed-stdio"
    if not started and item.get("kind") != "external-http":
        return []
    state = (health or {}).get("state") if isinstance(health, dict) else None
    outcome = (health or {}).get("outcome") if isinstance(health, dict) else None
    key = _short(item.get("auth_key"), 48)
    if state in {"not_checked", "unreadable"} or state is None:
        return [f"Check it now (this {'starts the program in a sandbox' if started else 'contacts the address'}): forgecommand mcp probe {name} --plan"]
    if state == "changed":
        return [f"See what it lists, then declare the new list: forgecommand mcp accept-tools {name} --plan", f"Check it again: forgecommand mcp probe {name} --plan"]
    if state == "ok":
        declared = (health or {}).get("declared_count") or 0
        mark = [f"An administrator can mark which accepted tools only read (nothing calls a tool yet): forgecommand mcp mark-read-only {name} --plan, with --tool and the tool's name once for each accepted tool that only reads"] if declared and not item.get("read_only_tools") else []
        return ([f"Declare the tools it lists, so a later change is reported: forgecommand mcp accept-tools {name} --plan"] if not declared and (health or {}).get("tool_count") else []) + mark + [f"Check it again: forgecommand mcp probe {name} --plan"]
    fixes = {"auth_refused": [f"Replace the key the server refused, or name the right one: forgecommand mcp edit {name} --key {key if item.get('auth_key') else 'KEY-NAME'} --plan" if item.get("auth_key") else
                              "The server wants a key: store one (forgecommand secrets add) and name it: forgecommand mcp edit " + name + " --key KEY-NAME --plan"],
             "key_unusable": [f"Check the stored key and the hosts it is bound to: forgecommand secrets show {key}"] if item.get("auth_key") else [],
             "cloud_refused": ["See whether cloud connections are on and which repositories are granted: forgecommand repo cloud list", "Or use an address on this machine or the private network."],
             "unreachable": [f"Check the command and that the program runs: forgecommand mcp inspect {name}" if started else f"Check the address and that the server is running: forgecommand mcp inspect {name}"]}.get(str(outcome), [])
    return [*fixes, f"Check it again: forgecommand mcp probe {name} --plan"]


def _tools_lines(health: Any) -> list[str]:
    if not isinstance(health, dict) or not health.get("tools"):
        return []
    names = [_short(name, 80) for name in health["tools"][:20]]
    more = int(health.get("tool_count") or len(names)) - len(names)
    return [f"  Tools it lists ({health.get('tool_count')}): {', '.join(names)}" + (f" and {more} more" if more > 0 else "")]


def _mcp_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    if result.get("problem"):
        return [f"The tool-server connections could not be read: {_short(result['problem'], 200)}"], ["Check the stored settings: forgecommand settings show", "Restore the controller database from a backup if they cannot be read (forgecommand backup verify, then forgecommand restore)."]
    items = result.get("connections") or []
    if not items:
        return (["No tool-server connections are registered yet. A fresh install has none, and a registered connection is only a record: nothing starts it, contacts it or reads its key."],
                ["Register one that is reached at an address, and review it first: forgecommand mcp add --id tools-one --name \"Tools one\" --kind external-http --url https://tools.example.test/mcp --plan"])
    health = result.get("health") if isinstance(result.get("health"), dict) else {}
    out = [f"{_plural(len(items), 'tool-server connection')} (settings version {result.get('version')}):"]
    for item in items[:LIST_LIMIT * 3]:
        out += [_connection_registry_line(item), _health_line(health.get(str(item.get("id"))), indent="      ")]
    if len(items) > LIST_LIMIT * 3:
        out.append(f"  ... and {len(items) - LIST_LIMIT * 3} more; full list in the log")
    waiting = next((item for item in items if item.get("status") in ("registered", "validated", "disabled")), None)
    first = _short(items[0].get("id"), 48)
    return out, ([f"{_short(waiting['id'], 48)} is {waiting['status']}, not enabled. Decide, then record it: forgecommand mcp enable {_short(waiting['id'], 48)} --plan"] if waiting else []) + [f"Look at one: forgecommand mcp inspect {first}"]


def _mcp_inspect(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    item = result.get("connection") or {}
    name = _short(item.get("id"), 48)
    out = [f"Tool-server connection {name}: {_short(item.get('name'), 80)}", _connection_registry_line(item).strip(), f"  Owner: {_short(item.get('owner'), 80)}."]
    if item.get("url"):
        out.append(f"  Address (recorded; this listing does not contact it): {_short(item['url'], 200)}")
    if item.get("command"):
        out.append(f"  Program and arguments (run by the tool gateway only when the connection is assigned and its tools are accepted; this listing does not start it): {_whole(' '.join(str(part) for part in item['command']))}")
    health = result.get("health")
    out.append(_health_line(health))
    out += _tools_lines(health)
    if item.get("read_only_tools"):
        marked = item["read_only_tools"]
        out.append(f"  Marked read-only by an administrator ({len(marked)}; a statement the controller cannot check; only marked tools can be called through the tool gateway): {', '.join(_short(value, 60) for value in marked[:LIST_LIMIT])}")
    history = (health or {}).get("history") if isinstance(health, dict) else None
    if history:
        out.append("  Earlier checks:")
        out += [f"    {_short(row.get('probed_at'), 40)}: {_short(row.get('words'), 160)}" for row in history[:5]]
    out += _assigned_lines(result.get("assignments"))
    out += ["", "This shows what the kept checks say; looking at it contacts nothing. A connection grants no permission, and its key's value is never read here (only a probe reads it, and never shows it)."]
    return out, [*_health_fix(name, item, health), f"Change it: forgecommand mcp edit {name} --name \"A new name\" --plan",
                 (f"Record the decision not to use it: forgecommand mcp disable {name} --plan" if item.get("status") == "enabled" else f"Record the decision to use it: forgecommand mcp enable {name} --plan"),
                 _assign_hint("mcp", item)]


def _mcp_probe(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``mcp probe``: the plan, a declined check, or what the server answered."""
    if result.get("status") != "PROBED":
        return _registry_changed(result)
    name = _short(result.get("id"), 48)
    probe, health = result.get("probe") or {}, result.get("health") or {}
    out = [f"Checked the tool-server connection {name}: {_short(probe.get('words'), 300)}."]
    out += [str(line) for line in (result.get("lines") or [])[1:]]
    out += _tools_lines({"tools": probe.get("tools"), "tool_count": probe.get("tool_count")}) if probe.get("ok") else []
    out += [_short(note, 300) for note in result.get("notes") or []]
    out.append(_health_line(health))
    item = result.get("entry") or {}
    return out, (_health_fix(name, item, health) if item else [f"See its health: forgecommand mcp inspect {name}"]) + [f"See its health and earlier checks: forgecommand mcp inspect {name}"]


def _assessment_probe(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``assessments probe``: the plan, a declined check, or what the service answered (a read-only check; no run was started)."""
    if result.get("status") != "PROBED":
        return _registry_changed(result)
    name, probe = _short(result.get("id"), 48), result.get("probe") or {}
    out = [f"Checked the assessment connection {name}: {_short(probe.get('words'), 400)}."]
    out += [_short(line, 300) for line in (result.get("lines") or [])[1:]]
    out += [f"  - {_short(item, 200)}" for item in probe.get("problems") or []]
    if probe.get("ok"):
        todo = [f"Look at it: forgecommand assessments inspect {name}"]
        if probe.get("targets_missing"):
            todo.insert(0, f"Correct the missing targets by naming the ones to keep: forgecommand assessments edit {name} --help")
        return out, todo
    key = _short((result.get("entry") or {}).get("auth_key"), 48)
    return out, [f"Look at the connection: forgecommand assessments inspect {name}", f"Check that the service is running and that its stored key is still valid for it: forgecommand secrets show {key}"]


def _task_cancel(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``task cancel``: what became of the task and, when runs at an assessment service are being stopped, the controller's words for it (FC-37.15f)."""
    task_id, state = str(result["task_id"]), str(result["state"])
    if result.get("canceled") is False:
        return [_short(result.get("message") or "Nothing was canceled. The task is unchanged.", 300), f"Task {task_id}: {_words(state)}"], []
    out = [f"Task {task_id}: {_words(state)}."]
    if result.get("idempotent_replay"):
        out.append("It was already canceled; nothing more was done.")
    if result.get("worktree_preserved"):
        partial = result.get("partial_state") if isinstance(result.get("partial_state"), dict) else {}
        head = f" (at commit {_short(partial.get('head_sha'), 40)})" if partial.get("head_sha") else ""
        out.append(f"Its worktree is kept with the work done so far{head}: {_short(result.get('worktree'), 300)}")
        if partial.get("capture_error"):
            out.append(f"The worktree's state could not be recorded: {_short(partial.get('capture_error'), 300)}")
    if int(result.get("assessment_runs_stopping") or 0) > 0:
        out.append(_short(result.get("assessment_words"), 300))
    return out, [f"See where its security-assessment steps stand: forgecommand assessments runs --task {_short(task_id, 128)}"] if int(result.get("assessment_runs_stopping") or 0) > 0 else []


def _assessment_runs(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``assessments runs``: each step with where it stands (counts and codes only; never a finding's text, an address or a key)."""
    steps = result.get("steps") or []
    if not steps:
        return ["No task has security-assessment steps" + (f" for {_short(result.get('task'), 80)}" if result.get("task") else "") + "."], ["A plan names a step when the planner proposes one and you confirm the plan; see the connections: forgecommand assessments list"]
    out = [f"{len(steps)} assessment step{'s' if len(steps) != 1 else ''}:"]
    held = []
    for item in steps:
        counts = item.get("counts")
        if not counts:
            shown = ""
        elif any(counts.values()):
            shown = " - " + ", ".join(f"{name.lower()} {count}" for name, count in counts.items() if count)
        else:
            shown = " - no findings"
        report = f", report {item['report']}" if item.get("report") else ""
        out.append(f"  {_short(item.get('task_id'), 80)} step {int(item['position']) + 1}: {_short(item.get('connection'), 48)}/{_short(item.get('profile'), 80)} on {_short(item.get('target'), 64)} is {item.get('state')}{shown}{report}")      # (a state of "stopping" is shown as it is: its words, below, say the task was canceled and the stop is awaited)
        out.append(f"      {_short(item.get('words'), 300)}")
        if item.get("evidence_verifies") is False:
            out.append(f"      {_short(item.get('evidence_problem') or 'the evidence file does not verify', 300)}")
        if item.get("state") == "error" and (item.get("gate") or {}).get("enabled"):
            held.append(item)
    todo = []
    for item in held[:3]:
        number = int(item["position"]) + 1
        todo.append(f"Try step {number} of {item['task_id']} again: forgecommand assessments retry {item['task_id']} {number}")
        todo.append(f'Or set it aside with your reason: forgecommand assessments waive {item["task_id"]} {number} --reason "Reviewed the error; this change does not touch what the scan covers" (example reason: replace it with your own)')
    return out, todo or ["See the connections the steps use: forgecommand assessments list"]


def _run_status_words(value: Any) -> str:
    """An assessment service's run status as a person reads it.  The service spells it "cancelled"; the JSON answer and the audit row keep that value."""
    status = _short(value, 32)
    return "canceled" if status == "cancelled" else status


def _assessment_step_change(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``assessments retry``, ``waive`` and ``stop``: the plan, a declined change, or what was done."""
    status = result.get("status")
    if status in {"PLAN", "DECLINED"}:
        return _registry_changed(result)
    if result.get("action") == "stop":
        done = result.get("result") or {}
        out = [f"Done. The assessment service was asked to stop the run: {_short(result.get('title'), 200)}.", f"The service says the run is {_run_status_words(done.get('run_status'))}."] + [_short(line, 300) for line in result.get("lines") or []]
        return out, [f"See where the task's steps stand: forgecommand assessments runs --task {_short(result.get('id'), 128)}"]
    verb = "set aside" if result.get("action") == "waive" else "started again"
    out = [f"Done. The step was {verb}: {_short(result.get('title'), 200)}."] + [_short(line, 300) for line in result.get("lines") or []]
    return out, [f"See where the task's steps stand: forgecommand assessments runs --task {_short(result.get('id'), 128)}"]


def _registry_changed(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    group = result.get("group") if result.get("group") in ("mcp", "assessments") else "skill"
    name, status = _short(result.get("id"), 48), result.get("status")
    if status == "DECLINED":
        return ["Nothing was changed: you did not answer yes."], ["Run the command again and answer y, or review it first by adding --plan."]
    if status == "UNCHANGED":
        return ["Nothing would change; nothing was done."] + [str(note) for note in result.get("notes") or []], [f"See the registry: forgecommand {group} list"]
    lines = [str(line) for line in result.get("lines") or []]
    notes = [str(note) for note in result.get("notes") or []]
    if status == "PLAN":
        shown = str(result.get("precondition_digest") or "")
        out = [f"Plan: {_short(result.get('title'), 200)}", *lines, *notes, "", "This is a plan only. Nothing was changed.", f"Plan digest: {shown}"]
        command = str(result.get("confirm_command") or "")
        return out, ([f"To apply exactly this change, run: {command}", "It is refused if the registry or the command is different by then."] if command else
                     [f"To apply exactly this change, run the same command again with --confirm {shown} in place of --plan. It is refused if the registry or the command is different by then."]) \
            + ["Or run the same command without --plan from a terminal, to be shown the change and asked."]
    out = [f"Done. {_short(result.get('title'), 200)}. The settings are now version {result.get('version')}.", *lines, *notes]
    for item in result.get("lint") or []:
        out.append(_verdict_line({**item, "created_at": None}).strip())
        out += _finding_lines(item.get("findings"), indent="    ")
    action = result.get("action")
    if action == "remove":
        return out, [f"See what is left: forgecommand {group} list"]
    if action == "unassign":
        return out, [f"See what is still assigned: forgecommand {group} inspect {name}"]
    entry = result.get("entry") or {}
    todo = [f"Look at it: forgecommand {group} inspect {name}"]
    if entry.get("status") in ("registered", "validated", "disabled"):
        todo.append(f"When you decide to use it, record that: forgecommand {group} enable {name} --plan")
    return out, todo



# --- pre-approved plan templates for an automation principal (FC-21.1) -------------------------------------------------------

_STANDING_WORDS = {
    "IN_FORCE": "usable", "REVOKED": "revoked: it can no longer be used", "SUPERSEDED": "replaced by a newer version", "EXPIRED": "expired: it can no longer be used",
    "CONFIRMER_LOST": "not usable: the person who confirmed it no longer holds approve, or their account is disabled or removed",
    "MEMBERS_CHANGED": "not usable: the repositories it covers changed since it was confirmed", "UNREADABLE": "not usable: it could not be read safely",
}


_NO_TOKEN_WORDS = ("usable, but cannot submit until its principal has an active access token "
                   "(forgecommand token issue, with --kind automation and --scope job:submit)")


def _standing_words(item: dict[str, Any]) -> str:
    """Where a template stands, in words; a usable template whose principal has no active job:submit token says it cannot submit yet."""
    standing = str(item.get("standing"))
    if standing == "IN_FORCE" and item.get("principal_has_token") is False:
        return _NO_TOKEN_WORDS
    return _STANDING_WORDS.get(standing, "not usable")


def _template_where(item: dict[str, Any]) -> str:
    return _short(item.get("target_id"), 80) if item.get("target_kind") == "repository" else f"the group {_short(item.get('target_id'), 80)}"


def _template_line(item: dict[str, Any]) -> str:
    return (f"  {_short(item.get('template_id'), 24)} version {item.get('version')}: {_short(item.get('principal_id'), 60)} in {_template_where(item)}, up to {item.get('risk_ceiling')} risk, "
            f"until {_short(_local_when(str(item.get('expires_at'))), 40)}, {_standing_words(item)}")


def _templates_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    items = result.get("templates") or []
    if not items:
        return (["No plan templates are confirmed yet. A fresh install has none, so no automation principal can submit work: a template is the one decision a person makes, once, so that "
                 "automation can submit bounded work without a person confirming each plan."],
                ["Confirm one and review it first: forgecommand plan-template set --principal example-automation --repository example-project --risk-ceiling LOW --write-scope 'docs/**' "
                 "--max-tier basic --max-tasks 4 --expires-at 2027-01-31 --description 'Documentation updates' --plan"])
    out = [f"{_plural(len(items), 'plan template')}:"] + [_template_line(item) for item in items[:LIST_LIMIT * 3]]
    if len(items) > LIST_LIMIT * 3:
        out.append(f"  ... and {len(items) - LIST_LIMIT * 3} more; full list in the log")
    first = _short(items[0].get("template_id"), 24)
    return out, [f"Look at one: forgecommand plan-template show {first}"]


def _template_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    item = result.get("template") or {}
    name = _short(item.get("template_id"), 24)
    checks = item.get("required_checks") or []
    out = [f"Plan template {name}, version {item.get('version')}: {_standing_words(item)}.",
           f"  For the automation principal {_short(item.get('principal_id'), 60)}, in {_template_where(item)}" + (f" ({', '.join(_short(member, 60) for member in (item.get('members') or [])[:5])})" if item.get("target_kind") == "group" else "") + ".",
           f"  Up to {item.get('risk_ceiling')} risk, at most {_plural(int(item.get('max_tasks') or 0), 'task')}, at most the {item.get('max_tier')} capability tier.",
           f"  It may change only: {', '.join(_short(path, 80) for path in (item.get('write_scope') or [])[:8])}.",
           "  Every plan must run: " + (", ".join(f"`{_short(check, 100)}`" for check in checks[:6]) if checks else "no particular check") + ".",
           f"  Until {_short(_local_when(str(item.get('expires_at'))), 40)}. Confirmed {_short(_local_when(str(item.get('confirmed_at'))), 40)} by {_short(item.get('confirmed_by'), 60)}.",
           f"  Description: {_short(item.get('description'), 300)}",
           "  The principal has an active access token with job:submit." if item.get("principal_has_token") else
           "  The principal has no active access token with job:submit, so it cannot submit anything yet (forgecommand token issue, with --kind automation and --scope job:submit)."]
    for event in item.get("revocations") or []:
        out.append(f"  Revoked {_short(_local_when(str(event.get('occurred_at'))), 40)} by {_short(event.get('actor'), 60)}: {_short(event.get('reason'), 200)}")
    if len(item.get("history") or []) > 1:
        out.append(f"  Versions: {', '.join(str(entry.get('version')) for entry in item['history'])} (every change was a new confirmation; only the newest can be used).")
    out.append("A template only bounds what the principal may submit. It starts nothing, and it is checked again every time the principal submits.")
    revoke = "" if item.get("standing") == "REVOKED" else f"Stop it at once: forgecommand plan-template revoke {name} --reason 'No longer needed' --plan"
    return out, [line for line in (revoke, "See every template: forgecommand plan-template list") if line]


def _template_changed(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    status = result.get("status")
    if status == "DECLINED":
        return ["Nothing was changed: you did not answer yes."], ["Run the command again and answer y, or review it first by adding --plan."]
    name = _short(result.get("template_id") or result.get("template"), 24)
    if status == "UNCHANGED":
        return ["Nothing would change; nothing was done."] + [str(note) for note in result.get("notes") or []], ["See the templates: forgecommand plan-template list"]
    lines, notes = [str(line) for line in result.get("lines") or []], [str(note) for note in result.get("notes") or []]
    if status == "PLAN":
        shown = str(result.get("precondition_digest") or "")
        out = [f"Plan: {_short(result.get('title'), 200)}", *lines, *notes, "", "This is a plan only. Nothing was changed.", f"Plan digest: {shown}"]
        return out, [f"To apply exactly this change, run the same command again with --confirm {shown} in place of --plan. It is refused if the template, the principal or the target's members are different by then.",
                     "Or run the same command without --plan from a terminal, to be shown the change and asked."]
    if status == "REVOKED":
        return [str(result.get("message") or f"Template {name} was revoked."), "The principal's next submission under it is refused, with nothing cached."], ["See the templates: forgecommand plan-template list"]
    out = [str(result.get("message") or f"Plan template {name} is confirmed."), *lines[:1], *notes]
    return out, [f"Look at it: forgecommand plan-template show {name}", "Give the principal an access token if it has none: forgecommand token issue, with --kind automation and --scope job:submit"]


def _callback_secret(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``principal callback enable`` and ``rotate``: the one place a callback signing secret is shown, and only once; the JSON log redacts it."""
    secret, principal = str(result["secret"]), str(result["principal_id"])
    rotated = "overlap_seconds" in result
    out = ["Callback signing secret created. Copy it now: it is shown only once and cannot be recovered.", "", f"    {secret}", "",
           f"Principal: {principal}", f"Secret id: {result.get('secret_id')}"]
    if rotated:
        out += [f"The previous secret stays in force for {int(result['overlap_seconds']) // 3600} hour(s)" + (f" (until {when(str(result['previous_ends_at']))})" if result.get("previous_ends_at") else "")
                + ", so each delivery in that time carries a signature for the new secret and one for the previous secret, newest first."]
    else:
        out += ["Hosts the controller may send to: " + ", ".join(str(host) for host in result.get("hosts") or []),
                "Plain http: " + ("allowed for this principal, and in effect" if result.get("plain_http_in_effect") else "allowed for this principal, but not in effect until the setting jobs.callback_plain_http is on" if result.get("allow_http") else "not allowed (https only)")]
    out += ["", "Give the secret to the receiver now. The receiver checks the signature of every delivery, and a callback only says that reading the job is worth doing now: polling stays the authority."]
    return out, [f"See what is set: forgecommand principal callback show --principal {principal}", f"Make a new secret later: forgecommand principal callback rotate --principal {principal}"]


def _callback_changed(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``principal callback disable`` and ``show``."""
    principal = str(result["principal_id"])
    if "secrets_retired" in result:
        return ([f"Callbacks are off for {principal}.", f"{int(result.get('secrets_retired') or 0)} secret(s) were retired and {int(result.get('deliveries_refused') or 0)} waiting delivery(ies) ended refused.",
                 "Jobs the principal already submitted keep working; they are read by polling."], [f"Turn them on again: forgecommand principal callback enable --principal {principal} --host receiver.example.test"])
    out = [f"Callbacks for {principal}: {'on' if result.get('enabled') else result.get('state')}"]
    if result.get("hosts"):
        http_words = "allowed, and in effect" if result.get("plain_http_in_effect") else "allowed for this principal, not in effect (the setting jobs.callback_plain_http is off)" if result.get("allow_http") else "not allowed (https only)"
        out += [f"Hosts: {', '.join(str(host) for host in result['hosts'])}", f"Plain http: {http_words}"]
        for item in result.get("secrets") or []:
            out.append(f"Secret {item['secret_id']}: made {when(str(item['created_at']))}" + (f", ends {when(str(item['expires_at']))}" if item.get("expires_at") else ", no end set"))
    else:
        out.append("Nothing is set. Without callbacks the principal reads its jobs by polling, which always works.")
    return out, None


def _repo_add_plan(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``repo add``: the entry is printed once; the copies of it under ``after.adds`` and ``inputs`` repeat it and are left out."""
    entry = result.get("entry")
    shown = dict(result)
    if isinstance(shown.get("after"), dict) and isinstance(entry, dict):
        shown["after"] = {k: v for k, v in shown["after"].items() if not (k == "adds" and list((v or {}).values()) == [entry])}
    if isinstance(shown.get("inputs"), dict):
        shown["inputs"] = {k: v for k, v in shown["inputs"].items() if not (k == "entry" and v == entry)}
    return ["Result of `forgecommand repo add`:"] + _lines(_for_a_person(shown)), None


_LOCAL_ONLY = "none (local only)"


def _for_a_person(value: Any) -> Any:
    """A repository entry as a person reads it: the checkout's device and inode binding stay in the log, and an entry with no remote yet shows
    its provider and remote URL as "none (local only)" instead of a placeholder value (the result and its JSON are unchanged)."""
    if isinstance(value, list):
        return [_for_a_person(item) for item in value]
    if not isinstance(value, dict):
        return value
    shown = {k: _for_a_person(v) for k, v in value.items() if not str(k).endswith("_dev_ino")}
    if shown.get("remote_url") == "LOCAL_ONLY_PENDING_REVIEW":
        shown["remote_url"] = _LOCAL_ONLY
        if "provider" in shown:
            shown["provider"] = _LOCAL_ONLY
    return shown


def _repo_list(result: Any) -> tuple[list[str], list[str] | None]:
    """``repo list``: an empty list says so, and why a repository just registered may not be listed yet; otherwise the usual lines."""
    if isinstance(result, list) and not result:
        return ["Result of `forgecommand repo list`:",
                "No repository is registered yet. Register one with `forgecommand repo add` (`forgecommand repo add --help` shows the options).",
                "The controller reads the registry when it starts: a repository registered while it runs is listed here once the controller has been started again."], None
    if not (isinstance(result, list) and all(isinstance(row, dict) and "repository_id" in row for row in result)):
        raise ValueError("the usual lines")
    out = ["Result of `forgecommand repo list`:"]
    for row in result:
        out.append(f"- {row['repository_id']}: {row.get('local_checkout')}, branch {row.get('default_branch')}, {row.get('visibility')}, "
                   f"local only: {_yes_no(_repo_local_only(row))}, paused: {_yes_no(_repo_paused(row))}")
    return out, None


def _yes_no(flag: bool) -> str:
    return "yes" if flag else "no"


def _repo_local_only(row: dict[str, Any]) -> bool:
    return row.get("remote_url") == "LOCAL_ONLY_PENDING_REVIEW"


def _repo_paused(row: dict[str, Any]) -> bool:
    return str(row.get("paused")).strip().lower() in {"1", "true", "yes"}


def _repo_show(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``repo show``: one repository in words. A local checkout names no provider and no remote, and the paused flag reads yes or no."""
    if "repository_id" not in result:
        raise ValueError("the usual lines")
    local = _repo_local_only(result)
    out = [f"Repository: {result['repository_id']}", f"Checkout: {result.get('local_checkout')}", f"Branch: {result.get('default_branch')}",
           f"Visibility: {result.get('visibility')}"]
    if local:
        out.append("Remote: none, this repository is local only")
    else:
        out += [f"Provider: {result.get('provider')}", f"Owner or namespace: {result.get('owner_or_namespace')}", f"Remote: {result.get('remote_url')}"]
    out += [f"Policy profile: {result.get('policy_profile')}", f"Integration strategy: {result.get('integration_strategy')}",
            f"Network requirement: {result.get('network_requirement')}"]
    targets = result.get("publication_targets_json")
    try:
        count = len(json.loads(targets)) if isinstance(targets, str) else len(targets or [])
    except (ValueError, TypeError):
        count = 0
    out += [f"Publication targets: {count if count else 'none'}", f"Paused: {_yes_no(_repo_paused(result))}"]
    return out, None


def _repo_pause_resume(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``repo pause`` and ``repo resume``: one sentence naming the repository."""
    if "paused" in result:
        return [f"Repository {result['paused']} is paused. New work for it waits until you run `forgecommand repo resume {result['paused']}`."], None
    return [f"Repository {result['resumed']} is no longer paused. Work for it can start again."], None


def _certificates_list(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``certificates list``: a certificate that does not exist yet is one plain line, not a row of "none" fields."""
    def row(item: Any) -> Any:
        if isinstance(item, dict) and not item.get("path") and not item.get("sha256"):
            ident = str(item.get("id") or "")
            what = str(item.get("what") or ident or "certificate")
            if ident and ident != what:
                what = f"{ident} ({what})"      # the id is what `certificates renew` and `doctor` name
            if ident == "machine-ca":
                return f"{what}: no machine authority yet (it is made the first time a machine is added)"
            return f"{what}: {item.get('note') or 'not created yet'}"
        return item
    shown = {**result, "certificates": [row(item) for item in result.get("certificates") or []]}
    return ["Result of `forgecommand certificates list`:"] + _lines(shown), None


def _agent_tool_status(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``agent-tool status``: the process exit code stays in the JSON (the shell has it), and the Fleet note is in words."""
    shown = {k: v for k, v in result.items() if k not in {"exit_code", "active_fleet_note"}}
    shown["active_tools"] = [{k: v for k, v in tool.items() if k != "short_digest"} if isinstance(tool, dict) else tool for tool in result.get("active_tools") or []]     # (the digest is shown once)
    note = result.get("active_fleet_note")
    if note:
        shown["active_fleet_note"] = "No Fleet is active." if note == "NO_ACTIVE_FLEET_EPOCH" else "The active Fleet could not be read."
    remediations = {str(item["remediation"]) for item in _walk_dicts(result) if item.get("remediation")}
    todo = [step for step in actions(result) if step not in remediations]       # the Remediation line above is the next step; it is not said a second time
    return ["Result of `forgecommand agent-tool status`:"] + _lines(shown), todo


def _walk_dicts(value: Any, depth: int = 0) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if depth > 6:
        return found
    if isinstance(value, dict):
        found.append(value)
        for item in value.values():
            found += _walk_dicts(item, depth + 1)
    elif isinstance(value, list):
        for item in value[:50]:
            found += _walk_dicts(item, depth + 1)
    return found


def _agent_tool_qualify(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``agent-tool qualify``: the message ends with its `Next:` step and a command, so it is printed whole; a cut sentence would lose them."""
    return ["Result of `forgecommand agent-tool qualify`:"] + _lines(result, whole=frozenset({"message"})), None


def _agent_tool_rollback(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """``agent-tool rollback --plan``: the plan in words.  The plan's own `requires_confirmation` is only the manifest's confirm-with-digest flag; an activation
    always needs at least one confirmation (FLEET_ACTIVATION), so the lines say how many are needed and how many the plan names.  Another result (the
    activation `--confirm` prints) is not a plan: it raises KeyError and is printed by the general lines."""
    from . import cli
    plan = {key: result[key] for key in ("fleet_id", "manifest_digest", "head", "controller_head", "selected_capability_roles", "deployment_profile_id",
                                         "resource_snapshot", "qualification_snapshot", "network_posture", "confirmation_ids", "plan_digest", "logical_only")}
    needed = cli.rollback_confirmation_types()
    named = [str(ident) for ident in plan["confirmation_ids"]]
    out = ["Result of `forgecommand agent-tool rollback --plan`:"]
    out += _lines({key: plan[key] for key in ("fleet_id", "manifest_digest", "head", "controller_head", "selected_capability_roles", "deployment_profile_id")})
    out.append("Resource snapshot:")
    for capability_id, resources in plan["resource_snapshot"].items():
        shown = {key: (f"{value:,}" if isinstance(value, int) and not isinstance(value, bool) else str(value).lower() if key == "max_risk" else value) for key, value in resources.items()}
        out.append(f"  Capability {capability_id}:")
        out += _lines(shown, 2)
    out += _lines({key: plan[key] for key in ("qualification_snapshot", "network_posture")})
    out.append(f"Confirmations needed: {len(needed)} ({', '.join(needed)})")
    if named:
        out.append(f"This plan names {_plural(len(named), 'confirmation id')}: {', '.join(named)}")
    else:
        out.append("This plan names no confirmation ids")
    out += _lines({"plan_digest": plan["plan_digest"], "logical_only": plan["logical_only"]})
    todo: list[str] = []
    if len(named) < len(needed):
        todo.append("Plan again with one --confirm-id per confirmation type; the ids are part of the plan digest.")
    todo += ["Confirm each type against this plan with `forgecommand fleet confirm-activation`.",
             "Then run `forgecommand agent-tool rollback --confirm` with the plan digest printed above, and `--plan-file` with the file that holds this plan."]
    return out, todo


def _endpoint_roles(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """The tier warnings carry a command, so they are printed whole; a cut sentence would lose it."""
    return ["Result of `forgecommand setup endpoint roles`:"] + _lines(result, whole=frozenset({"warnings", "repair_tasks"})), None


_SETUP_PATH_WHOLE = frozenset({"home", "xdg_config_home", "config_root", "state_root", "repository_roots", "endpoint_file", "launcher_path", "unit_path",
                               "api_listen", "api_allow_origins", "worker_listen", "path", "backup", "journal_path",
                               "apply_record_path", "unchanged"})     # paths and addresses a person copies; a mutation's `content` (a file body preview) stays cut
_SETUP_PATH_SUFFIXES = ("_executable", "_configuration_root")    # the program and configuration folder of each runtime the setup finds


def _setup_path_keys(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        found.update(key for key in value if isinstance(key, str) and key.endswith(_SETUP_PATH_SUFFIXES))
        for item in value.values():
            found |= _setup_path_keys(item)
    elif isinstance(value, list):
        for item in value:
            found |= _setup_path_keys(item)
    return found


def _setup_paths_renderer(title: str) -> Callable[[Any], tuple[list[str], list[str] | None]]:
    def _setup_paths_whole(result: Any) -> tuple[list[str], list[str] | None]:
        return [f"Result of `forgecommand {title}`:"] + _lines(result, whole=_SETUP_PATH_WHOLE | _setup_path_keys(result)), None
    return _setup_paths_whole


def _api_listener(result: dict[str, Any]) -> tuple[list[str], list[str] | None]:
    """The start lines carry every dashboard address, so they are printed whole; a cut line would hide the last addresses."""
    return ["Result of `forgecommand setup api-listener`:"] + _lines(result, whole=_START_LINE_WHOLE), None


_DEDICATED: dict[tuple[str, ...], Callable[[dict[str, Any]], tuple[list[str], list[str] | None]]] = {
    ("setup", "inspect"): _setup_paths_renderer("setup inspect"), ("setup", "plan"): _setup_paths_renderer("setup plan"),
    ("setup", "endpoint", "roles"): _endpoint_roles, ("setup", "api-listener"): _api_listener, ("setup", "worker-listener"): _worker_listener,
    ("repo", "list"): _repo_list, ("repo", "show"): _repo_show, ("repo", "pause"): _repo_pause_resume, ("repo", "resume"): _repo_pause_resume,("certificates", "list"): _certificates_list, ("agent-tool", "status"): _agent_tool_status, ("agent-tool", "qualify"): _agent_tool_qualify, ("agent-tool", "rollback"): _agent_tool_rollback,
    **{("policy", "set", verb): _policy_changed for verb in ("flag", "allowlist", "limit", "retry", "create-profile", "delete-profile", "repo-profile")},
    ("repo", "add"): _repo_add_plan, ("policy", "import"): _policy_changed, ("policy", "history"): _policy_history, ("policy", "export"): _policy_exported, ("limits", "set-pool"): _policy_changed,
    ("limits", "remove-pool"): _policy_changed, ("limits", "show"): _limits_show, ("groups", "list"): _groups_list, ("groups", "show"): _groups_show,
    **{("groups", verb): _groups_changed for verb in ("create", "rename", "delete", "add", "remove", "share", "unshare", "cloud")},
    ("secrets", "list"): _secrets_list, ("secrets", "show"): _secrets_show, ("secrets", "add"): _secrets_added, ("secrets", "rotate"): _secrets_rotated,
    ("secrets", "remove"): _secrets_removed, ("secrets", "test"): _secrets_test, ("secrets", "store", "show"): _secrets_store_show, ("secrets", "store", "test"): _secrets_store_test,
    ("secrets", "store", "set"): _models_change, ("secrets", "store", "clear"): _models_change,
    ("requests", "clear"): _requests_action, ("requests", "clear-finished"): _requests_action, ("requests", "restore"): _requests_action,
    ("changeset", "show"): _changeset_show, ("changeset", "approve"): _changeset_decided, ("changeset", "reject"): _changeset_decided,
    ("status",): _status, ("doctor",): _doctor, ("fleet", "list"): _fleet_list, ("qualification", "run"): _qualification_run,
    ("upgrade", "plan"): _upgrade_plan, ("backup",): _backup, ("restore", "plan"): _restore, ("restore", "apply"): _restore,
    ("machine", "readiness"): _machine_readiness,
    ("machine", "code", "create"): _machine_code_created, ("machine", "code", "list"): _machine_code_list, ("machine", "code", "revoke"): _machine_code_revoked,
    ("cluster", "add"): _cluster_added, ("cluster", "change"): _cluster_changed, ("cluster", "check"): _cluster_checked, ("cluster", "show"): _cluster_show,
    ("ssh-machine", "add"): _ssh_added, ("ssh-machine", "change"): _ssh_changed, ("ssh-machine", "check"): _ssh_checked, ("ssh-machine", "show"): _ssh_show,
    ("ssh-machine", "authorized-key"): _ssh_key_line, ("machine", "service", "declare"): _service_declared, ("machine", "service", "withdraw"): _service_declared,
    ("machine", "service", "list"): _service_list, ("machine", "service", "restart"): _service_restart, ("machine", "service", "cancel"): _service_restart,
    ("machine", "pending"): _machine_pending, ("machine", "approve"): _machine_approved, ("machine", "refuse"): _machine_refused, ("machine", "revoke"): _machine_revoked,
    ("model", "observe"): _model_observe, ("model", "change"): _model_change, ("model", "apply"): _model_change,
    ("model", "rollback"): _model_change, ("model", "restore-guide"): _model_restore_guide, ("model", "history"): _model_history,
    ("attention",): _attention, ("task", "list"): _tasks, ("blockers",): _blockers, ("workers", "list"): _workers, ("capabilities",): _capabilities,
    ("task", "show"): _task_show, ("task", "cancel"): _task_cancel, ("trace",): _trace, ("review", "show"): _review_show, ("fleet", "status"): _fleet_status,
    ("publication", "status"): _publication_status, ("publication", "commands"): _publication_commands, ("publication", "publish"): _publication_publish,
    ("token", "issue"): _token_issue, ("token", "list"): _token_list, ("token", "revoke"): _token_revoke, ("token", "grant"): _token_grant,
    ("qualification", "requalify-fleet"): _requalify_fleet, ("qualification", "requalify-status"): _requalify_status,
    ("admin", "emergency", "init"): _emergency_secret, ("admin", "emergency", "rotate"): _emergency_secret, ("admin", "emergency", "status"): _emergency_status,
    ("admin", "emergency", "acknowledge"): _emergency_acknowledge, ("admin", "emergency", "link"): _emergency_link,
    ("folder", "history"): _folder_history, ("folder", "accept-history"): _folder_accept_history,
    ("account", "create"): _account_create, ("account", "list"): _account_list, ("account", "attach"): _account_attach, ("account", "detach"): _account_detach,
    ("account", "set-role"): _account_change, ("account", "rename"): _account_change, ("account", "disable"): _account_change, ("account", "enable"): _account_change,
    ("account", "setup-code"): _setup_code_issued, ("account", "reset-password"): _setup_code_issued, ("account", "sessions"): _account_sessions, ("account", "end-sessions"): _sessions_ended,
    ("share", "grant"): _share_change, ("share", "revoke"): _share_change, ("share", "owner"): _share_change, ("share", "list"): _share_list,
    ("setup", "setting"): _setup_setting_list, ("settings", "show"): _settings_show, ("settings", "history"): _settings_history, ("settings", "set"): _settings_change, ("settings", "import"): _settings_change,
    ("sign-in", "oidc", "show"): _oidc_show, ("sign-in", "oidc", "test"): _oidc_test, ("sign-in", "oidc", "configure"): _oidc_change, ("sign-in", "oidc", "disable"): _oidc_change,
    ("sign-in", "oidc", "secret", "set"): _oidc_placed, ("sign-in", "oidc", "ca", "set"): _oidc_placed,
    ("settings", "export"): _settings_export, ("repo", "cloud", "list"): _cloud_list, ("repo", "cloud", "grant"): _cloud_change, ("repo", "cloud", "revoke"): _cloud_change,
    ("setup", "apply"): _setup_result, ("setup", "reset"): _setup_reset, ("setup", "rollback"): _setup_result, ("machine", "list"): _machine_list, ("machine", "show"): _machine_show,
    ("run",): _plan_summary, ("objective", "submit"): _plan_summary, ("objective", "show"): _plan_summary,
    ("runners", "clean"): _runners_clean, ("work-projects", "backfill-group-links"): _work_projects_backfill, ("work-projects", "pending"): _work_projects_pending,
    ("models", "list"): _models_list, ("models", "add"): _connections_change, ("models", "edit"): _connections_change, ("models", "remove"): _connections_change, ("models", "test"): _models_test,
    ("jobs", "show"): _jobs_show, ("jobs", "assign"): _connections_change, ("jobs", "qualify"): _jobs_qualify,
    ("skill", "list"): _skills_list, ("skill", "inspect"): _skill_inspect, ("skill", "effective"): _skill_effective, ("mcp", "list"): _mcp_list, ("mcp", "inspect"): _mcp_inspect,
    **{(group, verb): _registry_changed for group in ("skill", "mcp") for verb in ("add", "edit", "enable", "disable", "remove", "assign", "unassign")},
    ("skill", "add-starter"): _registry_changed, ("skill", "offers"): _skill_offers,
    **{("assessments", verb): _registry_changed for verb in ("add", "edit", "enable", "disable", "remove")}, ("assessments", "probe"): _assessment_probe,
    ("assessments", "runs"): _assessment_runs, ("assessments", "retry"): _assessment_step_change, ("assessments", "waive"): _assessment_step_change, ("assessments", "stop"): _assessment_step_change,
    ("skill", "validate"): _skill_validate, ("skill", "fixtures"): _skill_fixtures, ("skill", "fixture-run"): _skill_fixture_run, ("mcp", "probe"): _mcp_probe, ("mcp", "accept-tools"): _registry_changed, ("mcp", "mark-read-only"): _registry_changed,
    ("plan-template", "list"): _templates_list, ("plan-template", "show"): _template_show, ("plan-template", "set"): _template_changed, ("plan-template", "revoke"): _template_changed,
    ("principal", "callback", "enable"): _callback_secret, ("principal", "callback", "rotate"): _callback_secret, ("principal", "callback", "disable"): _callback_changed,
    ("principal", "callback", "show"): _callback_changed,
}
_NOTHING_NEEDED = {("policy", "history"), ("policy", "import"), ("limits", "remove-pool"), ("limits", "set-pool"), ("groups", "show"), ("groups", "list"), ("groups", "create"), ("groups", "rename"),
                   ("groups", "delete"), ("groups", "add"), ("groups", "remove"), ("groups", "share"), ("groups", "unshare"), ("groups", "cloud"),
                   *{("policy", "set", verb) for verb in ("flag", "allowlist", "limit", "retry", "create-profile", "delete-profile", "repo-profile")},("secrets", "remove"), ("secrets", "rotate"), ("secrets", "test"), ("secrets", "store", "set"), ("secrets", "store", "clear"), ("status",), ("doctor",), ("fleet", "status"), ("fleet", "list"), ("upgrade", "plan"), ("model", "observe"), ("model", "restore-guide"), ("model", "history"),
                   ("attention",), ("task", "list"), ("blockers",), ("capabilities",), ("machine", "list"), ("machine", "code", "list"), ("machine", "pending"), ("cluster", "show"), ("ssh-machine", "show"), ("ssh-machine", "authorized-key"), ("machine", "service", "list"), ("token", "list"), ("token", "revoke"), ("token", "grant"), ("runners", "clean"), ("work-projects", "backfill-group-links"),
                   ("account", "attach"), ("account", "detach"), ("account", "set-role"), ("account", "rename"), ("account", "enable"), ("account", "disable"), ("account", "sessions"), ("account", "end-sessions"), ("share", "grant"),
                   ("share", "revoke"), ("share", "owner"), ("share", "list"), ("settings", "history"), ("settings", "export"), ("sign-in", "oidc", "show"), ("sign-in", "oidc", "test"), ("sign-in", "oidc", "configure"), ("sign-in", "oidc", "disable"), ("admin", "emergency", "status"), ("admin", "emergency", "acknowledge"),
                   ("requests", "clear"), ("requests", "clear-finished"), ("requests", "restore")}


def render(command: tuple[str, ...], result: Any, root: str | None = None) -> str:
    """The plain-English text for one result.  Never raises.  ``root`` is the controller folder when a terminal was told one: the cancel, max-risk and add-roles commands in the text then carry it."""
    try:
        todo: list[str] | None = None
        renderer = _DEDICATED.get(tuple(command))
        lines: list[str] | None = None
        if renderer is not None and isinstance(result, (dict, list)):
            try:
                lines, todo = renderer(result, root) if renderer in (_status, _attention, _service_restart) else renderer(result)
            except (KeyError, TypeError, ValueError, AttributeError):
                lines = None
        fell_back = renderer is not None and lines is None      # a command with its own renderer whose result could not be read keeps the heading
        if lines is None:
            lines = _lines(result) if isinstance(result, (dict, list)) else [scalar("", result)]
            title = " ".join(command) if command else "result"
            lines = [f"Result of `forgecommand {title}`:"] + lines
        if not fell_back and len(lines) == 2 and lines[0].startswith("Result of `forgecommand ") and lines[0].endswith("`:"):
            lines = lines[1:]       # a one-line result needs no heading
        items = todo if todo is not None else actions(result)  # a dedicated renderer that returns a list owns the actions
        lines += _next_section(items, nothing=tuple(command) in _NOTHING_NEEDED)
        return terminal_safe(oc.words_with_root("\n".join(lines), root))
    except Exception as exc:  # rendering must never hide a result or change an exit code
        return f"(The result could not be put into words: {type(exc).__name__}. The full result is in the log.)"


_HINTS = {
    "CONTROLLER_ROOT_MISSING": (
        "Choose the controller with --root PATH or the FORGECOMMAND_ROOT environment variable.",
        "Or run ./install.sh from the ForgeCommand source folder to install one (see docs/guides/install.md).",
    ),
    "DATABASE_MISSING": "Check --root, or start the controller once to create its database: forgecommand serve, or start the controller service you set up.",
}
for _group in ("skill", "mcp", "assessments"):      # the skill, tool-server and assessment-connection commands (FC-20.2, FC-27.1): what to do after each kind of refusal
    _code = _group.upper()
    _HINTS.update({
        f"{_code}_NEEDS_TERMINAL": "Run the same command from a terminal, or add --plan to see the change and its digest, then run it again with --confirm and that digest.",
        f"{_code}_BAD_DIGEST": f"Run the command with --plan and use the digest it prints: forgecommand \0{_group} {'add' if _group == 'mcp' else 'edit'}\0 --help",
        f"{_code}_PLAN_STALE": f"Make a new plan with --plan, check it, and confirm with the new digest. See the registry as it is now: forgecommand {_group} list",
        f"{_code}_UNKNOWN": f"See what is registered: forgecommand {_group} list",
        f"{_code}_NOTHING_NAMED": f"See what can be changed: forgecommand {_group} edit --help",
        f"{_code}_REFUSED": f"Correct the command as the reason says and try again; nothing was changed. See what is registered: forgecommand {_group} list",
    })
del _group, _code
_HINTS.update({
    "PLAN_TEMPLATE_NEEDS_TERMINAL": "Run the same command from a terminal, or add --plan to see the change and its digest, then run it again with --confirm and that digest.",
    "PLAN_TEMPLATE_BAD_DIGEST": "Run the command with --plan and use the digest it prints: forgecommand plan-template set --help",
    "PLAN_TEMPLATE_PLAN_STALE": "Make a new plan with --plan, check it, and confirm with the new digest. See the templates as they are now: forgecommand plan-template list",
    "PLAN_TEMPLATE_UNKNOWN": "See what is confirmed: forgecommand plan-template list",
    "PLAN_TEMPLATE_REFUSED": "Correct the command as the reason says and try again; nothing was changed. See what is confirmed: forgecommand plan-template list",
})


def render_error(code: str, message: object, *, internal: bool = False) -> str:
    text = " ".join(str(message).split())
    head = "Failed" if internal or code == "INTERNAL_ERROR" else "Refused"
    lines = [f"{head}: {text}" if code == "REFUSED" else f"{head}: {text} ({code})"]     # REFUSED is the neutral code: it says nothing the word "Refused" has not
    hint = _HINTS.get(code)
    if isinstance(hint, tuple):
        lines += ["", "What to do next:"] + [f"  {number}. {step}" for number, step in enumerate(hint, 1)]
        return terminal_safe("\n".join(lines))
    if hint and "\0" in hint:        # (the command that was actually run: "forgecommand skill disable --help", not a guess)
        from . import cli
        before, named, after = hint.split("\0")[0], hint.split("\0")[1], hint.split("\0")[2]
        words = [word for word in cli._OUTPUT.command if not word.startswith("-")]
        hint = before + (" ".join(words) if words and words[0] == named.split()[0] else named) + after
    if hint:
        lines += ["", "What to do next:", f"  1. {hint}"]
    return terminal_safe("\n".join(lines))
