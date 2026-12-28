"""Assigning skills and tool-server connections, and what is effective for a task (FC-20.3, D-052, ECO-D-006).

One controller setting, ``capabilities.assignments``, is a list of entries ``{subject, target, effect}``.  It is empty on a fresh install and after an upgrade: nothing is assigned by default.

* ``subject`` names one registered item: ``skill:<id>`` or ``mcp:<id>``.
* ``target`` says who the entry is for: ``deployment`` (everyone), ``project:<repository id>``, ``role:<name>`` (the role of a step), ``account:<account id>`` or ``agent:<model connection id>``.
* ``effect`` is ``allow`` or ``deny``.  The pair ``(subject, target)`` appears once, so assigning it again with the other effect replaces the entry.
* **This module only records.**  It loads nothing, starts nothing and changes no policy or launch argument; ``resolve`` is a pure function that says what is effective for a task.  Its consumer, ``skill_loading.freeze``,
  places every allowed, enabled skill in each new attempt and records the connections the agent may use through the controller's gateway.
* **Unknown means nothing.**  A target that is not registered, a role nobody holds, or a context field that is not given matches nothing, so it grants nothing (fail closed).
* **Deny wins at any level**, so the outcome never depends on the order of the entries.  The order deployment, then project, then role, then account or agent only decides which entry is named as the reason.
* **Secrets are never part of an entry.**  Every string goes through the same secret check as the registry; a match is refused, naming the field and never the value.

This module is pure.  No model, provider or product name appears here.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable, Mapping

from . import connections as connections_module
from . import skill_store as skills_module
from .skill_store import SkillEntryInvalid

SETTING = "capabilities.assignments"
MAX_ASSIGNMENTS = 400
MAX_AUDIT_ENTRIES = skills_module.MAX_AUDIT_ENTRIES
MAX_LINES = skills_module.MAX_LINES
FIELDS = ("subject", "target", "effect")
EFFECTS = ("allow", "deny")
SUBJECT_KINDS = ("skill", "mcp")
TARGET_KINDS = ("deployment", "project", "role", "account", "agent")
CONTEXT_FIELDS = ("project", "role", "account", "agent")
ENABLED = ("enabled", "validated")          # the statuses of an item that may be effective (a registered or disabled item never is)

SUBJECT = re.compile(r"^(?:skill|mcp):[a-z0-9][a-z0-9-]{0,47}$")
REPOSITORY_ID = r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}"
ROLE_NAME = r"[a-z][a-z0-9_-]{0,47}"
ACCOUNT_ID = r"ac-[0-9a-f]{16}"
AGENT_ID = connections_module.CONNECTION_ID.pattern.strip("^$")
TARGET = re.compile(rf"^(?:deployment|project:{REPOSITORY_ID}|role:{ROLE_NAME}|account:{ACCOUNT_ID}|agent:{AGENT_ID})$")
TARGET_EXAMPLE = ("Use `deployment`, `project:<repository id>`, `role:<name>`, `account:<account id>` or `agent:<model connection id>`. "
                  "The ids are listed by `forgecommand repo list`, `forgecommand account list` and `forgecommand models list`.")
RANK = {"deployment": 0, "project": 1, "role": 2, "account": 3, "agent": 3}      # the precedence that orders the reason: lower is stronger


# ====================================================================================================== names
def subject_of(group: str, entry_id: str) -> str:
    return f"{'skill' if group in ('skill', 'skills') else 'mcp'}:{entry_id}"


def split_subject(subject: str) -> tuple[str, str]:
    kind, _, entry_id = str(subject).partition(":")
    return kind, entry_id


def split_target(target: str) -> tuple[str, str]:
    kind, _, value = str(target).partition(":")
    return kind, value


def describe_target(target: str) -> str:
    kind, value = split_target(target)
    return {"deployment": "the whole deployment", "project": f"the project {value}", "role": f"the role {value}", "account": f"the account {value}",
            "agent": f"the agent connection {value}"}.get(kind, "an unknown target")


def describe_subject(subject: str) -> str:
    kind, entry_id = split_subject(subject)
    return f"the {'skill' if kind == 'skill' else 'tool-server connection'} `{entry_id}`"


# ====================================================================================================== entries
def canonical_target(value: Any, where: str = "The `to` target") -> str:
    """A target in its stored form, or ``SkillEntryInvalid``.  Whether a project, an account or a model connection exists is judged when the entry is set, not here."""
    return skills_module._matching(value, where, TARGET, TARGET_EXAMPLE)


def canonical_subject(value: Any, where: str = "The `subject` of an assignment") -> str:
    return skills_module._matching(value, where, SUBJECT, "Use `skill:<id>` or `mcp:<id>` of a registered item.")


def canonical_effect(value: Any, where: str = "The `effect` of an assignment") -> str:
    return skills_module._choice(value, where, EFFECTS)


def canonical_assignment(raw: Any, position: int | None = None) -> dict[str, str]:
    label = f"{SETTING} entry {position + 1}" if position is not None else "an assignment"
    if not isinstance(raw, Mapping):
        raise SkillEntryInvalid(f"An assignment is a set of named values ({', '.join(FIELDS)}). Nothing was changed.")
    skills_module._unknown(raw, FIELDS, label)
    return {"subject": canonical_subject(raw.get("subject"), f"The `subject` of {label}"), "target": canonical_target(raw.get("target"), f"The `target` of {label}"),
            "effect": canonical_effect(raw.get("effect"), f"The `effect` of {label}")}


def canonical_assignments(raw: Any) -> list[dict[str, str]]:
    """The stored form of ``capabilities.assignments``: entries sorted by subject then target, each valid, no pair twice, at most ``MAX_ASSIGNMENTS``."""
    if not isinstance(raw, (list, tuple)):
        raise SkillEntryInvalid(f"{SETTING} is a list of assignments; use [] for none. Nothing was changed.")
    if len(raw) > MAX_ASSIGNMENTS:
        raise SkillEntryInvalid(f"{SETTING} may hold at most {MAX_ASSIGNMENTS} assignments. Unassign one you do not use. Nothing was changed.")
    items = [canonical_assignment(item, index) for index, item in enumerate(raw)]
    pairs = [(item["subject"], item["target"]) for item in items]
    if len(set(pairs)) != len(pairs):
        duplicate = next(pair for pair in pairs if pairs.count(pair) > 1)
        raise SkillEntryInvalid(f"{describe_subject(duplicate[0]).capitalize()} is assigned to {describe_target(duplicate[1])} twice in {SETTING}. Each pair has one entry. Nothing was changed.")
    items.sort(key=lambda item: (item["subject"], item["target"]))
    if len(json.dumps(items, sort_keys=True, separators=(",", ":"))) > skills_module.MAX_ENCODED_BYTES:
        raise SkillEntryInvalid(f"{SETTING} is too large to keep. Unassign an entry you do not use. Nothing was changed.")
    return items


def by_pair(entries: Any) -> dict[tuple[str, str], dict[str, Any]]:
    return {(str(item.get("subject")), str(item.get("target"))): item for item in entries if isinstance(item, Mapping)} if isinstance(entries, list) else {}


def assignments_of(entries: Any, subject: str) -> list[dict[str, Any]]:
    """The entries that name one item, in the stored order."""
    return [item for item in entries if isinstance(item, Mapping) and item.get("subject") == subject] if isinstance(entries, list) else []


def target_allowed_for_scope(scope: str, target: str) -> bool:
    """A project-scoped item (``project:<A>``) is assigned only to its own project or to a role, account or agent; never to the deployment or another project."""
    if not isinstance(scope, str) or not scope.startswith("project:"):
        return True
    kind, value = split_target(target)
    if kind == "deployment":
        return False
    return kind != "project" or value == scope[len("project:"):]


# ====================================================================================================== words, audit and change lines
def _digest_of(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def words_assignments(value: Any) -> str:
    items = value if isinstance(value, list) else []
    if not items:
        return "none"
    shown = ", ".join(f"{item.get('subject', '?')} to {item.get('target', '?')} ({item.get('effect', '?')})" for item in items[:3])
    return f"{len(items)} assignment{'s' if len(items) != 1 else ''}: {shown}" + (f" and {len(items) - 3} more" if len(items) > 3 else "")


def audit_summary(value: Any) -> Any:
    """What the audit trail keeps of the list: the count and a digest of the whole list always, and the first ``MAX_AUDIT_ENTRIES`` entries (subject, target, effect: plain identifiers, never a
    value that could be a secret, since each was checked).  Bounded."""
    if not isinstance(value, list):
        return value
    kept = [{name: item.get(name) for name in FIELDS} for item in value[:MAX_AUDIT_ENTRIES] if isinstance(item, Mapping)]
    return {"count": len(value), "digest": _digest_of(value), "entries": kept, "not_listed": max(0, len(value) - MAX_AUDIT_ENTRIES)}


def _line(item: Mapping[str, Any]) -> str:
    return f"{describe_subject(str(item['subject']))} for {describe_target(str(item['target']))} ({item['effect']})"


def assignment_change_lines(before: Any, after: Any) -> list[str]:
    """Plain lines for what a change does to the list, at most ``MAX_LINES``.  A pair whose effect changes says that it replaces the earlier one."""
    old, new = by_pair(before), by_pair(after)
    lines: list[str] = []
    for pair in sorted(set(old) | set(new)):
        if pair not in old:
            lines.append(f"Assign {_line(new[pair])}")
        elif pair not in new:
            lines.append(f"Take away the assignment of {describe_subject(pair[0])} for {describe_target(pair[1])} ({old[pair]['effect']})")
        elif old[pair] != new[pair]:
            lines.append(f"Change {_line(new[pair])}: it replaces the earlier {old[pair]['effect']}")
    if len(lines) > MAX_LINES:
        lines = [*lines[:MAX_LINES], f"... and {len(lines) - MAX_LINES} more change{'s' if len(lines) - MAX_LINES != 1 else ''}"]
    return lines


# ====================================================================================================== the resolver
def _matches(target: str, context: Mapping[str, Any]) -> bool:
    """Does this target apply to the context?  The deployment always does; any other target applies only to the exact value the context holds, and a field left out (``None``) matches nothing."""
    kind, value = split_target(target)
    if kind == "deployment" and target == "deployment":
        return True
    if kind not in CONTEXT_FIELDS or not value:
        return False
    held = context.get(kind)
    return isinstance(held, str) and held == value


def _order(item: Mapping[str, Any]) -> tuple[int, str]:
    return RANK.get(split_target(str(item.get("target")))[0], len(RANK)), str(item.get("target"))


def _reason(verb: str, item: Mapping[str, Any]) -> str:
    kind = split_target(str(item.get("target")))[0]
    where = {"deployment": "the whole deployment", "project": "this project", "role": "this role", "account": "this account", "agent": "this agent connection"}.get(kind, "this task")
    return f"{verb} for {where}"


def _decide(item: Mapping[str, Any], applicable: list[Mapping[str, Any]], context: Mapping[str, Any]) -> tuple[bool, str]:
    status = item.get("status")
    if status not in ENABLED:
        return False, "disabled" if status == "disabled" else "not enabled yet"
    scope = str(item.get("scope") or "")
    if scope.startswith("project:") and context.get("project") != scope[len("project:"):]:
        return False, "outside its project"
    denies = sorted((entry for entry in applicable if entry.get("effect") == "deny"), key=_order)
    if denies:
        return False, _reason("denied", denies[0])
    allows = sorted((entry for entry in applicable if entry.get("effect") == "allow"), key=_order)
    if allows:
        return True, _reason("allowed", allows[0])
    return False, "not assigned"


def _sequence(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def resolve(registry: Iterable[Mapping[str, Any]], connections: Iterable[Mapping[str, Any]], assignments: Iterable[Mapping[str, Any]],
            context: Mapping[str, Any] | None) -> list[tuple[str, bool, str]]:
    """``[(subject, allowed, reason)]`` for every skill in ``registry`` and every tool-server connection in ``connections``, skills first, each sorted by id.

    ``context`` is ``{project, role, account, agent}``; any field may be ``None`` or missing.  An item is allowed only when it is enabled, its scope admits the project, at least one applicable
    assignment says ``allow`` and none says ``deny``.  Pure: it reads only its arguments, never raises for a malformed entry (that entry simply applies to nothing), and starts nothing."""
    held = context if isinstance(context, Mapping) else {}
    listed = [item for item in _sequence(assignments) if isinstance(item, Mapping) and isinstance(item.get("subject"), str) and isinstance(item.get("target"), str)]
    out: list[tuple[str, bool, str]] = []
    for group, items in (("skill", registry), ("mcp", connections)):
        rows = sorted((item for item in _sequence(items) if isinstance(item, Mapping) and isinstance(item.get("id"), str)), key=lambda item: str(item["id"]))
        for item in rows:
            subject = subject_of(group, str(item["id"]))
            applicable = [entry for entry in listed if entry["subject"] == subject and _matches(entry["target"], held)]
            allowed, reason = _decide(item, applicable, held)
            out.append((subject, allowed, reason))
    return out
