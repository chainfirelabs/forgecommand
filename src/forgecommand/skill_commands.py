"""Operator-approved commands for a skill's scripts (FC-23.1, D-070, ECO-D-006).

A skill package may carry a script (for example ``scripts/summarize.py``).  Nothing runs it by default.  An **approval** is a controller setting, ``skills.command_approvals``, that an
administrator records at the controller's own command line.  It binds one exact script (by digest) of one exact package (by digest) to a short list of **argument templates**.  This module
is the pure half of that feature: the shape of an approval, its stable id, its status, the matching of an argument vector against a template, and the way an attempt's frozen packet carries
the approvals that apply.  The rest lives where the rights and the sandbox already live (``registry_intents``, ``skill_loading``, ``runtime.acp``).

* **An approval grants nothing by itself.**  It is applied only for a step the existing resolver allows the skill for, and only when its ``package_digest`` is the skill's current package.  A
  package that was replaced leaves the approval **stale**: it is kept, shown as stale and never applied.  Replacing a package never carries an approval over.
* **An argument template is a list of 0 to 16 elements.**  An element is a literal or the placeholder ``{path}`` (one safe relative path inside the working copy).  A literal holds none of
  the characters the command policy refuses, is at most 200 characters, and does not start with ``-`` unless it is ``--name`` or ``--name=value`` made of plain characters.
* **The id is derived**, never chosen: the first 16 hex characters of the sha256 of the canonical entry without its id, who approved it, when and its note.  Two approvals of the same thing
  are therefore the same id.
* **Nothing is executed here**, and a package's contents are never imported or run: the controller only compiles a script's text to check that it is Python source (``compile``).

No model, provider or product name appears here.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable, Mapping

from . import skill_command_rules as rules
from . import skill_store as store
from .skill_command_rules import (  # noqa: F401 - re-exported: the store-free half lives in skill_command_rules
    APPROVAL_ID, ASSET_PATH, EXECUTED_PREFIX, INTERPRETERS, MAX_ELEMENTS, MAX_LITERAL_CHARS, MAX_TEMPLATES, OPTION, PATH_PLACEHOLDER, SAFE_PATH, SANDBOX_ROOT, any_template_matches,
    describe_template, discard, from_capabilities, request_form, safe_path, sandbox_path, template_matches)
from .errors import ValidationFailure
from .security import looks_secret

SETTING = "skills.command_approvals"
FIELDS = ("id", "skill", "package_digest", "asset", "asset_digest", "interpreter", "arguments", "approved_by", "approved_at", "note")
ID_EXCLUDED = ("id", "approved_by", "approved_at", "note")           # (what the id is not computed over)
MAX_APPROVALS = 200
MAX_NOTE_CHARS = 200
ID_CHARS = 16
APPROVED_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$")
ACTIVE = "active"
STALE_PACKAGE = "stale: the package changed"
STALE_SKILL = "stale: the skill is not registered"
NOT_SUPPORTED = "skill commands are not supported by this agent tool"
LIST_COMMAND = "forgecommand skill commands"
REVOKE_COMMAND = "forgecommand skill revoke-command"
ENDS_WITH = "This lets an agent run this script inside the networkless command sandbox, with the worktree read-only, whenever this skill is allowed for its step."


class ApprovalInvalid(store.SkillEntryInvalid):
    """An approval (or an argument template) that is not allowed; the message says what failed and what to do.  Never contains a value that looks like a secret."""


# ====================================================================================================== argument templates
def literal_problem(text: Any) -> str | None:
    """Why this is not an allowed literal element of an argument template, or ``None``: the store-free rules, and no secret-looking text."""
    if isinstance(text, str) and text and looks_secret(text):
        return "it looks like a secret (not repeated here)"
    return rules.literal_problem(text)


def canonical_template(raw: Any, where: str) -> list[str]:
    if not isinstance(raw, (list, tuple)):
        raise ApprovalInvalid(f"{where} must be a list of 0 to {MAX_ELEMENTS} elements (each a literal or {PATH_PLACEHOLDER}). Nothing was changed.")
    if len(raw) > MAX_ELEMENTS:
        raise ApprovalInvalid(f"{where} may hold at most {MAX_ELEMENTS} elements. Nothing was changed.")
    for item in raw:
        problem = literal_problem(item)
        if problem is not None:
            shown = "(not repeated here)" if not isinstance(item, str) or looks_secret(item) else repr(item[:40])
            raise ApprovalInvalid(f"An element of {where} ({shown}) is not allowed: {problem}. Nothing was changed.")
    return [str(item) for item in raw]


def canonical_templates(raw: Any, where: str = "The `arguments` of an approval") -> list[list[str]]:
    """The argument templates of an approval: 1 to 8 distinct templates, each checked."""
    if not isinstance(raw, (list, tuple)) or not 1 <= len(raw) <= MAX_TEMPLATES:
        raise ApprovalInvalid(f"{where} must be a list of 1 to {MAX_TEMPLATES} argument templates, each a list. Example: [[\"{PATH_PLACEHOLDER}\"], [\"--quick\", \"{PATH_PLACEHOLDER}\"]]. Nothing was changed.")
    templates = [canonical_template(item, f"argument template {index + 1} of {where[0].lower() + where[1:]}") for index, item in enumerate(raw)]
    if len({json.dumps(item) for item in templates}) != len(templates):
        raise ApprovalInvalid(f"{where} lists the same argument template twice. List each once. Nothing was changed.")
    return templates


# ====================================================================================================== one approval
def approval_id(entry: Mapping[str, Any]) -> str:
    """The derived id: the first 16 hex characters of the sha256 of the canonical entry without ``id``, ``approved_by``, ``approved_at`` and ``note``."""
    body = {name: entry[name] for name in FIELDS if name not in ID_EXCLUDED}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:ID_CHARS]


def canonical_approval(raw: Any, position: int | None = None) -> dict[str, Any]:
    """One approval in its stored form (every field, plain values), or ``ApprovalInvalid``.  Whether the skill and its package exist is judged when the approval is set, not here."""
    label = f"{SETTING} entry {position + 1}" if position is not None else "a command approval"
    if not isinstance(raw, Mapping):
        raise ApprovalInvalid(f"A command approval is a set of named values ({', '.join(FIELDS)}). Nothing was changed.")
    try:
        store._unknown(raw, FIELDS, label)
        entry = {
            "skill": store._matching(raw.get("skill"), f"The `skill` of {label}", store.ENTRY_ID, "Use the skill's registry id."),
            "package_digest": store._matching(raw.get("package_digest"), f"The `package_digest` of {label}", store.DIGEST, "Use the 64-character digest of the skill's package."),
            "asset": store.check_path(raw.get("asset")),
            "asset_digest": store._matching(raw.get("asset_digest"), f"The `asset_digest` of {label}", store.DIGEST, "Use the 64-character digest of the script."),
            "interpreter": store._choice(raw.get("interpreter"), f"The `interpreter` of {label}", INTERPRETERS),
            "arguments": canonical_templates(raw.get("arguments"), f"The `arguments` of {label}"),
            "approved_by": store._matching(raw.get("approved_by"), f"The `approved_by` of {label}", store.OWNER, "Give the account id of the administrator who approved it."),
            "approved_at": store._matching(raw.get("approved_at"), f"The `approved_at` of {label}", APPROVED_AT, "Use a UTC time such as 2026-01-31T09:30:00+00:00."),
            "note": store._text(raw.get("note", ""), f"The `note` of {label}", limit=MAX_NOTE_CHARS, allow_empty=True),
        }
    except ApprovalInvalid:
        raise
    except (store.SkillStoreRefused, store.SkillEntryInvalid) as exc:
        raise ApprovalInvalid(str(exc)) from None
    if not ASSET_PATH.fullmatch(entry["asset"]):
        raise ApprovalInvalid(f"The `asset` of {label} ({store._echo(entry['asset'], 60)}) is not allowed: a script path may use only letters, digits, dots, hyphens and underscores in each "
                              "part, for example scripts/summarize.py. Nothing was changed.")
    entry["id"] = approval_id(entry)
    if raw.get("id") is not None and raw.get("id") != entry["id"]:
        raise ApprovalInvalid(f"The `id` of {label} is not the one derived from what is approved. Leave the id out, or use {entry['id']}. Nothing was changed.")
    return {name: entry[name] for name in FIELDS}


def canonical_approvals(raw: Any) -> list[dict[str, Any]]:
    """The stored form of ``skills.command_approvals``: entries sorted by (skill, asset, package digest), each valid, the triple unique, at most ``MAX_APPROVALS``, within the list size guard."""
    if not isinstance(raw, (list, tuple)):
        raise ApprovalInvalid(f"{SETTING} is a list of command approvals; use [] for none. Nothing was changed.")
    if len(raw) > MAX_APPROVALS:
        raise ApprovalInvalid(f"{SETTING} may hold at most {MAX_APPROVALS} approvals. Revoke one you do not use ({REVOKE_COMMAND}). Nothing was changed.")
    items = [canonical_approval(item, index) for index, item in enumerate(raw)]
    triples = [(item["skill"], item["asset"], item["package_digest"]) for item in items]
    if len(set(triples)) != len(triples):
        duplicate = next(triple for triple in triples if triples.count(triple) > 1)
        raise ApprovalInvalid(f"The script {duplicate[1]!r} of the skill {duplicate[0]!r} is approved twice for the same package in {SETTING}. Each has one approval. Nothing was changed.")
    items.sort(key=lambda item: (item["skill"], item["asset"], item["package_digest"]))
    if len(json.dumps(items, sort_keys=True, separators=(",", ":"))) > store.MAX_ENCODED_BYTES:
        raise ApprovalInvalid(f"{SETTING} is too large to keep. Revoke an approval you do not use ({REVOKE_COMMAND}). Nothing was changed.")
    return items


def build_entry(*, skill: str, package_digest: str, asset: str, asset_digest: str, arguments: Any, approved_by: str, approved_at: str, note: str = "") -> dict[str, Any]:
    """A new approval, checked and given its derived id."""
    return canonical_approval({"skill": skill, "package_digest": package_digest, "asset": asset, "asset_digest": asset_digest, "interpreter": INTERPRETERS[0], "arguments": arguments,
                               "approved_by": approved_by, "approved_at": approved_at, "note": note})


def by_id(entries: Any) -> dict[str, dict[str, Any]]:
    return {str(item.get("id")): item for item in entries if isinstance(item, Mapping)} if isinstance(entries, list) else {}


def of_skill(entries: Any, skill_id: str) -> list[dict[str, Any]]:
    return [item for item in entries if isinstance(item, Mapping) and item.get("skill") == skill_id] if isinstance(entries, list) else []


def status_of(entry: Mapping[str, Any], skill: Mapping[str, Any] | None) -> str:
    """``active`` while the skill is registered with the package the approval names; otherwise why it is stale.  Active still grants nothing unless the skill is allowed for the step."""
    if skill is None:
        return STALE_SKILL
    return ACTIVE if skill.get("digest") == entry.get("package_digest") else STALE_PACKAGE


def view(entry: Mapping[str, Any], skill: Mapping[str, Any] | None) -> dict[str, Any]:
    """An approval as the command line and the pages show it: its status, short digests and every template written out.  Never the script's contents or any path on disk."""
    return {"id": entry["id"], "skill": entry["skill"], "status": status_of(entry, skill), "asset": entry["asset"], "interpreter": entry["interpreter"],
            "package_digest": str(entry["package_digest"])[:12], "asset_digest": str(entry["asset_digest"])[:12],
            "arguments": [describe_template(template) for template in entry["arguments"]], "approved_by": entry["approved_by"], "approved_at": entry["approved_at"],
            **({"note": entry["note"]} if entry.get("note") else {})}      # (no empty "Note:" line)


# ====================================================================================================== the setting: words, audit and change lines
def words_approvals(value: Any) -> str:
    items = value if isinstance(value, list) else []
    if not items:
        return "none"
    shown = ", ".join(f"{item.get('skill', '?')}:{item.get('asset', '?')} ({item.get('id', '?')})" for item in items[:3])
    return f"{len(items)} command approval{'s' if len(items) != 1 else ''}: {shown}" + (f" and {len(items) - 3} more" if len(items) > 3 else "")


def _digest_of(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def audit_summary(value: Any) -> Any:
    """What the audit trail keeps: for each approval its id, skill, asset, short digests and who approved it (never an argument template or any script text), and a digest of the whole entry;
    at most ``MAX_AUDIT_ENTRIES`` are listed, and the count and a digest of the whole list always are."""
    if not isinstance(value, list):
        return value
    kept = []
    for item in value[:store.MAX_AUDIT_ENTRIES]:
        if isinstance(item, Mapping):
            row = {name: item.get(name) for name in ("id", "skill", "asset", "approved_by") if item.get(name) is not None}
            row.update({name: str(item.get(name))[:12] for name in ("package_digest", "asset_digest") if item.get(name) is not None})
            row["entry"] = _digest_of(item)
            kept.append(row)
    return {"count": len(value), "digest": _digest_of(value), "entries": kept, "not_listed": max(0, len(value) - store.MAX_AUDIT_ENTRIES)}


def _describe(item: Mapping[str, Any]) -> str:
    return f"`{item['asset']}` of the skill `{item['skill']}` (package {str(item['package_digest'])[:12]}, approval {item['id']})"


def change_lines(before: Any, after: Any) -> list[str]:
    old, new = by_id(before), by_id(after)
    lines: list[str] = []
    for approval in sorted(set(old) | set(new)):
        if approval not in old:
            lines.append(f"Approve running {_describe(new[approval])}")
        elif approval not in new:
            lines.append(f"Revoke the approval {approval} to run {_describe(old[approval])}")
    if len(lines) > store.MAX_LINES:
        lines = [*lines[:store.MAX_LINES], f"... and {len(lines) - store.MAX_LINES} more change{'s' if len(lines) - store.MAX_LINES != 1 else ''}"]
    return lines


# ====================================================================================================== checking a script (never run)
def script_problem(source: bytes, path: str) -> str | None:
    """Why this is not a Python script the controller will approve (UTF-8 text that compiles), or ``None``.  The script is compiled, never executed or imported."""
    try:
        text = source.decode("utf-8")
    except UnicodeDecodeError:
        return "it is not UTF-8 text"
    try:
        compile(text, path, "exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        where = f" (line {exc.lineno})" if isinstance(exc, SyntaxError) and exc.lineno else ""
        return f"it is not valid Python source{where}"
    return None


# ====================================================================================================== freezing into a packet and reading it back
def frozen_for(entries: Any, skill_id: str, package_digest: str) -> list[dict[str, Any]]:
    """The approvals that apply to one frozen skill, as the packet carries them: those whose skill and package digest both match (a stale one is left out)."""
    return [{"approval": item["id"], "asset": item["asset"], "asset_digest": item["asset_digest"], "interpreter": item["interpreter"], "arguments": [list(template) for template in item["arguments"]]}
            for item in of_skill(entries, skill_id) if item.get("package_digest") == package_digest]
