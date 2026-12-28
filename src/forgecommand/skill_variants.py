"""Derived variants of a skill for one kind of agent tool (FC-24, D-073, ECO-D-006).

A **variant** is an immutable skill package, written by an agent through the ordinary pipeline (a request, a confirmed plan, sandboxed work, the controller's verification, a person's approval of the
task) and then **adopted** by a person with a separate, explicit decision.  It is linked to the source package (by digest), the kind of agent tool and the format adapter (id and version, FC-23.2) it was
made for.  This module is the pure half of the feature: the shape of an adopted variant (the setting ``skills.variants``), its stable id, its status, the objective an agent is given, and the words
shown about it.  The rest lives where the rights, the Git reads and the placement already live (``skill_variant_adoption``, ``registry_intents``, ``skill_loading``).

* **A variant is never edited, and nothing is rewritten on load.**  The only way one comes into being is a request plus an adoption; a second variant for the same key (skill, source digest, adapter
  kind, adapter id, adapter version) is refused until the current one is revoked.
* **Stale is computed, never stored.**  The status is ``active`` while the skill is registered with the package the variant was made from and the current adapter for its kind is the adapter it names;
  otherwise it is stale and says why.  A stale variant is kept and shown and is **never placed**; the adapter's own output is placed instead, exactly as if there were no variant.
* **A variant grants nothing.**  It changes no assignment, approval, qualification or sandbox rule; it is only a different set of instruction files for the same skill.
* **The id is derived**, never chosen: the first 16 hex characters of the sha256 of the canonical entry without its id, who adopted it, when and its note.

No model, provider or product name appears here.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Mapping

from . import skill_store as store
from .documents import SKILL_PATH
from .skill_commands import APPROVED_AT

SETTING = "skills.variants"
FIELDS = ("id", "skill", "source_digest", "adapter_kind", "adapter_id", "adapter_version", "variant_digest", "request_id", "task_id", "candidate_sha", "adopted_by", "adopted_at", "note")
ID_EXCLUDED = ("id", "adopted_by", "adopted_at", "note")           # (what the id is not computed over)
KEY_FIELDS = ("skill", "source_digest", "adapter_kind", "adapter_id", "adapter_version")
MAX_VARIANTS = 200
MAX_NOTE_CHARS = 200
ID_CHARS = 16
MAX_VERSION = 1_000_000
VARIANT_ID = re.compile(r"^[0-9a-f]{16}$")
COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
FOLDER_ROOT = "skill-variants"
ACTIVE = "active"
STALE_PACKAGE = "stale: the skill's package changed"
STALE_ADAPTER = "stale: the format adapter changed"
STALE_SKILL = "stale: the skill is not registered"
LIST_COMMAND = "forgecommand skill variants"
ADAPT_COMMAND = "forgecommand skill adapt"
ADOPT_COMMAND = "forgecommand skill adopt-variant"
REVOKE_COMMAND = "forgecommand skill revoke-variant"
GRANTS_NOTHING = "Adopting a variant grants nothing: the skill's assignments, approvals and the sandbox stay as they are."
NEEDS_FIXTURES = "The variant needs its own fixture runs after adoption: the fixture evidence below is for the source package, not for the variant."


class VariantInvalid(store.SkillEntryInvalid):
    """A variant record that is not allowed; the message says what failed and what to do.  Never contains a value that looks like a secret."""


# ====================================================================================================== the objective and the folder
def folder(skill: str, kind: str) -> str:
    """The folder, in the repository, a variant is written to: ``skill-variants/<skill>/<kind>`` (no trailing slash)."""
    return f"{FOLDER_ROOT}/{skill}/{kind}"


def write_scope(skill: str, kind: str) -> str:
    """The one write scope the task is given: everything under the folder, nothing else."""
    return f"{folder(skill, kind)}/**"


def confined_to(patterns: Any, base: str) -> bool:
    """Whether every write scope a task holds lies inside the folder ``base`` (and there is at least one), with no `.` or `..` segment.  Anything that cannot be read is not confined: fail closed.  Shared by
    every kind of agent-written package (variants here, candidate skills in ``skill_candidates``)."""
    if not isinstance(patterns, list) or not patterns or not all(isinstance(item, str) for item in patterns):
        return False
    # (a `.` or `..` segment, an empty segment, a backslash or a control character is refused here by itself, whatever the code that made the scope checked)
    plain = all(not any(part in {"", ".", ".."} for part in item.split("/")) and "\\" not in item and not any(ord(char) < 32 or ord(char) == 127 for char in item) for item in patterns)
    return plain and all(item == base or item.startswith(base + "/") for item in patterns)


def scope_is_confined(patterns: Any, skill: str, kind: str) -> bool:
    """Whether every write scope a task holds lies inside the variant folder (see ``confined_to``)."""
    return confined_to(patterns, folder(skill, kind))


def objective(skill: str, kind: str, source_digest: str) -> str:
    """The standard objective ``skill adapt`` gives the planner: one folder to write, Markdown only, every other file identical, the source provided read-only as a reference."""
    base = folder(skill, kind)
    return (f"Adapt the skill {skill} (package digest {source_digest}) for the agent tool kind {kind}. "
            f"The source skill is provided read-only as a reference in {SKILL_PATH}/{skill}/ of the working copy; do not change anything under {SKILL_PATH}/. "
            f"Write the complete variant package under {base}/ and change nothing outside that folder: SKILL.md at the root of {base}/ and a copy of every other file of the skill. "
            "Change only Markdown instruction files (*.md), and only to suit that agent tool. Keep every other file byte-identical to the source, and never add a file that is not Markdown.")


# ====================================================================================================== one entry
def variant_id(entry: Mapping[str, Any]) -> str:
    """The derived id: the first 16 hex characters of the sha256 of the canonical entry without ``id``, ``adopted_by``, ``adopted_at`` and ``note``."""
    body = {name: entry[name] for name in FIELDS if name not in ID_EXCLUDED}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:ID_CHARS]


def key_of(entry: Mapping[str, Any]) -> tuple[Any, ...]:
    return tuple(entry.get(name) for name in KEY_FIELDS)


def canonical_variant(raw: Any, position: int | None = None) -> dict[str, Any]:
    """One variant in its stored form (every field, plain values), or ``VariantInvalid``.  Whether the skill and its packages exist is judged when the variant is adopted, not here."""
    label = f"{SETTING} entry {position + 1}" if position is not None else "a skill variant"
    if not isinstance(raw, Mapping):
        raise VariantInvalid(f"A skill variant is a set of named values ({', '.join(FIELDS)}). Nothing was changed.")
    try:
        store._unknown(raw, FIELDS, label)
        version = raw.get("adapter_version")
        if isinstance(version, bool) or not isinstance(version, int) or not 1 <= version <= MAX_VERSION:
            raise VariantInvalid(f"The `adapter_version` of {label} must be a whole number from 1 to {MAX_VERSION}. Nothing was changed.")
        entry = {
            "skill": store._matching(raw.get("skill"), f"The `skill` of {label}", store.ENTRY_ID, "Use the skill's registry id."),
            "source_digest": store._matching(raw.get("source_digest"), f"The `source_digest` of {label}", store.DIGEST, "Use the 64-character digest of the skill's package."),
            "adapter_kind": store._matching(raw.get("adapter_kind"), f"The `adapter_kind` of {label}", store.ADAPTER_KIND, "Use a kind of agent tool such as the ones `forgecommand skill inspect` lists."),
            "adapter_id": store._matching(raw.get("adapter_id"), f"The `adapter_id` of {label}", store.ADAPTER_KIND, "Use the format adapter's id."),
            "adapter_version": version,
            "variant_digest": store._matching(raw.get("variant_digest"), f"The `variant_digest` of {label}", store.DIGEST, "Use the 64-character digest of the variant's package."),
            "request_id": store._matching(raw.get("request_id"), f"The `request_id` of {label}", store.IDENTIFIER, "Use the id of the request or plan the work came from."),
            "task_id": store._matching(raw.get("task_id"), f"The `task_id` of {label}", store.IDENTIFIER, "Use the id of the approved task."),
            "candidate_sha": store._matching(raw.get("candidate_sha"), f"The `candidate_sha` of {label}", COMMIT, "Use the full commit id of the approved candidate."),
            "adopted_by": store._matching(raw.get("adopted_by"), f"The `adopted_by` of {label}", store.OWNER, "Give the id of the person who adopted it."),
            "adopted_at": store._matching(raw.get("adopted_at"), f"The `adopted_at` of {label}", APPROVED_AT, "Use a UTC time such as 2026-01-31T09:30:00+00:00."),
            "note": store._text(raw.get("note", ""), f"The `note` of {label}", limit=MAX_NOTE_CHARS, allow_empty=True),
        }
    except VariantInvalid:
        raise
    except (store.SkillStoreRefused, store.SkillEntryInvalid) as exc:
        raise VariantInvalid(str(exc)) from None
    entry["id"] = variant_id(entry)
    if raw.get("id") is not None and raw.get("id") != entry["id"]:
        raise VariantInvalid(f"The `id` of {label} is not the one derived from what was adopted. Leave the id out, or use {entry['id']}. Nothing was changed.")
    return {name: entry[name] for name in FIELDS}


def canonical_variants(raw: Any) -> list[dict[str, Any]]:
    """The stored form of ``skills.variants``: entries sorted by key, each valid, the key unique, at most ``MAX_VARIANTS``, within the list size guard."""
    if not isinstance(raw, (list, tuple)):
        raise VariantInvalid(f"{SETTING} is a list of adopted skill variants; use [] for none. Nothing was changed.")
    if len(raw) > MAX_VARIANTS:
        raise VariantInvalid(f"{SETTING} may hold at most {MAX_VARIANTS} variants. Revoke one you do not use ({REVOKE_COMMAND}). Nothing was changed.")
    items = [canonical_variant(item, index) for index, item in enumerate(raw)]
    keys = [key_of(item) for item in items]
    if len(set(keys)) != len(keys):
        duplicate = next(key for key in keys if keys.count(key) > 1)
        raise VariantInvalid(f"The skill {duplicate[0]!r} already has a variant for the agent tool {duplicate[2]!r}, made from the same package with the same format adapter, in {SETTING}. "
                             f"Revoke it first ({REVOKE_COMMAND}) to adopt another. Nothing was changed.")
    items.sort(key=lambda item: (item["skill"], item["adapter_kind"], item["source_digest"], item["adapter_id"], item["adapter_version"]))
    if len(json.dumps(items, sort_keys=True, separators=(",", ":"))) > store.MAX_ENCODED_BYTES:
        raise VariantInvalid(f"{SETTING} is too large to keep. Revoke a variant you do not use ({REVOKE_COMMAND}). Nothing was changed.")
    return items


def build_entry(*, skill: str, source_digest: str, adapter_kind: str, adapter_id: str, adapter_version: int, variant_digest: str, request_id: str, task_id: str, candidate_sha: str,
                adopted_by: str, adopted_at: str, note: str = "") -> dict[str, Any]:
    """A new variant record, checked and given its derived id."""
    return canonical_variant({"skill": skill, "source_digest": source_digest, "adapter_kind": adapter_kind, "adapter_id": adapter_id, "adapter_version": adapter_version,
                              "variant_digest": variant_digest, "request_id": request_id, "task_id": task_id, "candidate_sha": candidate_sha, "adopted_by": adopted_by,
                              "adopted_at": adopted_at, "note": note})


def by_id(entries: Any) -> dict[str, dict[str, Any]]:
    return {str(item.get("id")): item for item in entries if isinstance(item, Mapping)} if isinstance(entries, list) else {}


def of_skill(entries: Any, skill_id: str) -> list[dict[str, Any]]:
    return [item for item in entries if isinstance(item, Mapping) and item.get("skill") == skill_id] if isinstance(entries, list) else []


def for_key(entries: Any, *, skill: str, source_digest: str, adapter_kind: str, adapter_id: str, adapter_version: int) -> dict[str, Any] | None:
    """The one variant (of any status) recorded for this key, or ``None``."""
    from .runtime.omp import canonical_adapter_id      # (ECO-D-252: a stored variant's kind may carry the pane runtime's former id; imported here, as this module brings in no runtime)
    kind = KEY_FIELDS.index("adapter_kind")

    def lookup(key: tuple[Any, ...]) -> tuple[Any, ...]:
        return (*key[:kind], canonical_adapter_id(key[kind]) if isinstance(key[kind], str) else key[kind], *key[kind + 1:])

    wanted = lookup((skill, source_digest, adapter_kind, adapter_id, adapter_version))
    return next((item for item in entries if isinstance(item, Mapping) and lookup(key_of(item)) == wanted), None) if isinstance(entries, list) else None


# ====================================================================================================== status
def status_of(entry: Mapping[str, Any], skill: Mapping[str, Any] | None, adapter: tuple[str, int] | None) -> str:
    """``active`` while the skill is registered with the package the variant was made from and the adapter now registered for its kind is the one it names; otherwise why it is stale.  ``adapter`` is
    ``(id, version)`` of that adapter, or ``None`` when no adapter is registered for the kind (which is a changed adapter).  Active still grants nothing: a step is given a variant only when the skill
    is allowed for it."""
    if skill is None:
        return STALE_SKILL
    if skill.get("digest") != entry.get("source_digest"):
        return STALE_PACKAGE
    if adapter is None or adapter != (entry.get("adapter_id"), entry.get("adapter_version")):
        return STALE_ADAPTER
    return ACTIVE


def active_for(entries: Any, *, skill_id: str, digest: str, adapter_kind: str, adapter: tuple[str, int]) -> dict[str, Any] | None:
    """The variant a step for ``adapter_kind`` is given for a skill whose package is ``digest``: the one whose key is (skill, that digest, that kind, the adapter's id and version), or ``None``."""
    return for_key(entries, skill=skill_id, source_digest=digest, adapter_kind=adapter_kind, adapter_id=adapter[0], adapter_version=adapter[1])


def view(entry: Mapping[str, Any], skill: Mapping[str, Any] | None, adapter: tuple[str, int] | None) -> dict[str, Any]:
    """A variant as the command line and the pages show it: status, key and short digests.  Never a file's contents or any path on disk."""
    return {"id": entry["id"], "skill": entry["skill"], "status": status_of(entry, skill, adapter), "adapter_kind": entry["adapter_kind"],
            "adapter": f"{entry['adapter_id']}@{entry['adapter_version']}", "source_digest": str(entry["source_digest"])[:12], "variant_digest": str(entry["variant_digest"])[:12],
            "task_id": entry["task_id"], "request_id": entry["request_id"], "adopted_by": entry["adopted_by"], "adopted_at": entry["adopted_at"],
            **({"note": entry["note"]} if entry.get("note") else {})}


# ====================================================================================================== the setting: words, audit and change lines
def words_variants(value: Any) -> str:
    items = value if isinstance(value, list) else []
    if not items:
        return "none"
    shown = ", ".join(f"{item.get('skill', '?')} for {item.get('adapter_kind', '?')} ({item.get('id', '?')})" for item in items[:3])
    return f"{len(items)} skill variant{'s' if len(items) != 1 else ''}: {shown}" + (f" and {len(items) - 3} more" if len(items) > 3 else "")


def _digest_of(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def audit_summary(value: Any) -> Any:
    """What the audit trail keeps: for each variant its id, skill, kind, short digests, task and who adopted it (never a note or a file), and a digest of the whole entry; at most
    ``MAX_AUDIT_ENTRIES`` are listed, and the count and a digest of the whole list always are."""
    if not isinstance(value, list):
        return value
    kept = []
    for item in value[:store.MAX_AUDIT_ENTRIES]:
        if isinstance(item, Mapping):
            row = {name: item.get(name) for name in ("id", "skill", "adapter_kind", "task_id", "adopted_by") if item.get(name) is not None}
            row.update({name: str(item.get(name))[:12] for name in ("source_digest", "variant_digest") if item.get(name) is not None})
            row["entry"] = _digest_of(item)
            kept.append(row)
    return {"count": len(value), "digest": _digest_of(value), "entries": kept, "not_listed": max(0, len(value) - store.MAX_AUDIT_ENTRIES)}


def _describe(item: Mapping[str, Any]) -> str:
    return (f"the skill `{item['skill']}` for the agent tool `{item['adapter_kind']}` (source package {str(item['source_digest'])[:12]}, variant package {str(item['variant_digest'])[:12]}, "
            f"variant {item['id']})")


def change_lines(before: Any, after: Any) -> list[str]:
    old, new = by_id(before), by_id(after)
    lines: list[str] = []
    for variant in sorted(set(old) | set(new)):
        if variant not in old:
            lines.append(f"Adopt a variant of {_describe(new[variant])}")
        elif variant not in new:
            lines.append(f"Revoke the variant {variant} of {_describe(old[variant])}")
    if len(lines) > store.MAX_LINES:
        lines = [*lines[:store.MAX_LINES], f"... and {len(lines) - store.MAX_LINES} more change{'s' if len(lines) - store.MAX_LINES != 1 else ''}"]
    return lines
