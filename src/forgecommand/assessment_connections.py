"""The security-assessment connection registry: the setting ``security.assessment_connections`` (FC-27.1, ECO-D-013).

A **connection** names one security-assessment service the controller may call (TestSecurity is the one this interface is written for): its API address (ending in ``/api``), the one stored
key the controller sends it, the **targets** (a running service or an image, named by the service's own target ids) the connection may ever name, and up to ten **profiles** (named run
configurations).  The list is empty on a fresh install and after an upgrade.

* **Registering is recording, not permission.**  An entry starts no scan and reaches no address; only ``assessments.probe`` reads from the service (its list of targets and tools, never a run),
  and nothing here lets an agent call the service.  The **controller** is the only caller: an agent's sandbox has no network and keys never enter a runtime (D-054).
* **A key is a name, never a value.**  ``auth_key`` is required and names a stored key whose purpose is ``api`` and which is bound to the address's host (judged when the entry is set, by
  ``SettingsStore``: the key must exist, be an API key and allow that host).
* **A profile is a shape, not a promise.**  ForgeCommand checks a profile's name, its size (8 KiB), that it is plain data and that it holds no secret; the service's own strict validation is the
  authority on what a configuration means.  ``target_id`` and ``callback_url`` may not appear in a profile's ``config``: the controller sets the target from the step that names it, and no callback
  is ever used.  The ``config`` is the run request without its ``target_id`` (for TestSecurity, ``{"tool_configs": [{"tool_id": "...", "config": {...}}]}``).
* **Nothing about a run is kept here.**  Steps and evidence are kept by ``assessment_runs`` (FC-27.2).  :func:`referrers` stops a connection being removed while unfinished work still names it.

No model or provider name appears here; the partner product is named only in documentation.
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from typing import Any, Mapping

from . import skill_store as store
from .security import looks_secret, sensitive_key

SETTING = "security.assessment_connections"
FIELDS = ("id", "name", "owner", "scope", "url", "auth_key", "targets", "profiles", "status")
PROFILE_FIELDS = ("name", "config")
STATUSES = ("registered", "enabled", "disabled")
MAX_CONNECTIONS = 50
MAX_TARGETS = 50
MAX_PROFILES = 10
MAX_CONFIG_BYTES = 8 * 1024
MAX_CONFIG_DEPTH = 8
MAX_CONFIG_NODES = 500
MAX_SCOPE_PROJECTS = 50
API_SUFFIX = "/api"
TARGET_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
PROFILE_NAME = store.IDENTIFIER
CONNECTION_ID = store.ENTRY_ID      # (the id of a connection: what a plan step names)
FORBIDDEN_CONFIG_KEYS = ("target_id", "callback_url")
GATE_KEY = "assessment_gate"          # (the key of a policy profile that holds the gate; FC-27.2)
DEFAULT_BLOCK_AT = "high"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "OTHER")      # (most severe first; the client counts a finding of any other label as OTHER)
BLOCK_LEVELS = tuple(name.lower() for name in SEVERITIES)
LIST_COMMAND = "forgecommand settings show"
EXAMPLE_URL = "https://testsecurity.example.test/api"


class AssessmentInvalid(store.SkillEntryInvalid):
    """An assessment connection entry that is not allowed; the message says what failed and what to do.  Never contains a value that looks like a secret."""


# ====================================================================================================== the fields
def _scope(value: Any, where: str) -> str | list[str]:
    """``deployment``, or a non-empty list of ``project:<repository id>`` (one such string is read as a list of one).  The stored form of a project scope is always the list."""
    if value == "deployment":
        return "deployment"
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, (list, tuple)) or not items or len(items) > MAX_SCOPE_PROJECTS:
        raise AssessmentInvalid(f"{where} must be `deployment`, or a list of 1 to {MAX_SCOPE_PROJECTS} projects written project:<repository id> (see `forgecommand repo list`). Nothing was changed.")
    checked = [store._matching(item, f"An item of {where}", store.SCOPE, "Use project:<repository id>.") for item in items]
    if any(item == "deployment" for item in checked):
        raise AssessmentInvalid(f"{where} is either `deployment` or a list of projects, not both. Nothing was changed.")
    if len(set(checked)) != len(checked):
        raise AssessmentInvalid(f"{where} names the same project twice. Name each once. Nothing was changed.")
    return sorted(checked)


def projects_of(scope: Any) -> list[str] | None:
    """The repository ids a scope is limited to, or ``None`` for ``deployment`` (and for anything that is not a checked scope, which is judged as deployment-wide: fail closed)."""
    if isinstance(scope, list) and scope and all(isinstance(item, str) and item.startswith("project:") for item in scope):
        return [item[len("project:"):] for item in scope]
    return None


def checked_url(value: Any, where: str) -> str:
    """The service's base address: an ``http`` or ``https`` address that ends in ``/api`` (so the client appends ``/v1/...``), with no credential, query or fragment.  Only recorded here."""
    text = store.checked_url(value, where)
    parts = urllib.parse.urlsplit(text)
    if parts.query or parts.fragment or not parts.path.endswith(API_SUFFIX):
        raise AssessmentInvalid(f"{where} must be the service's API base address: it ends in {API_SUFFIX} and has no query or fragment, so the controller can add /v1/... to it "
                                f"(example: {EXAMPLE_URL}). Nothing was changed.")
    return text


def _targets(value: Any, where: str) -> list[str]:
    if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= MAX_TARGETS:
        raise AssessmentInvalid(f"{where} must be a list of 1 to {MAX_TARGETS} target ids, the ids the service gives its targets: these are the only targets this connection may ever name. Nothing was changed.")
    items = [store._matching(item, f"An item of {where}", TARGET_ID, "Use the target's id: up to 64 letters, digits and . _ : -.") for item in value]
    if len(set(items)) != len(items):
        raise AssessmentInvalid(f"{where} names the same target twice. Name each once. Nothing was changed.")
    return sorted(items)


def gate_problem(value: Any) -> str | None:
    """Why a policy profile's ``assessment_gate`` is not allowed (plain words), or ``None`` when it is valid: exactly ``enabled`` (true or false) and ``block_at_severity`` (one of the client's severities, in any case)."""
    if not isinstance(value, dict):
        return f"{GATE_KEY} must be an object like {{\"enabled\": false, \"block_at_severity\": \"{DEFAULT_BLOCK_AT}\"}}"
    extra = sorted(str(key) for key in set(value) - {"enabled", "block_at_severity"})
    if extra:
        return f"{GATE_KEY} has key(s) the controller does not understand: {', '.join(extra[:5])}"
    if "enabled" in value and not isinstance(value["enabled"], bool):
        return f"{GATE_KEY} enabled must be true or false"
    if "block_at_severity" in value:
        level = value["block_at_severity"]
        if not isinstance(level, str) or level.lower() not in BLOCK_LEVELS:
            return f"{GATE_KEY} block_at_severity must be one of {', '.join(BLOCK_LEVELS)}"
    return None


def normal_name(name: Any) -> str:
    """An option name as compared with the forbidden ones: stripped, case-folded, with ``-`` read as ``_`` (so ``" Target-ID "`` is ``target_id``)."""
    return str(name).strip().casefold().replace("-", "_")


def forbidden_key_path(value: Any, depth: int = 0) -> str | None:
    """The forbidden option name (``target_id`` or ``callback_url``, in any spelling) found at any depth of a ``config``, or ``None``.  The settings and the client use this one walk."""
    if depth > 64:
        return "(too deep)"
    if isinstance(value, Mapping):
        for name, item in value.items():
            if normal_name(name) in FORBIDDEN_CONFIG_KEYS:
                return normal_name(name)
            found = forbidden_key_path(item, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, (list, tuple)):
        for item in value:
            found = forbidden_key_path(item, depth + 1)
            if found is not None:
                return found
    return None


def _walk(value: Any, where: str, depth: int, count: list[int]) -> None:
    """A profile's ``config`` is plain JSON data of bounded depth and size, with no target or callback named and no secret in a key or a text (the value is never repeated)."""
    count[0] += 1
    if count[0] > MAX_CONFIG_NODES or depth > MAX_CONFIG_DEPTH:
        raise AssessmentInvalid(f"{where} is nested too deeply or holds too many values. Keep a profile to the options the scan needs. Nothing was changed.")
    if isinstance(value, Mapping):
        for name, item in value.items():
            if not isinstance(name, str) or len(name) > 100:
                raise AssessmentInvalid(f"{where} has an option name that is not plain text of at most 100 characters. Nothing was changed.")
            if normal_name(name) in FORBIDDEN_CONFIG_KEYS:
                raise AssessmentInvalid(f"{where} names `{normal_name(name)}`, which a profile never holds: the controller sets the target from the step that names it, and no callback is used. "
                                        "Remove it. Nothing was changed.")
            if looks_secret(name) or (sensitive_key(name) and isinstance(item, str) and item.strip()):
                raise AssessmentInvalid(store._secret_words(where))
            _walk(item, where, depth + 1, count)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _walk(item, where, depth + 1, count)
    elif isinstance(value, str):
        if looks_secret(value):
            raise AssessmentInvalid(store._secret_words(where))
        if len(value) > MAX_CONFIG_BYTES:
            raise AssessmentInvalid(f"{where} holds a text that is too long. Nothing was changed.")
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise AssessmentInvalid(f"{where} holds something that is not plain data (text, numbers, true/false, lists and objects). Nothing was changed.")
    elif isinstance(value, float) and value != value:
        raise AssessmentInvalid(f"{where} holds a number that is not a number. Nothing was changed.")


def _profile(raw: Any, where: str) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise AssessmentInvalid(f"{where} must be a set of named values ({', '.join(PROFILE_FIELDS)}). Nothing was changed.")
    store._unknown(raw, PROFILE_FIELDS, where)
    name = store._matching(raw.get("name"), f"The `name` of {where}", PROFILE_NAME, "Use a plain name of letters, digits and . _ : -, for example quick-scan.")
    config = raw.get("config")
    if not isinstance(config, Mapping):
        raise AssessmentInvalid(f"The `config` of {where} must be an object (the run request without its target_id). Nothing was changed.")
    _walk(config, f"The `config` of {where}", 0, [0])
    try:
        encoded = json.dumps(config, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError):
        raise AssessmentInvalid(f"The `config` of {where} is not plain data. Nothing was changed.") from None
    if len(encoded.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise AssessmentInvalid(f"The `config` of {where} is larger than {MAX_CONFIG_BYTES // 1024} KiB. Keep a profile to the options the scan needs. Nothing was changed.")
    return {"name": name, "config": json.loads(encoded)}


def _profiles(value: Any, where: str) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= MAX_PROFILES:
        raise AssessmentInvalid(f"{where} must be a list of 1 to {MAX_PROFILES} named run configurations. Nothing was changed.")
    items = [_profile(item, f"profile {index + 1} of {where}") for index, item in enumerate(value)]
    names = [item["name"] for item in items]
    if len(set(names)) != len(names):
        duplicate = next(name for name in names if names.count(name) > 1)
        raise AssessmentInvalid(f"The profile name {duplicate!r} is used twice in {where}. Each profile has its own name. Nothing was changed.")
    return sorted(items, key=lambda item: item["name"])


def canonical_connection(raw: Any, position: int | None = None) -> dict[str, Any]:
    """One assessment connection entry in its stored form (every field, plain values), or ``AssessmentInvalid``.  Whether its key exists and is bound to the host is judged when the entry is set."""
    label = f"{SETTING} entry {position + 1}" if position is not None else "an assessment connection entry"
    if not isinstance(raw, Mapping):
        raise AssessmentInvalid(f"An assessment connection entry is a set of named values ({', '.join(FIELDS)}). Nothing was changed.")
    try:
        store._unknown(raw, FIELDS, label)
        common = store._common({**raw, "scope": "deployment"}, label)
        status = store._choice(raw.get("status", "registered"), f"The `status` of {label}", STATUSES)
        if raw.get("auth_key") in (None, ""):
            raise AssessmentInvalid(f"The `auth_key` of {label} is required: name the stored key the controller sends to the service (see `forgecommand secrets list`). Nothing was changed.")
        return {
            "id": common["id"], "name": common["name"], "owner": common["owner"], "scope": _scope(raw.get("scope"), f"The `scope` of {label}"),
            "url": checked_url(raw.get("url"), f"The `url` of {label}"), "auth_key": store.checked_auth_key(raw.get("auth_key"), f"The `auth_key` of {label}"),
            "targets": _targets(raw.get("targets"), f"The `targets` of {label}"), "profiles": _profiles(raw.get("profiles"), f"the `profiles` of {label}"), "status": status,
        }
    except AssessmentInvalid:
        raise
    except store.SkillEntryInvalid as exc:
        raise AssessmentInvalid(str(exc)) from None


def canonical_connections(raw: Any) -> list[dict[str, Any]]:
    """The stored form of ``security.assessment_connections``: entries sorted by id, each valid, no id twice, at most ``MAX_CONNECTIONS``, within the list size guard."""
    if not isinstance(raw, (list, tuple)):
        raise AssessmentInvalid(f"{SETTING} is a list of assessment connections; use [] for none. It has its own intents (assessments.add, change, remove, probe), not `settings set`. Nothing was changed.")
    if len(raw) > MAX_CONNECTIONS:
        raise AssessmentInvalid(f"{SETTING} may hold at most {MAX_CONNECTIONS} connections. Remove one you do not use. Nothing was changed.")
    items = [canonical_connection(item, index) for index, item in enumerate(raw)]
    ids = [item["id"] for item in items]
    if len(set(ids)) != len(ids):
        duplicate = next(item for item in ids if ids.count(item) > 1)
        raise AssessmentInvalid(f"The id {duplicate!r} is used twice in {SETTING}. Each connection has its own id. Nothing was changed.")
    items.sort(key=lambda item: item["id"])
    if len(json.dumps(items, sort_keys=True, separators=(",", ":"))) > store.MAX_ENCODED_BYTES:
        raise AssessmentInvalid(f"{SETTING} is too large to keep. Remove a connection you do not use or shorten the longest profiles. Nothing was changed.")
    return items


def by_id(entries: Any) -> dict[str, dict[str, Any]]:
    return {str(item.get("id")): item for item in entries if isinstance(item, Mapping)} if isinstance(entries, list) else {}


def host_of(entry: Mapping[str, Any]) -> str:
    """The host name of the entry's address, lower case (what the stored key must be bound to)."""
    return str(urllib.parse.urlsplit(str(entry.get("url") or "")).hostname or "").lower()


def referrers(values: Mapping[str, Any], connection_id: str, database: Any = None) -> list[str]:
    """Plain descriptions of what refers to this connection, so that it is not removed from under them (``SettingsStore`` refuses a removal while it is not empty).  Since FC-27.2 that is unfinished work whose
    confirmed plan steps name the connection (``assessment_runs.referrers_of``); with no database to look in, nothing is found."""
    del values
    if database is None:
        return []
    from .assessment_runs import referrers_of
    return referrers_of(database, connection_id)


# ====================================================================================================== words, audit and change lines
def _digest_of(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def words_connections(value: Any) -> str:
    items = value if isinstance(value, list) else []
    if not items:
        return "none"
    shown = ", ".join(f"{item.get('id', '?')} ({item.get('status', '?')})" for item in items[:5])
    return f"{len(items)} assessment connection{'s' if len(items) != 1 else ''}: {shown}" + (f" and {len(items) - 5} more" if len(items) > 5 else "")


def audit_summary(value: Any) -> Any:
    """What the audit trail keeps: for each connection its id, status, scope, key name, the number of targets, the profile names and a digest of the whole entry; never an address or a profile's
    options.  At most ``MAX_AUDIT_ENTRIES`` are listed; the count and a digest of the whole list always are."""
    if not isinstance(value, list):
        return value
    kept = []
    for item in value[:store.MAX_AUDIT_ENTRIES]:
        if not isinstance(item, Mapping):
            continue
        row = {name: item.get(name) for name in ("id", "status", "scope", "auth_key") if item.get(name) is not None}
        row["targets"] = len(item.get("targets") or [])
        row["profiles"] = [str(profile.get("name")) for profile in item.get("profiles") or [] if isinstance(profile, Mapping)][:MAX_PROFILES]
        row["entry"] = _digest_of(item)
        kept.append(row)
    return {"count": len(value), "digest": _digest_of(value), "entries": kept, "not_listed": max(0, len(value) - store.MAX_AUDIT_ENTRIES)}


def scope_words(scope: Any) -> str:
    projects = projects_of(scope)
    return "the whole deployment" if projects is None else "the project" + ("s " if len(projects) != 1 else " ") + ", ".join(projects[:3]) + (f" and {len(projects) - 3} more" if len(projects) > 3 else "")


def _describe(item: Mapping[str, Any]) -> str:
    return (f"`{item['id']}` ({scope_words(item['scope'])}, {len(item['targets'])} target{'s' if len(item['targets']) != 1 else ''}, "
            f"{len(item['profiles'])} profile{'s' if len(item['profiles']) != 1 else ''}, {item['status']}, key {item['auth_key']})")


def change_lines(before: Any, after: Any) -> list[str]:
    return store.change_lines(before, after, _describe, "assessment connection")
