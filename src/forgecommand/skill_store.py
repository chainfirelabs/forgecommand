"""The skill and tool-server connection registry, and the skill store (FC-20.1, ECO-D-006).

Two controller settings, ``skills.registry`` and ``mcp.connections``, are lists the controller records and checks; both are empty on a fresh install and after an upgrade, and nothing in
them is enabled by default.  A **skill** is an instruction package: a small set of UTF-8 text files with a ``SKILL.md`` at its root.  A **tool-server connection** names a server that is
either started by the controller from an argument list (``managed-stdio``) or reached at an ``http``/``https`` address (``external-http``), and may name one stored key by its name.

* **Registering is recording, not permission.**  Nothing here lets an agent run a program, changes the sandbox command policy or the adapter tool policy, fetches an address, starts
  a command or reads a key.  Later work reads these entries; this module only keeps them valid.
* **Secrets are never part of an entry.**  Every string is checked against the same secret patterns the document scan uses and a match is refused, naming the field and never the
  value.  A connection holds only the *name* of a stored key (``auth_key``), never its value; a web address may not carry a user name, a password or a credential in its query.
* **A package is kept by digest.**  Each file is stored as ``<runtime directory>/skills/<sha256>`` (the directory 0700, the files 0600, written the way request documents are), and a
  manifest ``{schema: 1, files: {relative path: digest}}`` in canonical JSON is stored by its own digest; that manifest digest is the skill's ``digest``.  Reading a package back
  checks every digest; an object that is damaged, a link or not private is never handed out.  Package contents are untrusted input: they are scanned, bounded and never executed here.
* **Nothing is deleted.**  An object no entry names is kept; sweeping them is later work.

This module is pure apart from the store's own directory.  No model, provider or product name appears here.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import urllib.parse
from pathlib import Path
from typing import Any, Mapping

from . import key_rules
from . import documents as documents_module
from .errors import ConductorError
from .security import looks_secret, sensitive_key
from .tool_names import TOOL_NAME

SKILL_DIRECTORY = "skills"
SKILLS_ARE = "skills.registry"
CONNECTIONS_ARE = "mcp.connections"
MANIFEST_SCHEMA = 1
REQUIRED_FILE = "SKILL.md"
FIXTURES_FOLDER = "fixtures"          # (FC-23.3: behavioural fixtures live here; they are read by the fixture parser and are never placed in a working copy)
MAX_FILES = 64
MAX_FILE_BYTES = 256 * 1024
MAX_PACKAGE_BYTES = 1024 * 1024
MAX_MANIFEST_BYTES = 128 * 1024
MAX_PATH_CHARS = 200
MAX_DEPTH = 8
MAX_ENTRIES = 200
MAX_ITEMS = 64
MAX_ENCODED_BYTES = 131_072     # the most one list may hold (half of the 262,144 characters one stored settings document holds, migration 059); the whole document is judged again by the settings
MAX_AUDIT_ENTRIES = 50
MAX_LINES = 10

FORMATS = ("instruction-package",)
STATUSES = ("registered", "validated", "enabled", "disabled")
MCP_KINDS = ("managed-stdio", "external-http")
SHIPPED_KIND = "shipped"          # (the provenance kind of a starter skill the product ships; FC-45 D6)
PROVENANCE_KINDS = ("imported-file", "url-recorded", "agent-created", SHIPPED_KIND)
SKILL_FIELDS = ("id", "name", "version", "digest", "format", "adapter_kinds", "declared_tools", "declared_executables", "owner", "scope", "provenance", "status")
MCP_FIELDS = ("id", "name", "owner", "scope", "kind", "command", "url", "auth_key", "declared_tools", "read_only_tools", "health", "status")
PROVENANCE_FIELDS = ("kind", "ref")

ENTRY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
ADAPTER_KIND = re.compile(r"^[a-z][a-z0-9._-]{0,47}$")
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$")
MAX_CONNECTION_TOOLS = 500
OWNER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
SCOPE = re.compile(r"^(?:deployment|project:[A-Za-z0-9][A-Za-z0-9._/-]{0,199})$")   # (a repository id has the form the cloud access ledger uses)
SHIPPED_REF = re.compile(r"^starter:[a-z0-9-]{1,48}@[A-Za-z0-9.]{1,32}$")      # (the reference of a package the product ships, FC-45 D6: ``starter_skills.ref`` builds it)
REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
CREDENTIAL_QUERY_NAMES = frozenset({"key", "sig", "signature", "code", "pwd", "pass"})   # (besides every name the secret vocabulary of ``security`` judges to hold one)
MAX_NAME_CHARS = 80
MAX_VERSION_CHARS = 32
MAX_REF_CHARS = 300
MAX_ARGUMENT_CHARS = 512
MAX_URL_CHARS = 2048


class SkillEntryInvalid(ConductorError):
    """A skill or tool-server connection entry that is not allowed; the message says what failed and what to do.  Nothing was changed.  Never contains a value that looks like a secret."""


class SkillStoreRefused(ConductorError):
    """The skill store would not store or hand out a package, in plain words.  Nothing was changed."""


class SkillNotFound(SkillStoreRefused):
    """No stored object has this digest."""


class SkillDamaged(SkillStoreRefused):
    """A stored object is damaged, a link, not private or not the file that was stored."""


# ====================================================================================================== secret and text checks
def _echo(value: Any, limit: int = 40) -> str:
    """A short, quoted copy of a value for a message, or a plain stand-in when it could be a secret pasted by mistake."""
    text = value if isinstance(value, str) else type(value).__name__
    return "(not repeated here)" if looks_secret(text) else repr(text[:limit])


def _secret_words(where: str) -> str:
    return (f"{where} looks like it holds a secret (a key, token or password), so nothing was saved and the value is not repeated here. Settings never hold a secret: store the "
            "value as a stored key (forgecommand secrets add) and name that key in `auth_key`. Nothing was changed.")


def _text(value: Any, where: str, *, limit: int, allow_empty: bool = False) -> str:
    """A plain one-line string of at most ``limit`` characters, with no secret in it.  ``where`` names the field and entry for the message."""
    if not isinstance(value, str):
        raise SkillEntryInvalid(f"{where} must be text. Nothing was changed.")
    if looks_secret(value):
        raise SkillEntryInvalid(_secret_words(where))
    text = value.strip()
    if (not text and not allow_empty) or len(text) > limit or any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise SkillEntryInvalid(f"{where} must be {'at most' if allow_empty else '1 to'} {limit} plain characters on one line. Shorten or correct it. Nothing was changed.")
    return text


def _matching(value: Any, where: str, pattern: re.Pattern[str], example: str) -> str:
    if not isinstance(value, str):
        raise SkillEntryInvalid(f"{where} must be text. {example} Nothing was changed.")
    if looks_secret(value):
        raise SkillEntryInvalid(_secret_words(where))
    text = value.strip()
    if not pattern.fullmatch(text):
        raise SkillEntryInvalid(f"{where} ({_echo(value)}) is not allowed. {example} Nothing was changed.")
    return text


def _choice(value: Any, where: str, allowed: tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise SkillEntryInvalid(f"{where} must be one of: {', '.join(allowed)}. Nothing was changed.")
    return value


def _list_of(value: Any, where: str, pattern: re.Pattern[str], example: str) -> list[str]:
    if not isinstance(value, (list, tuple)):
        raise SkillEntryInvalid(f"{where} must be a list. Use [] for none. Nothing was changed.")
    if len(value) > MAX_ITEMS:
        raise SkillEntryInvalid(f"{where} may hold at most {MAX_ITEMS} items. Remove some. Nothing was changed.")
    items = [_matching(item, f"An item of {where}", pattern, example) for item in value]
    if len(set(items)) != len(items):
        raise SkillEntryInvalid(f"{where} names the same item twice. Name each once. Nothing was changed.")
    return items


def _tool_names(value: Any, where: str) -> list[str]:
    """The tools a connection's server was last accepted as listing (FC-20.5b: only ``mcp accept-tools`` sets them, from a probe): plain names, at most ``MAX_CONNECTION_TOOLS``, each once."""
    if not isinstance(value, (list, tuple)):
        raise SkillEntryInvalid(f"{where} must be a list. Use [] for none. Nothing was changed.")
    if len(value) > MAX_CONNECTION_TOOLS:
        raise SkillEntryInvalid(f"{where} may hold at most {MAX_CONNECTION_TOOLS} items. Nothing was changed.")
    names = [_matching(item, f"An item of {where}", TOOL_NAME, "Use plain names of letters, digits and . _ : -.") for item in value]
    if len(set(names)) != len(names):
        raise SkillEntryInvalid(f"{where} names the same item twice. Name each once. Nothing was changed.")
    return names


def checked_read_only_tools(value: Any, declared: list[str], where: str) -> list[str]:
    """The tools an administrator marked as only reading (FC-20.4b1): the same names as ``declared_tools``, each once, sorted, and every one of them accepted (declared) on the same entry.  The controller cannot
    check the statement; it only holds a mark to the tools a person already accepted.  A server's own hints are never used."""
    names = _tool_names(value, where)
    unknown = sorted(name for name in names if name not in declared)
    if unknown:
        shown = ", ".join(f"`{name}`" for name in unknown[:5]) + (f" and {len(unknown) - 5} more" if len(unknown) > 5 else "")
        raise SkillEntryInvalid(f"{where[0].upper() + where[1:]} names {shown}, which {'is' if len(unknown) == 1 else 'are'} not among the accepted tools of the connection, so {'it' if len(unknown) == 1 else 'they'} cannot be marked. "
                                "Only an accepted tool can be marked (check the server, then accept its tools with `forgecommand mcp accept-tools` and this connection's id, with --plan). Nothing was changed.")
    return sorted(names)


def _scope(value: Any, where: str) -> str:
    return _matching(value, where, SCOPE, "Use `deployment` or `project:<repository id>` (see `forgecommand repo list`).")


def _unknown(raw: Mapping[str, Any], fields: tuple[str, ...], what: str) -> None:
    extra = [str(name) for name in raw if name not in fields]
    if extra:
        shown = ", ".join(_echo(name, 30) for name in extra[:3])
        raise SkillEntryInvalid(f"{what} has no field called {shown}. Its fields are: {', '.join(fields)}. Remove the unknown field(s). Nothing was changed.")


# ====================================================================================================== addresses and argument lists
def checked_url(value: Any, where: str) -> str:
    """A web address a tool server is reached at: ``http`` or ``https``, a host, no user name or password, no credential in its query or fragment.  It is only recorded, never fetched."""
    if not isinstance(value, str):
        raise SkillEntryInvalid(f"{where} must be text. Nothing was changed.")
    if looks_secret(value):
        raise SkillEntryInvalid(_secret_words(where))
    text = value.strip()
    try:
        parts = urllib.parse.urlsplit(text)
        parts.port
    except ValueError:
        parts = None   # type: ignore[assignment]
    if (parts is None or not text or len(text) > MAX_URL_CHARS or any(ord(char) <= 32 or ord(char) == 127 for char in text) or parts.scheme.lower() not in ("http", "https")
            or not parts.hostname):
        raise SkillEntryInvalid(f"{where} is not an address the controller can record. Use an http:// or https:// address with a host name (example: https://tools.example.test/mcp). Nothing was changed.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise SkillEntryInvalid(f"{where} carries a user name or password in the address, which would put a secret in the settings. Remove it and name a stored key in `auth_key` instead. Nothing was changed.")
    for section in (parts.query, parts.fragment):
        for name, _ in urllib.parse.parse_qsl(section, keep_blank_values=True):
            if name.lower() in CREDENTIAL_QUERY_NAMES or sensitive_key(name):
                raise SkillEntryInvalid(f"{where} carries a credential in its query (a parameter named like a key, token or password), which would put a secret in the settings. "
                                        "Remove the parameter and name a stored key in `auth_key` instead. Nothing was changed.")
    return text


def checked_command(value: Any, where: str) -> list[str]:
    """The argument list of a tool server the controller would start: 1 to 64 plain strings, none of which carries a credential (a ``--password=...`` item, or a value after a flag named like one)."""
    if not isinstance(value, (list, tuple)) or not value:
        raise SkillEntryInvalid(f"{where} must be a list of arguments, the program first (example: [\"server-program\", \"--stdio\"]). Nothing was changed.")
    if len(value) > MAX_ITEMS:
        raise SkillEntryInvalid(f"{where} may hold at most {MAX_ITEMS} arguments. Nothing was changed.")
    # The credential-flag check runs first: the general secret check in _text (wider since M7-DATA's redaction rules) also catches
    # ``--password=...``, but this one names the flag, which tells the person what to move into a stored key.
    raw = [item.strip() if isinstance(item, str) else "" for item in value]
    for index, item in enumerate(raw):
        if not item.startswith("-"):
            continue
        name, equals, rest = item.lstrip("-").partition("=")
        follows = index + 1 < len(raw) and bool(raw[index + 1]) and not raw[index + 1].startswith("-")
        if name and sensitive_key(name) and ((equals and rest) or (not equals and follows)):
            raise SkillEntryInvalid(_secret_words(f"An argument of {where} (the flag `--{name[:30]}` takes a credential)"))
    return [_text(item, f"An argument of {where}", limit=MAX_ARGUMENT_CHARS) for item in value]


def checked_auth_key(value: Any, where: str) -> str | None:
    if value is None:
        return None
    return _matching(value, where, key_rules.NAME, "Name a stored key (see `forgecommand secrets list`), for example tools-one, or leave it out (null).")


# ====================================================================================================== entries
def _provenance(raw: Any, where: str) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        raise SkillEntryInvalid(f"{where} must say where the skill came from: {{\"kind\": one of {', '.join(PROVENANCE_KINDS)}, \"ref\": text}}. Nothing was changed.")
    _unknown(raw, PROVENANCE_FIELDS, where)
    kind = _choice(raw.get("kind"), f"The kind of {where}", PROVENANCE_KINDS)
    if kind == "url-recorded":
        ref = checked_url(raw.get("ref"), f"The address in {where}")
    elif kind == "agent-created":
        ref = _matching(raw.get("ref"), f"The request id in {where}", REFERENCE, "Name the request the skill was written for.")
    elif kind == SHIPPED_KIND:
        ref = _matching(raw.get("ref"), f"The reference in {where}", SHIPPED_REF, "A shipped skill names the starter skill the product ships, in the form starter:<id>@<version>. Skills you add yourself are never shipped.")
    else:
        ref = _text(raw.get("ref"), f"The file name in {where}", limit=MAX_REF_CHARS)
    return {"kind": kind, "ref": ref}


def _common(raw: Mapping[str, Any], label: str) -> dict[str, Any]:
    entry_id = _matching(raw.get("id"), f"The `id` of {label}", ENTRY_ID, "Use 1 to 48 lowercase letters, digits or hyphens, starting with a letter or digit.")
    return {
        "id": entry_id,
        "name": _text(raw.get("name"), f"The `name` of {label}", limit=MAX_NAME_CHARS),
        "owner": _matching(raw.get("owner"), f"The `owner` of {label}", OWNER, "Give the account id of the person responsible."),
        "scope": _scope(raw.get("scope"), f"The `scope` of {label}"),
        "status": _choice(raw.get("status", "registered"), f"The `status` of {label}", STATUSES),
    }


def canonical_skill(raw: Any, position: int | None = None) -> dict[str, Any]:
    """One skill entry in its stored form (every field, plain values), or ``SkillEntryInvalid``.  Whether its package exists is judged when the entry is set, not here."""
    label = f"{SKILLS_ARE} entry {position + 1}" if position is not None else "a skill entry"
    if not isinstance(raw, Mapping):
        raise SkillEntryInvalid(f"A skill entry is a set of named values ({', '.join(SKILL_FIELDS)}). Nothing was changed.")
    _unknown(raw, SKILL_FIELDS, label)
    common = _common(raw, label)
    return {
        "id": common["id"],
        "name": common["name"],
        "version": _text(raw.get("version", ""), f"The `version` of {label}", limit=MAX_VERSION_CHARS, allow_empty=True),
        "digest": _matching(raw.get("digest"), f"The `digest` of {label}", DIGEST, "Use the 64-character digest the skill store gave the package."),
        "format": _choice(raw.get("format", FORMATS[0]), f"The `format` of {label}", FORMATS),
        "adapter_kinds": _list_of(raw.get("adapter_kinds", []), f"The `adapter_kinds` of {label}", ADAPTER_KIND, "Use lowercase letters, digits, dots and hyphens, starting with a letter."),
        "declared_tools": _list_of(raw.get("declared_tools", []), f"The `declared_tools` of {label}", IDENTIFIER, "Use plain names of letters, digits and . _ : -."),
        "declared_executables": _list_of(raw.get("declared_executables", []), f"The `declared_executables` of {label}", IDENTIFIER, "Use plain program names, not paths."),
        "owner": common["owner"],
        "scope": common["scope"],
        "provenance": _provenance(raw.get("provenance"), f"the `provenance` of {label}"),
        "status": common["status"],
    }


def canonical_connection(raw: Any, position: int | None = None) -> dict[str, Any]:
    """One tool-server connection entry in its stored form, or ``SkillEntryInvalid``.  Its key's existence is judged when the entry is set, not here."""
    label = f"{CONNECTIONS_ARE} entry {position + 1}" if position is not None else "a connection entry"
    if not isinstance(raw, Mapping):
        raise SkillEntryInvalid(f"A tool-server connection entry is a set of named values ({', '.join(MCP_FIELDS)}). Nothing was changed.")
    _unknown(raw, MCP_FIELDS, label)
    common = _common(raw, label)
    kind = _choice(raw.get("kind"), f"The `kind` of {label}", MCP_KINDS)
    command, url = raw.get("command"), raw.get("url")
    if kind == "managed-stdio":
        if url not in (None, ""):
            raise SkillEntryInvalid(f"{label} is started by the controller (`managed-stdio`), so it has no `url`; an address belongs to an `external-http` connection. Nothing was changed.")
        command, url = checked_command(command, f"the `command` of {label}"), None
    else:
        if command not in (None, [], ()):
            raise SkillEntryInvalid(f"{label} is reached at an address (`external-http`), so it has no `command`; a command belongs to a `managed-stdio` connection. Nothing was changed.")
        if url in (None, ""):
            raise SkillEntryInvalid(f"{label} is reached at an address (`external-http`), so it needs a `url` (example: https://tools.example.test/mcp). Nothing was changed.")
        command, url = None, checked_url(url, f"The `url` of {label}")
    tools = _tool_names(raw.get("declared_tools", []), f"The `declared_tools` of {label}")
    marked = checked_read_only_tools(raw.get("read_only_tools", []), tools, f"the `read_only_tools` of {label}")
    if raw.get("health") is not None:
        raise SkillEntryInvalid(f"The `health` of {label} stays null: what a probe finds is kept as evidence in the probe results, never in the settings. Nothing was changed.")
    entry: dict[str, Any] = {
        "id": common["id"], "name": common["name"], "owner": common["owner"], "scope": common["scope"], "kind": kind, "command": command, "url": url,
        "auth_key": checked_auth_key(raw.get("auth_key"), f"The `auth_key` of {label}"), "declared_tools": tools,
        **({"read_only_tools": marked} if marked else {}),          # (left out while empty, so no stored document and no digest of one moves; FC-20.4b1)
        "health": None, "status": common["status"],
    }
    return entry


def _canonical_list(raw: Any, one: Any, what: str, setting: str) -> list[dict[str, Any]]:
    if not isinstance(raw, (list, tuple)):
        raise SkillEntryInvalid(f"{setting} is a list of {what}; use [] for none. Nothing was changed.")
    if len(raw) > MAX_ENTRIES:
        raise SkillEntryInvalid(f"{setting} may hold at most {MAX_ENTRIES} entries. Remove one you do not use. Nothing was changed.")
    items = [one(item, index) for index, item in enumerate(raw)]
    ids = [item["id"] for item in items]
    if len(set(ids)) != len(ids):
        duplicate = next(item for item in ids if ids.count(item) > 1)
        raise SkillEntryInvalid(f"The id {duplicate!r} is used twice in {setting}. Each entry has its own id. Nothing was changed.")
    items.sort(key=lambda item: item["id"])
    if len(json.dumps(items, sort_keys=True, separators=(",", ":"))) > MAX_ENCODED_BYTES:
        raise SkillEntryInvalid(f"{setting} is too large to keep. Remove an entry you do not use or shorten the longest values. Nothing was changed.")
    return items


def canonical_skills(raw: Any) -> list[dict[str, Any]]:
    """The stored form of ``skills.registry``: entries sorted by id, each valid, no id twice, at most ``MAX_ENTRIES``."""
    return _canonical_list(raw, canonical_skill, "skill entries", SKILLS_ARE)


def canonical_connections(raw: Any) -> list[dict[str, Any]]:
    """The stored form of ``mcp.connections``: entries sorted by id, each valid, no id twice, at most ``MAX_ENTRIES``."""
    return _canonical_list(raw, canonical_connection, "tool-server connection entries", CONNECTIONS_ARE)


# ====================================================================================================== words, audit and change lines
def _digest_of(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def by_id(entries: Any) -> dict[str, dict[str, Any]]:
    return {str(item.get("id")): item for item in entries if isinstance(item, Mapping)} if isinstance(entries, list) else {}


def words_skills(value: Any) -> str:
    items = value if isinstance(value, list) else []
    if not items:
        return "none"
    shown = ", ".join(f"{item.get('id', '?')} ({item.get('status', '?')})" for item in items[:5])
    return f"{len(items)} skill{'s' if len(items) != 1 else ''}: {shown}" + (f" and {len(items) - 5} more" if len(items) > 5 else "")


def words_connections(value: Any) -> str:
    items = value if isinstance(value, list) else []
    if not items:
        return "none"
    shown = ", ".join(f"{item.get('id', '?')} ({item.get('kind', '?')}, {item.get('status', '?')})" for item in items[:5])
    return f"{len(items)} connection{'s' if len(items) != 1 else ''}: {shown}" + (f" and {len(items) - 5} more" if len(items) > 5 else "")


def audit_summary(value: Any) -> Any:
    """What the audit trail keeps of these lists: for each entry its id, status and scope (a skill's digest, a connection's kind and key name) and a digest of the whole entry, so any change is
    visible; never a command, an address or a file path.  At most ``MAX_AUDIT_ENTRIES`` entries are listed; the count and a digest of the whole list always are."""
    if not isinstance(value, list):
        return value
    kept = []
    for item in value[:MAX_AUDIT_ENTRIES]:
        if not isinstance(item, Mapping):
            continue
        row = {name: item.get(name) for name in ("id", "status", "scope", "kind", "digest", "auth_key") if item.get(name) is not None}
        row["entry"] = _digest_of(item)
        kept.append(row)
    return {"count": len(value), "digest": _digest_of(value), "entries": kept, "not_listed": max(0, len(value) - MAX_AUDIT_ENTRIES)}


def _describe_skill(item: Mapping[str, Any]) -> str:
    return f"`{item['id']}` (version {item['version'] or 'not stated'}, package {str(item['digest'])[:12]}, {item['scope']}, {item['status']})"


def _describe_connection(item: Mapping[str, Any]) -> str:
    where = "started by the controller" if item["kind"] == "managed-stdio" else "reached at a web address"
    return f"`{item['id']}` ({where}, {item['scope']}, {item['status']}{', key ' + item['auth_key'] if item.get('auth_key') else ''})"


def change_lines(before: Any, after: Any, describe: Any, noun: str) -> list[str]:
    """Plain lines for what a change does to a list, at most ``MAX_LINES``."""
    old, new = by_id(before), by_id(after)
    lines: list[str] = []
    for entry_id in sorted(set(old) | set(new)):
        if entry_id not in old:
            lines.append(f"Add the {noun} {describe(new[entry_id])}")
        elif entry_id not in new:
            lines.append(f"Remove the {noun} `{entry_id}`")
        elif old[entry_id] != new[entry_id]:
            lines.append(f"Change the {noun} {describe(new[entry_id])}")
    if len(lines) > MAX_LINES:
        lines = [*lines[:MAX_LINES], f"... and {len(lines) - MAX_LINES} more change{'s' if len(lines) - MAX_LINES != 1 else ''}"]
    return lines


def skill_change_lines(before: Any, after: Any) -> list[str]:
    return change_lines(before, after, _describe_skill, "skill")


def connection_change_lines(before: Any, after: Any) -> list[str]:
    return change_lines(before, after, _describe_connection, "tool-server connection")


# ====================================================================================================== package files
def _bad_path(path: Any, why: str) -> SkillStoreRefused:
    return SkillStoreRefused(f"The file path {_echo(path, 60)} is not allowed in a skill package: {why}. Use plain relative paths such as SKILL.md or notes/usage.md. Nothing was stored.")


def is_fixture_path(path: str) -> bool:
    """True for a file under ``fixtures/`` (FC-23.3): kept in the package for the fixture checks, never given to an agent."""
    return path.startswith(FIXTURES_FOLDER + "/")


def check_path(path: Any) -> str:
    """A package file path: relative, already normalized (no empty, `.` or `..` part), on one line, without a backslash."""
    if not isinstance(path, str) or not path:
        raise _bad_path(path, "it is empty")
    if len(path) > MAX_PATH_CHARS or any(ord(char) < 32 or ord(char) == 127 or char == "\\" for char in path):
        raise _bad_path(path, "it is too long, or holds a control character or a backslash")
    if path.startswith("/"):
        raise _bad_path(path, "it is an absolute path")
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise _bad_path(path, "it climbs out of the package or is not in its plain form")
    return path


def checked_files(files: Any) -> dict[str, bytes]:
    """The files of a package, checked: plain relative paths, a ``SKILL.md`` at the root, within the limits, UTF-8 text only, and no secret in any file.  Returns path to bytes."""
    if not isinstance(files, Mapping) or not files:
        raise SkillStoreRefused(f"A skill package is a set of files with a {REQUIRED_FILE} at its root. Nothing was stored.")
    if len(files) > MAX_FILES:
        raise SkillStoreRefused(f"A skill package holds at most {MAX_FILES} files; this one has {len(files)}. Remove files it does not need. Nothing was stored.")
    out: dict[str, bytes] = {}
    for path, content in files.items():
        name = check_path(path)
        if isinstance(content, str):
            content = content.encode("utf-8")
        if not isinstance(content, (bytes, bytearray)):
            raise SkillStoreRefused(f"The file {_echo(name, 60)} is not text. Nothing was stored.")
        out[name] = bytes(content)
    if REQUIRED_FILE not in out:
        raise SkillStoreRefused(f"A skill package needs a {REQUIRED_FILE} file at its root (the instructions the skill gives). Add it and try again. Nothing was stored.")
    names = sorted(out)
    for first, second in zip(names, names[1:]):
        if second.startswith(first + "/"):
            raise SkillStoreRefused(f"The path {_echo(first, 60)} is both a file and a folder in this package. Rename one. Nothing was stored.")
    total = 0
    for name in names:
        size = len(out[name])
        total += size
        if size > MAX_FILE_BYTES:
            raise SkillStoreRefused(f"The file {_echo(name, 60)} is {size // 1024} KiB, over the {MAX_FILE_BYTES // 1024} KiB a skill file may be. Shorten or split it. Nothing was stored.")
    if total > MAX_PACKAGE_BYTES:
        raise SkillStoreRefused(f"This skill package is {total // 1024} KiB, over the {MAX_PACKAGE_BYTES // 1024} KiB a package may be. Remove files it does not need. Nothing was stored.")
    for name in names:
        data = out[name]
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise SkillStoreRefused(f"The file {_echo(name, 60)} is not UTF-8 text. Skill packages hold instructions as text only. Nothing was stored.") from None
        if b"\x00" in data:
            raise SkillStoreRefused(f"The file {_echo(name, 60)} holds binary data. Skill packages hold instructions as text only. Nothing was stored.")
        status, summary, _ = documents_module.scan(data, "text/plain")
        if status == "findings":
            raise SkillStoreRefused(f"The file {_echo(name, 60)} looks like it holds a secret: {summary} Take the secret out (keep it in a stored key) and try again. Nothing was stored.")
    return out


def _manifest_bytes(listing: Mapping[str, str]) -> bytes:
    return json.dumps({"schema": MANIFEST_SCHEMA, "files": dict(listing)}, sort_keys=True, separators=(",", ":")).encode("utf-8")


def manifest_digest(files: Any) -> str:
    """The manifest digest a package of these files has (the value ``SkillStore.add_package`` returns), computed without storing anything.  Pure.  The files are checked first (``checked_files``)."""
    checked = checked_files(files)
    listing = {path: hashlib.sha256(data).hexdigest() for path, data in checked.items()}
    return hashlib.sha256(_manifest_bytes(listing)).hexdigest()


def files_from_directory(root: str | Path) -> dict[str, bytes]:
    """The files of a package folder on disk, read without following any link.  A link, a device or any other special file, a folder nested deeper than ``MAX_DEPTH``, more than
    ``MAX_FILES`` files or a file over ``MAX_FILE_BYTES`` is refused.  The result still goes through ``checked_files`` (inside ``SkillStore.add_package``)."""
    base = Path(root)
    try:
        info = os.lstat(base)
    except OSError:
        raise SkillStoreRefused("The skill folder could not be read. Check the path. Nothing was stored.") from None
    if not stat.S_ISDIR(info.st_mode):
        raise SkillStoreRefused("The skill folder is not a plain folder (it may be a link or a file). Point at the folder itself. Nothing was stored.")
    found: dict[str, bytes] = {}

    def walk(directory: Path, prefix: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise SkillStoreRefused(f"The skill folder is nested more than {MAX_DEPTH} levels deep. Flatten it. Nothing was stored.")
        with os.scandir(directory) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                relative = f"{prefix}{entry.name}"
                if entry.is_symlink():
                    raise SkillStoreRefused(f"{_echo(relative, 60)} is a link. Skill packages hold plain files only, so a link is never followed. Nothing was stored.")
                if entry.is_dir(follow_symlinks=False):
                    walk(Path(entry.path), relative + "/", depth + 1)
                    continue
                if not entry.is_file(follow_symlinks=False):
                    raise SkillStoreRefused(f"{_echo(relative, 60)} is not a plain file (a device or other special file). Skill packages hold plain files only. Nothing was stored.")
                if len(found) >= MAX_FILES:
                    raise SkillStoreRefused(f"The skill folder holds more than {MAX_FILES} files. Remove files the skill does not need. Nothing was stored.")
                try:
                    descriptor = os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
                except OSError:
                    raise SkillStoreRefused(f"The file {_echo(relative, 60)} could not be read. Nothing was stored.") from None
                try:
                    opened = os.fstat(descriptor)
                    if not stat.S_ISREG(opened.st_mode):
                        raise SkillStoreRefused(f"{_echo(relative, 60)} is not a plain file. Skill packages hold plain files only. Nothing was stored.")
                    if opened.st_size > MAX_FILE_BYTES:
                        raise SkillStoreRefused(f"The file {_echo(relative, 60)} is over the {MAX_FILE_BYTES // 1024} KiB a skill file may be. Shorten or split it. Nothing was stored.")
                    content = b""
                    while len(content) <= MAX_FILE_BYTES:
                        chunk = os.read(descriptor, 1 << 16)
                        if not chunk:
                            break
                        content += chunk
                    if len(content) > MAX_FILE_BYTES:
                        raise SkillStoreRefused(f"The file {_echo(relative, 60)} is over the {MAX_FILE_BYTES // 1024} KiB a skill file may be. Shorten or split it. Nothing was stored.")
                    found[relative] = content
                finally:
                    os.close(descriptor)

    walk(base, "", 0)
    return found


# ====================================================================================================== the store
class SkillStore:
    """Skill packages kept by digest under ``<runtime directory>/skills/``.  ``add_package`` stores one and returns its manifest digest; ``read_package`` hands it back only after every digest
    is verified; ``has`` says whether a package is there and intact."""

    def __init__(self, runtime_dir: str | Path) -> None:
        self._runtime_dir = Path(runtime_dir)

    def directory(self, *, create: bool = False) -> Path:
        path = self._runtime_dir / SKILL_DIRECTORY
        if create:
            documents_module.make_private_directory(path)
        if documents_module.directory_is_loose(path):
            raise SkillStoreRefused("The controller's skill directory is not a private directory owned by the controller's user, so no skill package was read or written. "
                                    "Ask whoever runs the controller to make it private (mode 700) or move it aside.")
        return path

    def _object(self, digest: str, limit: int) -> bytes:
        """The bytes of one stored object, only if it is a private regular file within ``limit`` bytes whose content has this digest."""
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise SkillNotFound("That is not a skill package digest.")
        path = self.directory() / digest
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            raise SkillNotFound(f"No skill package object {digest[:12]} is in the skill store. Add the package first.") from None
        except OSError:
            raise SkillDamaged(f"The stored skill object {digest[:12]} could not be opened safely (it may be a link), so it was not used. Add the package again.") from None
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size > limit:
                raise SkillDamaged(f"The stored skill object {digest[:12]} is not a private file of the expected kind, so it was not used. Add the package again.")
            data = b""
            while len(data) <= limit:
                chunk = os.read(descriptor, 1 << 20)
                if not chunk:
                    break
                data += chunk
        finally:
            os.close(descriptor)
        if len(data) > limit or hashlib.sha256(data).hexdigest() != digest:
            raise SkillDamaged(f"The stored skill object {digest[:12]} failed its integrity check, so it was not used. Add the package again.")
        return data

    @staticmethod
    def _manifest_bytes(files: Mapping[str, str]) -> bytes:
        return _manifest_bytes(files)

    def add_package(self, files: Mapping[str, bytes | str]) -> str:
        """Check and store a package; returns its manifest digest.  Storing the same package again returns the same digest."""
        checked = checked_files(files)
        directory = self.directory(create=True)
        listing: dict[str, str] = {}
        for path, data in checked.items():
            digest = hashlib.sha256(data).hexdigest()
            documents_module.write_private_file(directory, digest, data)
            listing[path] = digest
        manifest = self._manifest_bytes(listing)
        digest_of_manifest = hashlib.sha256(manifest).hexdigest()
        documents_module.write_private_file(directory, digest_of_manifest, manifest)
        return digest_of_manifest

    def read_package(self, digest: str) -> dict[str, bytes]:
        """The package's files (path to bytes), after the manifest and every file are verified against their digests.  Raises ``SkillStoreRefused`` for a package that is missing or damaged."""
        manifest = self._object(digest, MAX_MANIFEST_BYTES)
        try:
            document = json.loads(manifest)
            files = document["files"]
            if (not isinstance(document, dict) or set(document) != {"schema", "files"} or isinstance(document["schema"], bool) or document["schema"] != MANIFEST_SCHEMA
                    or not isinstance(files, dict) or not 1 <= len(files) <= MAX_FILES or REQUIRED_FILE not in files):
                raise ValueError("shape")
            for path, file_digest in files.items():
                check_path(path)
                if not isinstance(file_digest, str) or not DIGEST.fullmatch(file_digest):
                    raise ValueError("digest")
            if self._manifest_bytes(files) != manifest:
                raise ValueError("not canonical")
        except (ValueError, KeyError, TypeError, RecursionError, SkillStoreRefused):
            raise SkillDamaged(f"The stored skill manifest {digest[:12]} is not a skill package manifest, so it was not used. Add the package again.") from None
        out: dict[str, bytes] = {}
        total = 0
        for path, file_digest in files.items():
            out[path] = self._object(file_digest, MAX_FILE_BYTES)
            total += len(out[path])
        if total > MAX_PACKAGE_BYTES:
            raise SkillDamaged(f"The stored skill package {digest[:12]} is larger than a package may be, so it was not used. Add the package again.")
        return out

    def has(self, digest: str) -> bool:
        """True only when the package is stored and every one of its digests checks out.  A missing or damaged package is False; a skill directory that is not private raises ``SkillStoreRefused``."""
        try:
            self.read_package(digest)
        except (SkillNotFound, SkillDamaged):
            return False
        return True
