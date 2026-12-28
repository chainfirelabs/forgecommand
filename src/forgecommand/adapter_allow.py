"""``forgecommand adapter allow`` (POSTM2-P12-07): put one implementation on the adapter allowlist without a hand edit and without a hand-computed digest.

* The command finds the module's file the way the loader does (a shipped name inside the shipped package, anything else on the import path), reads its bytes and hashes them.  The
  module is NEVER imported or run, while planning or while applying: the person reviews the file at the path the plan shows, and the digest the plan pins is that file's.
* A module outside the shipped package is written with its SHA-256 pin.  A shipped module is written with ``module_sha256`` null (the loader verifies the shipped file itself).
* ``protocol`` and ``operations`` come from the profile type's contract, the new document is checked with ``parse_allowlist`` before the plan is shown, and an id that is already listed
  is refused unless ``--replace`` is given (the plan then shows old and new for every field that changes, notably the pin).  A change that changes nothing is refused.
* ``--plan`` writes nothing.  ``--confirm DIGEST`` writes ``config/adapters.json`` (a verified backup and a record first, one atomic replace, the file read back with the loader's own
  reader) and is refused as CHANGED if the allowlist or the module file is not what the plan described.  The schema and the loader's checks are not changed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import model_change as mc
from .adapter_allowlist import (
    ALLOWLIST_RELATIVE_PATH, ALLOWLIST_SCHEMA_VERSION, locate_module_file, parse_allowlist, profile_contract, read_allowlist, read_allowlist_bytes,
)
from .config import Settings
from .errors import ConductorError, ConfigurationError
from .file_names import create_person_path

CODE = "ADAPTER_ALLOW"
RECORD_DIRECTORY = "adapter-allow"
PROFILE_TYPES = ("assistant", "runtime", "machine")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_ACTOR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(f"{CODE}_{code}", what + " Nothing was changed.", why, nxt)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _render(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def allowlist_path(settings: Settings) -> Path:
    return Path(settings.root) / ALLOWLIST_RELATIVE_PATH


def _read_document(path: Path) -> tuple[bytes | None, dict[str, Any]]:
    """The allowlist as it is now: its bytes (``None`` when there is no file yet) and the document.  A damaged file is refused, never repaired or replaced."""
    try:
        data = read_allowlist_bytes(path)
    except ConfigurationError as exc:
        raise _no("UNREADABLE", f"The adapter allowlist {path} cannot be read safely.", str(exc)[:300], "make it a regular file (not a link) of a normal size, then run this again.") from None
    if data is None:
        return None, {"schema_version": ALLOWLIST_SCHEMA_VERSION, "implementations": []}
    try:
        document = json.loads(data.decode("utf-8"))
        parse_allowlist(document)
    except (UnicodeDecodeError, ValueError, ConfigurationError) as exc:
        raise _no("UNREADABLE", f"The adapter allowlist {path} is not a valid allowlist ({type(exc).__name__}).", f"A damaged list is never made worse. {str(exc)[:240]}",
                  "restore it from a backup (forgecommand backup), then run this again.") from None
    return data, document


def entry_object(*, implementation_id: str, module: str, attribute: str, profile_type: str, adapter_kind: str, module_sha256: str | None, local: bool) -> dict[str, Any]:
    protocol, operations = profile_contract(profile_type)
    return {"implementation_id": implementation_id, "module": module, "attribute": attribute, "module_sha256": module_sha256, "profile_type": profile_type,
            "adapter_kind": adapter_kind, "protocol": protocol, "operations": list(operations), **({"local": True} if local else {})}


def _module_file(module: str) -> Any:
    try:
        return locate_module_file(module)
    except ConfigurationError as exc:
        raise _no("MODULE", f"The module {module!r} cannot be allowed.", str(exc)[:400], "check the module name and that its directory is on PYTHONPATH; the module file must exist exactly once.") from None


def build(settings: Settings, *, implementation_id: str, module: str, attribute: str, profile_type: str, adapter_kind: str, local: bool = False, replace: bool = False,
          reason: str | None = None) -> dict[str, Any]:
    """The plan: reads only (the allowlist and the module file's bytes; the module is never run).  Refuses, with what/why/next, when the entry is not safe or not a change."""
    if profile_type not in PROFILE_TYPES:
        raise _no("TYPE", f"{str(profile_type)[:60]!r} is not an adapter type.", "The type decides which protocol and operations the entry must carry.", "use --type assistant, runtime or machine.")
    path = allowlist_path(settings)
    before, document = _read_document(path)
    found = _module_file(module)
    pin = None if found.shipped else found.digest
    new = entry_object(implementation_id=implementation_id, module=module, attribute=attribute, profile_type=profile_type, adapter_kind=adapter_kind, module_sha256=pin, local=bool(local))
    items = list(document["implementations"])
    index = next((i for i, item in enumerate(items) if item.get("implementation_id") == implementation_id), None)
    old = None if index is None else items[index]
    if old is not None and old == new:
        raise _no("UNCHANGED", f"{implementation_id!r} is already on the allowlist exactly like this.", "Nothing needs to change.",
                  "nothing to do; to change the entry give a different --module, --attribute, --type, --kind or --local, or review the module file again if you expect a different pin.")
    if old is not None and not replace:
        raise _no("EXISTS", f"{implementation_id!r} is already on the allowlist with different settings.", "Replacing an entry changes what code the controller may run, so it needs to be asked for.",
                  "add --replace to see the old and new entry side by side, or choose another --id.")
    if old is None:
        items.append(new)
        changes: dict[str, Any] = {"entry": {"before": None, "after": new}}
    else:
        items[index] = new
        changes = {name: {"before": old.get(name), "after": new.get(name)} for name in dict.fromkeys([*old, *new]) if old.get(name) != new.get(name)}
    candidate = {"schema_version": ALLOWLIST_SCHEMA_VERSION, "implementations": items}
    try:
        parse_allowlist(candidate)
    except ConfigurationError as exc:
        raise _no("INVALID", "The allowlist this would write is not valid.", str(exc)[:400], "check the id, module, attribute and kind (plain names), and that the list has fewer than 64 entries.") from None
    after = _render(candidate)
    checked = ["the allowlist file is a valid allowlist now and the new one is valid too (checked with the loader's own validation)",
               "the module file was found exactly once, the way the loader finds it" + ("; it is inside the shipped package, so no pin is written (the loader verifies the shipped file)" if found.shipped
                                                                                         else ", read and hashed; its SHA-256 will be the pin"),
               "protocol and operations are those the adapter type requires",
               "an id that is already listed is only replaced when --replace is given" if old is not None else "the id is not on the allowlist yet"]
    inputs = {"implementation_id": implementation_id, "module": module, "attribute": attribute, "profile_type": profile_type, "adapter_kind": adapter_kind, "local": bool(local),
              "replace": bool(replace), "reason": reason, "module_path": str(found.path), "module_file_sha256": found.digest, "checked": checked}
    digest = _sha(_canonical({"action": "adapter allow", "before_sha256": None if before is None else _sha(before), "after_sha256": _sha(after), "inputs": inputs}))
    return {"entry": new, "replaces": old, "changes": changes, "module_path": str(found.path), "module_sha256": found.digest, "pinned": not found.shipped, "checked": checked,
            "allowlist_path": str(path), "before_sha256": None if before is None else _sha(before), "after_sha256": _sha(after), "inputs": inputs, "digest": digest,
            "_after": after, "_before": before, "_document": candidate}


def _write_new_allowlist(path: Path, data: bytes) -> None:
    """A new allowlist is owner-only (0600), written like every replacement: a temporary file beside it, fsync, rename, fsync the folder."""
    path.parent.mkdir(parents=True, exist_ok=True)
    like = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, os.getuid(), os.getgid(), 0, 0, 0, 0))
    mc.replace_config(path, data, like)


def apply(settings: Settings, plan: dict[str, Any], *, actor: str, now: datetime | None = None) -> dict[str, Any]:
    """Refuse when the allowlist or the module file is not what the plan described; back up first, replace atomically, read it back, and put the backup back if it does not hold."""
    path = allowlist_path(settings)
    current, _document = _read_document(path)
    current_sha = None if current is None else _sha(current)
    if current_sha != plan["before_sha256"]:
        raise _no("CHANGED", "config/adapters.json changed after this was planned.", "The plan is bound to the allowlist as it was, and the pin you reviewed belongs to it.", "make a new plan with --plan and read it again.")
    again = _module_file(plan["inputs"]["module"])
    if str(again.path) != plan["module_path"] or again.digest != plan["module_sha256"]:
        raise _no("CHANGED", f"The module file {plan['module_path']} changed after this was planned (or now resolves to {again.path}).",
                  "The pin you reviewed is the digest of the file as it was; writing it now would pin code you did not review.", "review the file again and make a new plan with --plan.")
    status = path.stat() if current is not None else None
    moment = now or datetime.now(UTC)
    mc.make_private_directory(Path(settings.runtime_dir) / RECORD_DIRECTORY)
    directory = create_person_path(Path(settings.runtime_dir) / RECORD_DIRECTORY, RECORD_DIRECTORY, moment.astimezone(), folder=True)
    backup: Path | None = None
    if current is not None:
        backup = directory / "adapters.json.before"
        mc.write_new_file(backup, current)
        if _sha(backup.read_bytes()) != plan["before_sha256"]:
            raise _no("BACKUP", "The backup of config/adapters.json could not be verified.", "A change is never made without a verified backup.", f"inspect {directory}.")
    record = {"action": "adapter allow", "at": moment.isoformat(timespec="seconds"), "actor": actor, "plan_digest": plan["digest"], "inputs": plan["inputs"], "entry": plan["entry"],
              "before_sha256": plan["before_sha256"], "after_sha256": plan["after_sha256"], "backup": None if backup is None else str(backup)}
    mc.write_new_file(directory / "record.json", (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    try:
        if status is None:
            _write_new_allowlist(path, plan["_after"])
        else:
            mc.replace_config(path, plan["_after"], status)
        _check_written(path, plan)
    except (ConductorError, OSError, ValueError) as exc:
        _put_back(path, current, status)
        raise _no("WRITE_CHECK", "The written allowlist did not read back as planned, so the previous file was put back." if current is not None
                  else "The written allowlist did not read back as planned, so the new file was removed.", str(exc)[:300],
                  f"the record is {directory / 'record.json'}" + (f" and the backup is {backup}." if backup is not None else ".")) from None
    return {"backup": None if backup is None else str(backup), "record": str(directory / "record.json")}


def _check_written(path: Path, plan: dict[str, Any]) -> None:
    """The file is read back with the loader's own reader and must hold exactly the planned list, the new entry among it (the module is not run)."""
    written = read_allowlist(path)
    expected = parse_allowlist(plan["_document"])
    if written != expected:
        raise ConfigurationError("the allowlist read back is not the list that was planned")
    entry = plan["entry"]
    if not any(item.implementation_id == entry["implementation_id"] and item.to_object() == entry for item in written):
        raise ConfigurationError(f"the entry {entry['implementation_id']} is not in the allowlist read back")


def _put_back(path: Path, current: bytes | None, status: os.stat_result | None) -> None:
    try:
        if current is None:
            path.unlink(missing_ok=True)
        elif status is not None:
            mc.replace_config(path, current, status)
    except OSError:
        pass


def _next_steps(plan: dict[str, Any]) -> list[str]:
    entry = plan["entry"]
    return ["No restart is needed. The controller reads config/adapters.json again each time it needs an adapter, and it checks the module file against the pin before it runs any of it.",
             ("Register a profile for it with: forgecommand adapter register PROFILE.json --type " + f"{entry['profile_type']} --actor NAME --reason TEXT, then probe, conformance and enable (see the adapters guide)."
              if entry["profile_type"] != "machine" else
              "A machine adapter needs no profile: check it with forgecommand machine readiness --machine-id MACHINE_ID.")]


def add_parser(adapter_sub: Any) -> None:
    allow = adapter_sub.add_parser("allow", help="put one adapter implementation on the allowlist (plan, then confirm); ForgeCommand computes the module's SHA-256 and runs nothing from it",
                                   description="Writes one entry of config/adapters.json. The module file is located the way the loader locates it, read and hashed, never imported or run; "
                                               "review the file the plan names before you confirm. A module outside the shipped package is pinned by its SHA-256; a shipped module needs no pin. "
                                               "An id that is already listed is replaced only with --replace.")
    allow.add_argument("--id", dest="implementation_id", required=True, metavar="ID", help="the implementation id (a stable name)")
    allow.add_argument("--module", required=True, metavar="DOTTED.NAME", help="the Python module that holds the implementation")
    allow.add_argument("--attribute", required=True, metavar="NAME", help="the name inside the module that is the implementation")
    allow.add_argument("--type", dest="allow_type", required=True, choices=list(PROFILE_TYPES), help="the kind of adapter, which fixes its protocol and operations")
    allow.add_argument("--kind", dest="adapter_kind", required=True, metavar="KIND", help="the adapter kind the implementation provides")
    allow.add_argument("--local", action="store_true", help="state that this route runs only on hardware you control, with no cloud connection (never inferred)")
    allow.add_argument("--replace", action="store_true", help="replace the entry with this id if it is already listed (the plan shows old and new)")
    allow.add_argument("--reason", help="why, recorded beside the backup")
    allow.add_argument("--actor", help="who confirms (needed with --confirm)")
    choice = allow.add_mutually_exclusive_group(required=True)
    choice.add_argument("--plan", action="store_true", help="show the entry, the module file and its SHA-256, and the digest that confirms it, then stop; nothing changes and nothing is run")
    choice.add_argument("--confirm", metavar="DIGEST", help="write the entry the plan showed; refused if the allowlist or the module file differs from the plan")


def run(args: argparse.Namespace) -> int:
    from . import cli
    try:
        settings = Settings.from_root(cli._root(args.root))  # noqa: SLF001 - the cli module's shared root and refusal helpers, used by every command module
        confirm = args.confirm.strip().lower() if args.confirm else None
        if confirm is not None and not _DIGEST.fullmatch(confirm):
            raise _no("DIGEST", "--confirm needs the 64-character digest that --plan printed.", "It binds the change to what you read.", "run the same command with --plan and copy the digest.")
        plan = build(settings, implementation_id=args.implementation_id, module=args.module, attribute=args.attribute, profile_type=args.allow_type, adapter_kind=args.adapter_kind,
                     local=args.local, replace=args.replace, reason=args.reason)
        base = {"entry": plan["entry"], "replaces": plan["replaces"], "changes": plan["changes"], "module_file": plan["module_path"], "module_sha256": plan["module_sha256"],
                "pinned": plan["pinned"], "checked": plan["checked"], "allowlist": plan["allowlist_path"], "before_sha256": plan["before_sha256"], "after_sha256": plan["after_sha256"],
                "nothing_was_run": f"Nothing from this module was run; review the file at {plan['module_path']} before you confirm."}
        if confirm is None:
            command = (f"forgecommand --root {cli._root(args.root)} adapter allow --id {shlex.quote(args.implementation_id)} --module {shlex.quote(args.module)} --attribute {shlex.quote(args.attribute)} "  # noqa: SLF001 - the cli module's shared root and refusal helpers, used by every command module
                       f"--type {args.allow_type} --kind {shlex.quote(args.adapter_kind)}" + (" --local" if args.local else "") + (" --replace" if args.replace else "")
                       + (f" --reason {shlex.quote(args.reason)}" if args.reason else "") + f" --actor {oc_actor()}")
            cli.emit({"status": "PLAN", **base, "digest": plan["digest"],
                      "next": [f"Nothing was changed and nothing was run. Review the file at {plan['module_path']}; if you trust it, run: {command} --confirm {plan['digest']}", *_next_steps(plan)]})
            return cli.EXIT_CONFIRMATION_REQUIRED
        if confirm != plan["digest"]:
            raise _no("CHANGED", "That digest is not this change's digest.", "The allowlist, the module file or an input is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
        actor = (args.actor or "").strip()
        if not _ACTOR.fullmatch(actor):
            raise _no("ACTOR", "Confirming needs --actor NAME.", "The record of who allowed the module is kept beside the backup.", f"add --actor {oc_actor()} (a short name) and run the same command again.")
        done = apply(settings, plan, actor=actor)
        cli.emit({"status": "ALLOWED", **base, **done, "next": _next_steps(plan)})
        return cli.EXIT_OK
    except mc.ModelChangeRefusal as exc:
        return cli._refuse(exc.code, exc)  # noqa: SLF001 - the cli module's shared root and refusal helpers, used by every command module
    except ConductorError as exc:
        return cli._refuse(f"{CODE}_FAILURE", str(exc))  # noqa: SLF001 - the cli module's shared root and refusal helpers, used by every command module


def oc_actor() -> str:
    from . import operator_commands as oc
    return oc.suggested_actor()
