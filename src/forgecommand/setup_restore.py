"""``setup restore {controller,repositories}`` (FC-NOFILE NF3d2a): put back a verified saved copy of config/controller.json or config/repositories.json that is damaged.

Every guided writer of those two files keeps the file as it was in a record folder under the runtime directory (``setting-change``, ``endpoint-add``,
``endpoint-telemetry``, ``endpoint-upgrade``, ``endpoint-remove``, ``model-change`` for controller.json; ``repo-add`` for repositories.json).  A copy counts as verified only when its bytes hash to the digest the
folder's own record states (``record.json`` ``before_sha256``, or the ``backup_written`` entry of the model-change journal); anything else is ignored.

The plan lists the verified copies newest first and picks the newest one that loads (or the one named with ``--backup``).  It runs before ``Settings.from_root`` (the
NF3d1 ``repair`` pattern) because the file it repairs does not load.  A confirmed restore keeps the damaged file in a new ``config-restore`` record folder, makes one
atomic replace, checks that the result loads, and puts the damaged file back if it does not.  This is not ``setup rollback`` (which undoes setup artifacts).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import model_change as mc
from . import repo_register as rr
from . import setup_endpoint as se
from .config import DEFAULT_RUNTIME_DIR, Settings, _contained_path
from .errors import ConductorError, ConfigurationError
from .file_names import create_person_path
from .repositories import RepositoryRegistry

CODE = "SETUP_RESTORE"
RECORD_DIRECTORY = "config-restore"
MAX_COPY_BYTES = 8 * 1024 * 1024
ACTIONS = {"setting-change": "a setting change", "endpoint-add": "adding a model server", "endpoint-telemetry": "setting an endpoint's telemetry source", "endpoint-upgrade": "upgrading a model server entry", "endpoint-remove": "retiring a model server", "model-change": "a model change", "repo-add": "adding a repository"}
FULL_RESTORE_NEXT = "If you have a verified full backup, restore it into a fresh root with: forgecommand restore."


@dataclass(frozen=True)
class Kind:
    word: str
    file: str
    folders: tuple[str, ...]
    copy_name: str


KINDS = {
    "controller": Kind("controller", "controller.json", ("setting-change", "endpoint-add", "endpoint-telemetry", "endpoint-upgrade", "endpoint-remove", "model-change"), "controller.json.before"),
    "repositories": Kind("repositories", "repositories.json", ("repo-add",), "repositories.json.before"),
}


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(f"{CODE}_{code}", what + " Nothing was changed.", why, nxt)


# ------------------------------------------------------------------------------------------------ the loads-check for each file
def controller_loads(root: Path, data: bytes) -> str | None:
    """None when ``data`` is a controller.json that loads for ``root``; otherwise the plain reason."""
    try:
        Settings.from_body(root, json.loads(data.decode("utf-8")))
    except (ConfigurationError, ValueError) as exc:
        return str(exc)[:300]
    return None


def repositories_loads(data: bytes) -> str | None:
    """None when ``data`` passes the form checks ``repo add`` applies and the registry reader accepts it."""
    try:
        body = json.loads(data.decode("utf-8"))
        rr.check_registry_form(Path("repositories.json"), body)
        with tempfile.TemporaryDirectory(prefix="fc-restore-") as scratch:
            probe = Path(scratch) / "repositories.json"
            probe.write_bytes(data)
            RepositoryRegistry(probe)
    except (ConductorError, ValueError, OSError) as exc:
        return str(exc)[:300]
    return None


def _loads(kind: Kind, root: Path, data: bytes) -> str | None:
    return controller_loads(root, data) if kind.word == "controller" else repositories_loads(data)


# ------------------------------------------------------------------------------------------------ finding verified copies
def _read_small(path: Path) -> bytes | None:
    """Bytes of a regular file (never a link), or None."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode) or status.st_size > MAX_COPY_BYTES:
            return None
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            return handle.read(MAX_COPY_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(descriptor)


def _moment(text: Any) -> datetime | None:
    try:
        value = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _stated(folder: str, directory: Path) -> tuple[str | None, datetime | None, str]:
    """The digest the folder's own record states for its saved copy, when it was saved, and what it preceded; (None, ...) when no record states one."""
    if folder == "model-change":
        raw = _read_small(directory / "journal.jsonl")
        if raw is None:
            return None, None, ACTIONS[folder]
        for line in raw.decode("utf-8", "replace").split("\n"):
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict) and entry.get("step") == "backup_written" and isinstance(entry.get("data"), dict):
                sha = entry["data"].get("sha256")
                return (sha if isinstance(sha, str) else None), _moment(entry.get("at")), ACTIONS[folder]
        return None, None, ACTIONS[folder]
    raw = _read_small(directory / "record.json")
    try:
        record = json.loads((raw or b"").decode("utf-8"))
    except ValueError:
        return None, None, ACTIONS[folder]
    if not isinstance(record, dict):
        return None, None, ACTIONS[folder]
    sha = record.get("before_sha256")
    return (sha if isinstance(sha, str) else None), _moment(record.get("at")), ACTIONS[folder]


def verified_copies(runtime: Path, kind: Kind) -> list[dict[str, Any]]:
    """The verified saved copies of ``kind``'s file, newest first.  Unverified, missing, linked or oversized copies are not listed."""
    found: list[dict[str, Any]] = []
    for folder in kind.folders:
        parent = Path(runtime) / folder
        try:
            names = sorted(os.listdir(parent))
        except OSError:
            continue
        for name in names:
            directory = parent / name
            try:
                if not stat.S_ISDIR(directory.lstat().st_mode):
                    continue
            except OSError:
                continue
            data = _read_small(directory / kind.copy_name)
            if data is None:
                continue
            stated, at, action = _stated(folder, directory)
            if stated is None or se._sha(data) != stated:
                continue
            found.append({"name": f"{folder}/{name}", "folder": folder, "time": at.isoformat(timespec="seconds") if at else None, "preceded": action,
                          "sha256": stated, "bytes": len(data), "_path": directory / kind.copy_name, "_data": data, "_at": at})
    found.sort(key=lambda item: (item["_at"] or datetime.min.replace(tzinfo=UTC), item["name"]), reverse=True)
    return found


# ------------------------------------------------------------------------------------------------ planning
def _runtime_dir(root: Path) -> Path:
    """The runtime directory, found without needing controller.json to load (the NF3d1 pattern): its own setting when the file parses, else the default."""
    path = root / "config" / "controller.json"
    with contextlib.suppress(ConductorError, OSError, ValueError):
        body = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(body, dict):
            return Path(_contained_path(root, body, "runtime_dir", DEFAULT_RUNTIME_DIR))
    return root / DEFAULT_RUNTIME_DIR


def _current(kind: Kind, root: Path) -> tuple[Path, bytes | None, os.stat_result | None]:
    path = root / "config" / kind.file
    try:
        status = path.lstat()
    except FileNotFoundError:
        return path, None, None
    except OSError as exc:
        raise _no("UNREADABLE", f"{path} could not be read.", f"{exc.strerror or type(exc).__name__}.", "check --root and the file's permissions.") from exc
    if not stat.S_ISREG(status.st_mode):
        raise _no("NOT_REGULAR", f"{path} is not a regular file (it is a link or something else).", "Replacing it atomically would break the link and leave the file it points to unchanged.",
                  "replace the link with the file it points to, then run this again.")
    try:
        return path, path.read_bytes(), status
    except OSError as exc:
        raise _no("UNREADABLE", f"{path} could not be read.", f"{exc.strerror or type(exc).__name__}.", "check --root and the file's permissions.") from exc


def build(root: Path, kind: Kind, *, backup: str | None) -> dict[str, Any]:
    """The plan.  Pure reads.  ``status`` is NO_CHANGE (the file loads), NO_BACKUP (nothing usable to put back) or PLAN."""
    root = Path(root).expanduser().resolve()
    path, current, status = _current(kind, root)
    runtime = _runtime_dir(root)
    if kind.word == "repositories":
        try:
            runtime = Settings.from_root(root).runtime_dir
        except ConductorError as exc:
            raise _no("CONTROLLER_FIRST", "config/controller.json does not load, so the repository registry cannot be restored yet.", f"The registry's place and the controller's lock come from it. Reason: {str(exc)[:240]}",
                      "run: forgecommand setup restore controller first, then run this again.") from None
    current_loads = None if current is None else _loads(kind, root, current)
    if current is not None and current_loads is None:
        return {"status": "NO_CHANGE", "file": str(path), "current_sha256": se._sha(current)}
    if current is None and kind.word == "repositories":
        return {"status": "NO_CHANGE", "file": str(path), "current_sha256": "absent"}      # a missing registry is an empty registry to every reader
    copies = verified_copies(runtime, kind)
    for item in copies:
        reason = _loads(kind, root, item["_data"])
        item["loads"] = reason is None
        item["problem"] = reason
    chosen = None
    if backup is not None:
        chosen = next((item for item in copies if backup in (item["name"], item["name"].split("/", 1)[1])), None)
        if chosen is None:
            listed = ", ".join(item["name"] for item in copies) or "none"
            raise _no("BACKUP_UNKNOWN", f"{backup!r} is not one of the verified saved copies of {kind.file}.", f"Only a copy whose content matches the digest its own record states is used. Verified copies: {listed}.",
                      "run the command without --backup to see them, then name one.")
        if not chosen["loads"]:
            raise _no("BACKUP_NOT_LOADING", f"The saved copy {chosen['name']} is not a {kind.file} that loads.", f"Putting it back would leave the file unusable. Reason: {chosen['problem']}", "choose another copy from the list, or leave out --backup to use the newest that loads.")
    else:
        chosen = next((item for item in copies if item["loads"]), None)
    shown = [{key: value for key, value in item.items() if not key.startswith("_")} for item in copies]
    base = {"file": str(path), "file_state": "missing" if current is None else "damaged", "damage": current_loads, "copies": shown, "current_sha256": se._sha(current) if current is not None else "absent"}
    if chosen is None:
        why = "No saved copy of it was found." if not copies else "None of the saved copies loads."
        return {"status": "NO_BACKUP", **base, "why": why}
    digest = se._sha(se._canonical({"action": f"restore {kind.word}", "current_sha256": base["current_sha256"], "backup": chosen["name"], "backup_sha256": chosen["sha256"]}))
    return {"status": "PLAN", **base, "chosen": {key: value for key, value in chosen.items() if not key.startswith("_")}, "digest": digest,
            "note": f"The copy is {kind.file} as it was before {chosen['preceded']}{' at ' + chosen['time'] if chosen['time'] else ''}. Changes made after that are not in it.",
            "_current": current, "_status": status, "_path": path, "_chosen": chosen, "_runtime": runtime}


def public(plan: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in plan.items() if not key.startswith("_")}


# ------------------------------------------------------------------------------------------------ applying
def _replace_registry(path: Path, data: bytes, like: os.stat_result) -> None:
    rr._write(path, data, stat.S_IMODE(like.st_mode))


def apply(root: Path, kind: Kind, plan: dict[str, Any], *, actor: str, reason: str | None, now: datetime | None = None) -> dict[str, Any]:
    """The damaged file is kept first, then one atomic replace, then a load check; the damaged file is put back if the check fails."""
    path, current, status = plan["_path"], plan["_current"], plan["_status"]
    chosen = plan["_chosen"]
    replace = mc.replace_config if kind.word == "controller" else _replace_registry
    moment = now or datetime.now(UTC)
    mc.make_private_directory(Path(plan["_runtime"]) / RECORD_DIRECTORY)
    directory = create_person_path(Path(plan["_runtime"]) / RECORD_DIRECTORY, RECORD_DIRECTORY, moment.astimezone(), folder=True)
    damaged = None
    if current is not None:
        damaged = directory / f"{kind.file}.damaged"
        mc.write_new_file(damaged, current)
        if se._sha(damaged.read_bytes()) != se._sha(current):
            raise _no("KEEP", f"The damaged {kind.file} could not be kept, so it was not replaced.", "A file is never replaced without keeping what was there.", f"inspect {directory}.")
    text = (json.dumps({"action": f"setup restore {kind.word}", "at": moment.isoformat(timespec="seconds"), "actor": actor, "plan_digest": plan["digest"], "inputs": {"backup": chosen["name"], "reason": reason},
                        "damaged_sha256": plan["current_sha256"], "restored_sha256": chosen["sha256"], "restored_from": str(chosen["_path"]), "damaged_copy": str(damaged) if damaged else None},
                       indent=2, sort_keys=True) + "\n").encode("utf-8")
    mc.write_new_file(directory / "record.json", text)
    if (directory / "record.json").read_bytes() != text:
        raise _no("RECORD", "The record of this restore could not be verified, so nothing was replaced.", "Every change is recorded before it is made.", f"inspect {directory}.")
    like = status if status is not None else chosen["_path"].stat()
    # The file is checked once more, right before the replace, so a change since the plan is refused rather than overwritten unseen.
    try:
        now_bytes: bytes | None = path.read_bytes() if path.exists() or path.is_symlink() else None
    except OSError:
        now_bytes = b"unreadable"
    if now_bytes != current:
        raise _no("CHANGED", f"config/{kind.file} changed while this was being applied.", "The plan is bound to the file as it was.", "make a new plan with the same command without --confirm.")
    replace(path, chosen["_data"], like)
    try:
        problem = _loads(kind, Path(root), path.read_bytes())
        if problem is None and kind.word == "controller":
            Settings.from_root(Path(root))
        if problem is not None:
            raise ConfigurationError(problem)
    except ConductorError as exc:
        if current is not None:
            replace(path, current, like)
        else:
            with contextlib.suppress(OSError):
                path.unlink()
        raise _no("WRITE_CHECK", f"The restored {kind.file} did not load, so the previous file was put back.", str(exc)[:300], f"the record is {directory}; choose another copy with --backup.") from None
    return {"restored_from": chosen["name"], "damaged_copy": str(damaged) if damaged else None, "record": str(directory / "record.json")}


# ------------------------------------------------------------------------------------------------ command line
def add_parser(setup_sub: Any) -> None:
    parser = setup_sub.add_parser("restore", help="restore a damaged controller.json or repositories.json from a verified saved copy (this is not `setup rollback`, which undoes setup artifacts)",
                                  description="`setup restore controller|repositories` lists the verified saved copies, newest first, and shows the one it would put back; it writes nothing until you run it again with --confirm DIGEST. "
                                              "A copy is the file as it was before one guided change, so later changes are not in it; it is used only when its content matches the digest its own record states. "
                                              "The damaged file is kept beside the record. This is not `setup rollback` (which undoes setup artifacts) and not `forgecommand restore` (a full backup into a fresh root).")
    parser.add_argument("what", choices=sorted(KINDS), help="the file to restore: controller (config/controller.json) or repositories (config/repositories.json)")
    parser.add_argument("--backup", metavar="NAME", help="put back this listed copy instead of the newest one that loads")
    parser.add_argument("--reason", help="why, recorded beside the damaged file")
    parser.add_argument("--plan", action="store_true", help="show the copy that would be put back and the digest that confirms it, then stop (the default)")
    parser.add_argument("--confirm", metavar="DIGEST", help="put back the copy the plan showed; refused if the file or the chosen copy differs from the plan")


def run(args: argparse.Namespace) -> int:
    from . import cli
    try:
        kind = KINDS[args.what]
        root = Path(cli._root(args.root)).expanduser().resolve()
        confirm = args.confirm.strip().lower() if args.confirm else None
        if confirm is not None and not se.DIGEST.fullmatch(confirm):
            raise _no("DIGEST", "--confirm needs the 64-character digest that the plan printed.", "It binds the change to what you read.", "run the same command without --confirm and copy the digest.")
        command = f"forgecommand --root {root} setup restore {kind.word}"
        if confirm is not None and kind.word == "repositories":
            settings = Settings.from_root(root)
            with rr._hold_controller_lock(settings, "setup restore repositories"):
                return _finish(cli, kind, root, build(root, kind, backup=args.backup), confirm, args, command)
        return _finish(cli, kind, root, build(root, kind, backup=args.backup), confirm, args, command)
    except mc.ModelChangeRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


def _finish(cli: Any, kind: Kind, root: Path, plan: dict[str, Any], confirm: str | None, args: argparse.Namespace, command: str) -> int:
    if plan["status"] == "NO_CHANGE":
        cli.emit({"status": "NO_CHANGE", "file": plan["file"], "next": [f"{kind.file} already loads (or, for the registry, is absent, which reads as empty); nothing was written."]})
        return cli.EXIT_OK
    if plan["status"] == "NO_BACKUP":
        cli.emit({**public(plan), "next": [f"Nothing was changed. {plan['why']} {FULL_RESTORE_NEXT}"]})
        return cli.EXIT_REFUSED
    if confirm is None:
        flag = f" --backup {args.backup}" if args.backup else ""
        cli.emit({**public(plan), "next": [f"Nothing was changed. To put this copy back run: {command}{flag} --confirm {plan['digest']}", plan["note"]]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not this restore's digest.", "The file or the chosen copy is not what the plan described, or this is a different command.", "make a new plan (the same command without --confirm) and read it again.")
    from .intents import recorded_local_actor
    done = apply(root, kind, plan, actor=recorded_local_actor(Path(plan["_runtime"]) / "state"), reason=args.reason)      # the database folder in the runtime folder being restored
    cli.emit({"status": "RESTORED", "file": plan["file"], **done, "note": plan["note"],
              "next": ["Restart the controller so it starts with the restored file." if kind.word == "controller" else "The controller reads the registry once when it starts: start it, or restart it, to use the restored registry.",
                       f"The damaged file is kept at {done['damaged_copy']}." if done["damaged_copy"] else "There was no file to keep."]})
    return cli.EXIT_OK
