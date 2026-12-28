"""FC-44i2: ``forgecommand-worker reset`` undoes what ``forgecommand-worker setup`` wrote for a model host: its systemd *user* unit and its progress record.

Two steps, like the controller's ``setup reset``.  ``--plan`` reads the progress record and the unit file (it changes nothing and runs no command) and prints every path with KEEP or REMOVE and the
reason, plus a digest of that plan.  ``--confirm DIGEST`` builds the plan again and refuses unless the digest is the same, so what runs is what was read.  It never asks a question.

What reset does: with a recorded unit it stops and disables the user unit (separate commands, separate results), removes the unit file only if its content is still exactly what setup wrote, and
reloads the user manager.  The progress record goes last, and only after all of that finished cleanly; a partial finish says RESET_PARTIAL and keeps the record so a second run can finish the job.
What reset never does: run sudo, delete the worker's folder, touch the system unit ``forgecommand-worker.service``, ``/etc/forgecommand-worker`` outside ``machines/<id>/``, or any other
``forgecommand-worker-*`` unit.  The two removals that need more care are printed for the person to run (never run here).  This module imports nothing from ``forgecommand`` outside the worker package.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .services import ServicesError, machine_services_path
from .setup import PROGRESS_NAME, clear_progress, read_progress
from .user_unit import ACTIVE_TRIES, ACTIVE_WAIT_SECONDS, UnitTarget, unit_folder, unit_name

MOUNTINFO_PATH = "/proc/self/mountinfo"
MAX_UNIT_BYTES = 65536
SYSTEM_FOLDER = "/etc/forgecommand-worker"
KEEP, REMOVE = "KEEP", "REMOVE"
DONE, PARTIAL, REFUSED = "RESET_DONE", "RESET_PARTIAL", "RESET_REFUSED"
_STILL_RUNNING = ("active", "activating", "reloading", "deactivating")
_NOT_RUNNING = ("inactive", "failed")
_ABSENT = ("not loaded", "does not exist", "no such file", "not found")      # what systemctl says about a unit that is not there to stop or disable


def _mounts() -> list[str] | None:
    """Every mount point on this machine from the kernel's mount table (this sees bind mounts a device comparison misses), or None when the table cannot be read."""
    try:
        with open(MOUNTINFO_PATH, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return None
    points: list[str] = []
    for line in lines:
        fields = line.split(" ")
        if len(fields) < 5:
            return None
        points.append(os.path.normpath(re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), fields[4])))
    return points


@dataclass(frozen=True)
class ResetTarget:
    """What reset acts on.  The defaults are the real account; tests inject a home, a runner, a mount table and a clock (through ``unit``) so no real systemctl or sudo ever runs."""
    unit: UnitTarget = field(default_factory=UnitTarget)
    mounts: Callable[[], list[str] | None] = _mounts
    lexists: Callable[[str], bool] = os.path.lexists


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _digest_of(plan: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(plan)).hexdigest()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _covers(outer: Path, inner: Path) -> bool:
    return inner == outer or outer in inner.parents


# ---- the unit file
def _unit_state(folder: Path, name: str, sha256: str) -> tuple[str, str]:
    """('match' | 'changed' | 'missing' | 'unsafe', plain detail) for the unit file ``name`` in ``folder``; a link is never followed."""
    path = folder / name
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "missing", "it is not there (already removed)"
    except OSError as exc:
        return "unsafe", f"it cannot be read ({exc.strerror or exc})"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return "unsafe", "it is a link or not a plain file, which reset never follows or removes"
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        return "unsafe", f"it cannot be opened ({exc.strerror or exc})"
    try:
        data = os.read(descriptor, MAX_UNIT_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(data) > MAX_UNIT_BYTES or _sha(data) != sha256:
        return "changed", "its content is no longer what setup wrote (you may have edited it on purpose)"
    return "match", "its content is exactly what setup wrote"


class _Changed(Exception):
    pass


def _remove_unit_file(folder: Path, name: str, sha256: str) -> None:
    """Remove ``name`` from ``folder`` only if it is still a plain file with the recorded digest, checked on the open file and again by identity just before the unlink."""
    try:
        parent = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        raise _Changed("the unit folder cannot be opened") from exc
    try:
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        except OSError as exc:
            raise _Changed("the unit file is gone or is a link") from exc
        try:
            info = os.fstat(descriptor)
            data = os.read(descriptor, MAX_UNIT_BYTES + 1)
            if not stat.S_ISREG(info.st_mode) or len(data) > MAX_UNIT_BYTES or _sha(data) != sha256:
                raise _Changed("the unit file changed")
            try:
                now = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except OSError as exc:
                raise _Changed("the unit file went away") from exc
            if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
                raise _Changed("the unit file was replaced")
            os.unlink(name, dir_fd=parent)
        finally:
            os.close(descriptor)
        os.fsync(parent)
    finally:
        os.close(parent)


# ---- the plan
def _root_hazard(root: Path, home: Path, target: ResetTarget) -> str:
    """Why a delete command for the worker's folder must not be printed, or the empty string."""
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return "it is not there, so there is nothing to delete"
    except OSError:
        return "it cannot be read"
    if stat.S_ISLNK(info.st_mode):
        return "it is a symbolic link, and a recursive delete typed with this path could remove a different folder than the one you read"
    if not stat.S_ISDIR(info.st_mode):
        return "it is not a folder"
    real = Path(os.path.realpath(root))
    if real != root:
        return f"it is reached through a symbolic link in its path (it really is {real}), so a command typed with this path could delete a different folder than the one you read"
    if root == Path(root.anchor):
        return "it is the top of the file system"
    if _covers(root, home):
        return "it is your home folder or a folder that contains it, and a recursive delete would remove your own files with it"
    folder = Path(os.path.abspath(str(unit_folder(target.unit))))
    if _covers(root, folder):
        return f"it contains the folder of your user units ({folder}), and a recursive delete would remove every user unit you have, not only this worker's"
    if _covers(root, Path(SYSTEM_FOLDER)):
        return f"it contains {SYSTEM_FOLDER}, the machine-wide worker settings, which reset never removes"
    points = target.mounts()
    if points is None:
        return "the list of mounts could not be read, so reset cannot tell whether another file system is mounted inside it"
    inside = sorted(point for point in points if _covers(root, Path(point)))
    if inside:
        return f"a mount point lies at or under it ({inside[0]}), and a recursive delete could reach the mounted files outside this folder; unmount it first"
    return ""


def _release_folders(home: Path, target: ResetTarget) -> list[Path]:
    """Every folder under the worker's release area (``$XDG_DATA_HOME/forgecommand-worker`` or ``~/.local/share/forgecommand-worker``), whatever its name: a failed or ``.old`` one is listed too.  Links and files are left out."""
    configured = target.unit.env.get("XDG_DATA_HOME", "")
    data_home = Path(os.path.normpath(configured)) if configured and os.path.isabs(configured) else home / ".local" / "share"
    area = data_home / "forgecommand-worker"
    try:
        names = sorted(os.listdir(area))
    except OSError:
        return []
    found = []
    for name in names:
        try:
            mode = os.lstat(area / name).st_mode
        except OSError:
            continue
        if stat.S_ISDIR(mode):
            found.append(area / name)
    return found


def build_plan(root: Path, target: ResetTarget) -> dict[str, Any]:
    """The plan: what is kept, what is removed, why, and the commands that are printed for the person (never run).  It reads files and runs no command."""
    root = Path(os.path.abspath(root))
    record = read_progress(root)
    entries: list[dict[str, str]] = []
    manual: list[str] = []
    plan: dict[str, Any] = {"root": str(root), "unit": None, "entries": entries, "manual": manual, "notes": []}
    unit = record.get("unit") if record else None
    machine_id = record.get("machine_id") if record else None
    progress_path = root / PROGRESS_NAME
    if record is None:
        plan["notes"].append("There is no readable setup progress record in this folder, so setup left nothing for reset to undo: no unit was recorded, so nothing is stopped or removed.")
        if target.lexists(str(progress_path)):
            entries.append({"path": str(progress_path), "action": KEEP, "reason": "it is not a record this version of setup wrote (or it is readable by other accounts); reset leaves it alone"})
    elif not isinstance(unit, dict):
        plan["notes"].append("The setup progress record names no user unit (setup had not reached that step), so nothing is stopped or removed.")
        entries.append({"path": str(progress_path), "action": KEEP, "reason": "no unit was recorded, so reset changes nothing here"})
    else:
        try:
            name = unit_name(str(machine_id or ""))
        except Exception:  # noqa: BLE001 - read_progress already checked this; fail closed if it ever disagrees
            name = ""
        if not name or name != unit["name"]:
            plan["notes"].append("The recorded unit name does not fit this machine, so nothing is stopped or removed.")
            entries.append({"path": str(progress_path), "action": KEEP, "reason": "the record does not fit; reset changes nothing here"})
        else:
            folder = unit_folder(target.unit)
            state, detail = _unit_state(folder, name, unit["sha256"])
            plan["unit"] = {"name": name, "sha256": unit["sha256"], "folder": str(folder)}
            entries.append({"path": str(folder / name), "action": REMOVE if state == "match" else KEEP,
                            "reason": f"the user unit of this worker: stopped and disabled first; {detail}" + ("" if state in ("match", "missing") else "; kept, so look at it and delete it by hand if you want it gone")})
            entries.append({"path": str(progress_path), "action": REMOVE, "reason": "removed last, and only after everything above finished cleanly"})
    if record is not None and isinstance(machine_id, str) and machine_id:
        try:
            services = machine_services_path(machine_id)
        except ServicesError:
            services = ""
        if services and target.lexists(services):
            entries.append({"path": services, "action": KEEP, "reason": "it is under /etc and needs administrator rights; reset never uses sudo, so the command is printed below"})
            manual.append(shlex.join(["sudo", "rm", "--", services]))
    home = Path(os.path.abspath(str(target.unit.home())))
    for folder in _release_folders(home, target):
        entries.append({"path": str(folder), "action": KEEP, "reason": "a release folder of the worker program (an install, a failed install or an older copy); reset never deletes a program folder, so the command to delete it is printed below"})
        manual.append(shlex.join(["rm", "-rf", "--one-file-system", "--", str(folder)]))
    hazard = _root_hazard(root, home, target)
    entries.append({"path": str(root), "action": KEEP, "reason": "the worker's own folder (identity, ledger, job history) is never deleted by reset" + ("" if hazard else "; the command to delete it is printed below")})
    if hazard:
        plan["notes"].append(f"No command to delete {root} is printed, because {hazard}.")
    else:
        manual.append(shlex.join(["rm", "-rf", "--one-file-system", "--", str(root)]))
    listed = any(item["path"].startswith(SYSTEM_FOLDER + "/") for item in entries)
    plan["notes"].append("The system unit and /etc/forgecommand-worker are not touched" + (" (except the machine's own services list shown above, which is yours to delete with the printed command)." if listed else "."))
    return plan


def plan_lines(plan: dict[str, Any], digest: str) -> list[str]:
    lines = ["Reset plan for this worker (this changed nothing):"]
    lines += [f"    {item['action']:<6} {item['path']}  ({item['reason']})" for item in plan["entries"]]
    lines += plan["notes"]
    if plan["manual"]:
        lines.append("Reset never runs these; run them yourself when you are sure (the second one deletes this worker's identity and history):")
        lines += [f"    {item}" for item in plan["manual"]]
    lines.append(f"Plan digest: {digest}")
    if plan["unit"]:
        lines.append(f"To carry it out: forgecommand-worker --root {shlex.quote(plan['root'])} reset --confirm {digest}")
    return lines


# ---- apply
def _tidy(out: str) -> str:
    return " ".join(out.split())[:200] or "no output"


def _no_manager(code: int, out: str) -> bool:
    return code == 127 or "Failed to connect" in out


def _absent(out: str) -> bool:
    low = out.lower()
    return any(word in low for word in _ABSENT)


def apply_plan(root: Path, plan: dict[str, Any], target: ResetTarget) -> tuple[str, list[str], list[dict[str, Any]]]:
    """Carry out the unit steps of the plan.  Returns (RESET_DONE | RESET_PARTIAL, plain lines, the commands that ran with their results)."""
    said: list[str] = []
    ran: list[dict[str, Any]] = []
    unit = plan["unit"]
    if unit is None:
        said.append("Nothing was stopped or removed: there was no unit to undo.")
        return DONE, said, ran
    name, sha256, folder = unit["name"], unit["sha256"], Path(unit["folder"])

    def command(argv: list[str]) -> tuple[int, str]:
        code, out = target.unit.run(argv, True)
        ran.append({"argv": argv, "exit": code, "output": _tidy(out)})
        return code, out

    def stop_here(why: str) -> tuple[str, list[str], list[dict[str, Any]]]:
        said.append(f"{why} Nothing else was removed, and the setup record was kept, so you can run reset again.")
        return PARTIAL, said, ran
    stop = ["systemctl", "--user", "stop", name]
    code, out = command(stop)
    if _no_manager(code, out):
        return stop_here(f"This account has no user service manager to talk to right now ({shlex.join(stop)}: {_tidy(out)}). It usually means a login without a user session (for example `su` or `sudo -u`), or no systemctl. "
                         "Log in as the account that ran setup (directly or over ssh) and run reset again.")
    if code != 0 and not _absent(out):
        said.append(f"`{shlex.join(stop)}` did not succeed (exit {code}: {_tidy(out)}); reset checks whether the unit is running anyway.")
    disable = ["systemctl", "--user", "disable", name]
    code, out = command(disable)
    if _no_manager(code, out):
        return stop_here(f"The user service manager stopped answering ({shlex.join(disable)}: {_tidy(out)}).")
    if code != 0 and not _absent(out):
        return stop_here(f"`{shlex.join(disable)}` failed (exit {code}: {_tidy(out)}), so the unit may still start by itself and its file was kept.")
    check = ["systemctl", "--user", "is-active", name]
    state = ""
    for attempt in range(ACTIVE_TRIES):
        code, out = command(check)
        if _no_manager(code, out):
            return stop_here(f"The user service manager stopped answering ({shlex.join(check)}: {_tidy(out)}).")
        state = out.strip()
        if state in _NOT_RUNNING or (code != 0 and state not in _STILL_RUNNING and _absent(out)):
            break
        if attempt + 1 < ACTIVE_TRIES:
            target.unit.sleep(ACTIVE_WAIT_SECONDS)
    else:
        if state in _STILL_RUNNING:
            return stop_here(f"The worker's unit {name} is still {state} after it was told to stop, so reset kept everything. Look at it with `systemctl --user status {name}` and "
                             "`journalctl --user -u " + name + "`.")
        return stop_here(f"`{shlex.join(check)}` gave an answer reset does not recognize ({state or 'nothing'}), so it kept everything rather than guess.")
    said.append(f"The unit {name} is stopped and disabled.")
    clean = True
    current, detail = _unit_state(folder, name, sha256)
    if current == "match":
        try:
            _remove_unit_file(folder, name, sha256)
            said.append(f"Removed {folder / name}.")
        except (_Changed, OSError) as exc:
            clean = False
            said.append(f"{folder / name} was not removed: {exc}. It was kept; look at it and delete it by hand if you want it gone.")
        else:
            reload = ["systemctl", "--user", "daemon-reload"]
            code, out = command(reload)
            if code != 0:
                clean = False
                said.append(f"The file is gone, but `{shlex.join(reload)}` failed (exit {code}: {_tidy(out)}). Run it yourself, or run reset again.")
    elif current == "missing":
        said.append(f"{folder / name} was already gone.")
    else:
        clean = False
        said.append(f"{folder / name} was kept: {detail}. Look at it and delete it by hand if you want it gone.")
    if not clean:
        said.append("The setup record was kept because reset did not finish cleanly.")
        return PARTIAL, said, ran
    clear_progress(root)
    said.append("The setup progress record was removed (last).")
    return DONE, said, ran


# ---- the command
def run_reset(args: argparse.Namespace, *, target: ResetTarget | None = None, out: Callable[[str], None] = print) -> int:
    target = target or ResetTarget()
    root = Path(os.path.abspath(Path(args.root).expanduser()))
    plan = build_plan(root, target)
    digest = _digest_of(plan)
    as_json = bool(getattr(args, "json", False))
    if args.plan:
        out(json.dumps({"plan": plan, "digest": digest}, indent=2, sort_keys=True) if as_json else "\n".join(plan_lines(plan, digest)))
        return 4          # a plan was shown and nothing changed: forgecommand's EXIT_CONFIRMATION_REQUIRED
    if args.confirm != digest:
        lines = [f"{REFUSED}: the plan on this machine is not the one you confirmed (its digest is {digest}, you gave {args.confirm}), so nothing was changed. "
                 "Something changed since you read the plan, or the digest was mistyped. Run `forgecommand-worker reset --plan` again and read it."]
        out(json.dumps({"result": REFUSED, "digest": digest}, indent=2, sort_keys=True) if as_json else "\n".join(lines))
        return 1
    result, said, ran = apply_plan(root, plan, target)
    tail = [f"{result}: " + ("everything reset could do is done." if result == DONE else "reset did not finish; see above.")]
    if plan["manual"]:
        tail.append("Still yours to run, if you want them (reset never runs these):")
        tail += [f"    {item}" for item in plan["manual"]]
    out(json.dumps({"result": result, "digest": digest, "steps": said, "commands": ran, "manual": plan["manual"]}, indent=2, sort_keys=True) if as_json else "\n".join(said + tail))
    return 0 if result == DONE else 1
