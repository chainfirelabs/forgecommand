"""``forgecommand restore use-folder``: point the installed user service at a restored controller folder.

`restore apply --into FOLDER` makes a new folder and never touches the running controller.  This command is the second half on a source or workstation
install: it stops the service, carries over what a backup never holds, moves the old root aside (never deleted), moves FOLDER into the root's place and
starts the service.  The way back is the same command with the aside folder.  It mirrors ``deploy/compose/restore.sh use-volume``.

Every service command goes through ``run_service`` (tests replace it); nothing else ever calls systemctl.
"""
from __future__ import annotations

import contextlib
import os
import shlex
import shutil
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Mapping

from .backups import KEEP_BESIDE_PATHS
from .errors import ConductorError

UNIT_NAME = "forgecommand-workstation.service"
# Items a backup does not hold (paths relative to the runtime directory): the one list in backups.KEEP_BESIDE, which restore plan and deploy/compose/restore.sh share.
CARRY_ITEMS = tuple(path[len(".runtime/"):] for path in KEEP_BESIDE_PATHS if path.startswith(".runtime/") and path != ".runtime/backups")
EVENT = "RESTORE_FOLDER_IN_USE"
DEFAULT_REASON = "Restored folder put in use as the service root"

ServiceRunner = Callable[[list[str], dict[str, str]], tuple[int, str]]


class UseFolderRefused(ConductorError):
    """A plain refusal: what failed, why it matters, what to do.  Nothing was changed."""


def _default_runner(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
    from .setup_wizard_steps import run_systemctl
    found = shutil.which("systemctl", path=env.get("PATH"))
    if found is None:
        return 127, "systemctl is not installed here"
    return run_systemctl([found, *argv[1:]], env)


run_service: ServiceRunner = _default_runner   # the one seam; tests replace it


def _systemctl(env: Mapping[str, str], *arguments: str) -> tuple[int, str]:
    try:
        return run_service(["systemctl", "--user", *arguments], dict(env))
    except (ConductorError, OSError) as exc:
        return 1, str(exc)


def _refuse(what: str, why: str, todo: str) -> UseFolderRefused:
    return UseFolderRefused(f"{what} Why it matters: {why} What to do: {todo} Nothing was changed.")


def _unquote(token: str) -> str:
    return token.replace("%%", "%").replace("$$", "$")


def service_root(unit_text: str) -> Path:
    """The ``--root`` of the installed unit's ExecStart; refuses when the unit is not the one ForgeCommand's setup writes."""
    exec_line = next((line[len("ExecStart="):] for line in unit_text.splitlines() if line.startswith("ExecStart=")), "")
    try:
        words = [_unquote(word) for word in shlex.split(exec_line)]
    except ValueError:
        words = []
    ours = "Description=ForgeCommand" in unit_text and "serve" in words and "--root" in words and Path(words[0]).name.startswith("forgecommand")
    if not ours or words.index("--root") + 1 >= len(words):
        raise _refuse("The installed service unit is not one ForgeCommand's setup wrote (it does not run `forgecommand --root ... serve`).",
                      "this command only moves a service it can identify, so it does not touch another one.",
                      "Run `forgecommand setup wizard` to install the service, or start the restored folder yourself with `forgecommand --root FOLDER serve`.")
    root = Path(words[words.index("--root") + 1])
    if not root.is_absolute():
        raise _refuse(f"The service's root {root} is not an absolute path.", "the folder to replace cannot be known for certain.", "Run `forgecommand setup wizard` to write the service again.")
    return root


def _runtime(root: Path) -> Path:
    from .setup_restore import _runtime_dir
    return _runtime_dir(root)


def _emergency_stop(runtime: Path) -> str:
    database = runtime / "state" / "controller.sqlite3"
    try:
        with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=5)) as connection:
            row = connection.execute("SELECT value FROM controller_metadata WHERE key='emergency_stop'").fetchone()
    except sqlite3.Error:
        return "unknown (the database could not be read)"
    return "ON (dispatch is stopped)" if row and str(row[0]).lower() == "true" else "off"


def _same_device(first: Path, second: Path) -> bool:
    return os.stat(first).st_dev == os.stat(second).st_dev


def _entries(folder: Path) -> list[str]:
    """Relative paths of every file under ``folder`` (sorted); symbolic links are listed as themselves."""
    return sorted(str(path.relative_to(folder)) for path in folder.rglob("*") if not path.is_dir() or path.is_symlink()) if folder.is_dir() else []


def _stamp() -> str:
    return time.strftime("%Y%m%d%H%M%S", time.gmtime())


def make_plan(folder: str | Path, *, environment: Mapping[str, str] | None = None, no_carry: bool = False) -> dict[str, Any]:
    """Read-only.  Raises :class:`UseFolderRefused` when the folder cannot be used."""
    from .workstation_setup import service_artifact_paths
    env = dict(os.environ if environment is None else environment)
    _launcher, unit = service_artifact_paths(env)
    try:
        unit_text = unit.read_text(encoding="utf-8")
    except OSError:
        raise _refuse(f"No ForgeCommand service is installed for this user (there is no {unit}).", "there is no service to point at the restored folder.",
                      "Install it with `forgecommand setup wizard`, or start the restored folder yourself with `forgecommand --root FOLDER serve`.") from None
    root = service_root(unit_text)
    target = Path(os.path.abspath(os.path.expanduser(str(folder))))
    if target.is_symlink():
        raise _refuse(f"{target} is a link.", "a link can be pointed somewhere else after the check, so the swap could move the wrong folder.", "Give the real folder path.")
    if not target.is_dir():
        raise _refuse(f"{target} is not a folder.", "there is nothing to put in use.", "Give the folder `forgecommand restore apply --into FOLDER` made.")
    if root.is_symlink() or not root.is_dir():
        raise _refuse(f"The service's root {root} is not a plain folder (it is missing or a link).", "the swap renames it aside, which only works for a real folder.", "Check the service with `forgecommand setup wizard`.")
    if target == root or Path(os.path.realpath(target)) == Path(os.path.realpath(root)):
        raise _refuse(f"{target} is already the folder the service runs.", "there is nothing to switch.", "Give the restored folder, or the `.before-restore-` folder to go back.")
    if root in target.parents or target in root.parents:
        raise _refuse(f"{target} and the service root {root} sit inside one another.", "renaming one would move the other.", f"Restore into a folder beside the root, for example `--into {root}-restored`.")
    runtime = _runtime(target)
    if not (runtime / "state" / "controller.sqlite3").is_file():
        raise _refuse(f"{target} is not a restored controller folder (it has no controller database under {runtime / 'state'}).", "the service would start with nothing to run.",
                      "Give the folder `forgecommand restore apply --into FOLDER` made.")
    if not _same_device(target, root.parent):
        raise _refuse(f"{target} is on a different filesystem than {root.parent}.", "a folder can only be renamed into place on one filesystem; copying it would not be atomic.",
                      f"Restore into a folder beside the root, for example `--into {root}-restored`.")
    aside = root.with_name(f"{root.name}.before-restore-{_stamp()}")
    for number in range(2, 100):   # two swaps in one second (a swap and its way back) never share a name
        if not (aside.exists() or aside.is_symlink()):
            break
        aside = root.with_name(f"{root.name}.before-restore-{_stamp()}-{number}")
    else:
        raise _refuse(f"{aside} already exists.", "the old root is moved to that name and never overwrites anything.", "Run the command again in a minute.")
    current_runtime = _runtime(root)
    def present(path: Path) -> bool:
        return path.exists() or path.is_symlink()
    in_both = [item for item in CARRY_ITEMS if present(current_runtime / item) and present(runtime / item)]
    only_old = [item for item in CARRY_ITEMS if present(current_runtime / item) and not present(runtime / item)]
    config_old = _entries(root / "config")
    config_carry = [name for name in config_old if not present(target / "config" / name)]
    config_kept = [name for name in config_old if present(target / "config" / name)]
    carry_items, left = ([], only_old + [f"config/{name}" for name in config_carry]) if no_carry else (only_old, [])
    if no_carry:
        config_carry = []
    return {"service_unit": str(unit), "current_root": str(root), "folder": str(target), "aside": str(aside),
            "carry_items": carry_items, "carry_config": config_carry,
            "kept_as_restored": in_both + [f"config/{name}" for name in config_kept], "not_carried": left,
            "folder_emergency_stop": _emergency_stop(runtime), "way_back": f"forgecommand restore use-folder {aside}"}


def render_plan(plan: Mapping[str, Any]) -> list[str]:
    lines = [f"Service:                {plan['service_unit']}", f"Runs now:               {plan['current_root']}", f"Will run:               {plan['folder']}",
             f"Old root moves to:      {plan['aside']}  (kept, never deleted)", f"Emergency stop there:   {plan['folder_emergency_stop']}"]
    items = [*plan["carry_items"], *(f"config/{name}" for name in plan["carry_config"])]
    lines.append("Carried over from the old root (only what the restored folder does not have; modes kept):")
    lines += [f"  - {item}" for item in items] or ["  (nothing)"]
    if plan["kept_as_restored"]:
        lines.append("Kept as restored (the restored folder already has them):")
        lines += [f"  - {item}" for item in plan["kept_as_restored"]]
    if plan["not_carried"]:
        lines.append("Not carried over (--no-carry); copy these by hand from the old runtime folder, keeping their modes:")
        lines += [f"  - {item}" for item in plan["not_carried"]]
    return lines


def _copy(source: Path, destination: Path) -> None:
    """Copy one file or folder keeping modes, never over an existing path; new parents are private (0700)."""
    parent = destination.parent
    missing = []
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for folder in reversed(missing):
        folder.mkdir(mode=0o700)
    if source.is_dir() and not source.is_symlink():
        shutil.copytree(source, destination, symlinks=True, copy_function=shutil.copy2)
    elif source.is_symlink():
        os.symlink(os.readlink(source), destination)
    else:
        shutil.copy2(source, destination)


def _audit(root: Path, plan: Mapping[str, Any], reason: str) -> str | None:
    """One audit row in the restored database; returns a note when it could not be written (the swap is already done)."""
    from . import __version__
    from .database import Database
    from .intents import recorded_local_actor
    try:
        state = _runtime(root) / "state"
        actor = recorded_local_actor(state)      # checked as found: opening the database makes this folder 0700
        database = Database(state / "controller.sqlite3")
        with database.transaction() as connection:
            database.audit(connection, actor=actor, event_type=EVENT, reason=reason, controller_version=__version__, policy_version="restore",
                           details={"previous_root": plan["aside"], "carried": [*plan["carry_items"], *(f"config/{n}" for n in plan["carry_config"])]})
    except Exception as exc:  # noqa: BLE001 - the swap is done; say so rather than undo it
        return f"The history entry could not be written ({exc}); the swap itself is complete."
    return None


def use_folder(folder: str | Path, *, yes: bool = False, plan_only: bool = False, no_carry: bool = False, reason: str | None = None,
               ask: Callable[[str], str] | None = None, environment: Mapping[str, str] | None = None,
               say: Callable[[str], None] = print) -> dict[str, Any]:
    """Plan and (unless ``plan_only``) apply.  The result carries ``applied`` and ``next`` lines; a refusal raises :class:`UseFolderRefused`."""
    from .controller_lock import ControllerLockHeld, acquire_controller_lock
    env = dict(os.environ if environment is None else environment)
    plan = make_plan(folder, environment=env, no_carry=no_carry)
    for line in render_plan(plan):
        say(line)
    if plan_only:
        say("Nothing was stopped, moved or changed. To apply, run the same command without --plan.")
        return {**plan, "applied": False}
    if not yes:
        from .terminal_input import terminal_ask
        question = ask or terminal_ask
        try:
            answer = question("Stop the service, swap these folders and start it again? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in {"y", "yes"}:
            say("Nothing was changed.")
            return {**plan, "applied": False}
    root, target, aside = Path(plan["current_root"]), Path(plan["folder"]), Path(plan["aside"])
    code, text = _systemctl(env, "stop", UNIT_NAME)
    if code != 0:
        raise _refuse(f"The service could not be stopped ({' '.join(text.split())[:200] or 'no message'}).", "the folders must not change while the controller runs.",
                      f"Check `systemctl --user status {UNIT_NAME}`, then run the command again.")
    locks = []

    def restart(note: str) -> UseFolderRefused:
        started, _ = _systemctl(env, "start", UNIT_NAME)
        return UseFolderRefused(note + (f" The service was started again on {root}." if started == 0 else f" The service is stopped; start it with `systemctl --user start {UNIT_NAME}`."))
    try:
        for folder_root in (root, target):
            locks.append(acquire_controller_lock(_runtime(folder_root) / "state", purpose="restore"))
    except (ControllerLockHeld, ConductorError) as exc:
        for lock in locks:
            lock.release()
        raise restart(f"Another controller process holds {folder_root} ({exc}). Why it matters: swapping now could corrupt it. What to do: stop it, then run the command again. Nothing was moved.") from None
    try:
        try:
            old_runtime, new_runtime = _runtime(root), _runtime(target)
            for item in plan["carry_items"]:
                _copy(old_runtime / item, new_runtime / item)
            for name in plan["carry_config"]:
                _copy(root / "config" / name, target / "config" / name)
        except (OSError, shutil.Error) as exc:
            raise restart(f"Carrying the old root's items into {target} failed ({exc}). Why it matters: without them the restored controller may not decrypt stored keys or know its machines. "
                          f"What to do: fix the error and copy the rest by hand (or use --no-carry), then run the command again. Nothing was swapped; both folders are kept, and {target} may hold some carried items.") from None
        try:
            os.rename(root, aside)
        except OSError as exc:
            raise restart(f"The old root could not be moved aside ({exc}). Why it matters: it must stay whole. What to do: check the folder's permissions, then run the command again. Nothing was swapped.") from None
        try:
            os.rename(target, root)
        except OSError as exc:
            try:
                os.rename(aside, root)
            except OSError as back:
                raise UseFolderRefused(f"Moving {target} into place failed ({exc}) and the old root could not be moved back ({back}). Why it matters: the service has no root. "
                                       f"What to do: run `mv {aside} {root}` (the old root is whole at {aside}; the restored folder is whole at {target}), then `systemctl --user start {UNIT_NAME}`.") from None
            raise restart(f"Moving {target} into place failed ({exc}); the old root is back at {root}. Why it matters: nothing was switched. What to do: check the permissions, then run the command again.") from None
    finally:
        for lock in locks:
            with contextlib.suppress(Exception):
                lock.release()
    note = _audit(root, plan, reason or DEFAULT_REASON)
    code, text = _systemctl(env, "start", UNIT_NAME)
    result = {**plan, "applied": True, "history_note": note, "service_started": code == 0}
    steps = []
    if code != 0:
        steps.append(f"The service did not start ({' '.join(text.split())[:200] or 'no message'}). The swap is complete: {root} is the restored controller and {aside} is the old root. "
                     f"Check `systemctl --user status {UNIT_NAME}` and start it with `systemctl --user start {UNIT_NAME}`; to go back run {plan['way_back']}.")
    if note:
        steps.append(note)
    steps += [f"The service now runs {root}; the old root is kept at {aside} (nothing was deleted).",
              f"To go back: {plan['way_back']}",
              f"The restored controller is emergency-stopped (dispatch is off). When you have checked it, clear the stop: forgecommand --root {root} clear-emergency-stop --reason \"Restored and checked\""]
    result["next"] = steps
    return result
