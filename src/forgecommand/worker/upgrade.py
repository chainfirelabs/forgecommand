"""``forgecommand-worker upgrade``: move an enrolled worker that runs as a systemd *user* unit onto the release this command is run from.

Run it from the NEW release (``./install.sh --worker`` does that).  The plan reads the setup progress record and the unit file and changes nothing: the unit on disk must still be exactly what setup
wrote (its sha256 is in the record), and it must point at another worker program than the one running now, or setup's unit text must have changed (PX-R8 S3: ``Delegate=yes``,
``KillMode=mixed``).  Applying writes this release's unit text (the ``ExecStart`` program and setup's fixed lines), writes the file atomically, updates the
record's digest, reloads and restarts the user manager's unit and waits for it to be active.  If the restart or the wait fails, the old unit text is put back and started again.  The old release
folder is never removed, and nothing here touches the controller, the enrollment or the worker's protocol.  Every command goes through the injectable ``UnitTarget`` runner, so tests never run systemctl.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..terminal_input import confirm, terminal_ask
from .config import load_config
from .reset import _unit_state
from .setup import read_progress, write_progress
from .user_unit import ACTIVE_TRIES, ACTIVE_WAIT_SECONDS, UnitRefused, UnitTarget, _write_unit, unit_folder, unit_name, unit_text, verify_delegation

MAX_UNIT_BYTES = 65536
_EXEC = re.compile(r"^ExecStart=(/[A-Za-z0-9._/-]+) --root (/[A-Za-z0-9._/-]+) run$", re.MULTILINE)
DONE, SAME, REFUSED, FAILED = "UPGRADE_DONE", "UPGRADE_NOT_NEEDED", "UPGRADE_REFUSED", "UPGRADE_FAILED_ROLLED_BACK"
_SSH_STEP = ("This machine is reached over SSH, so no unit runs the worker here: the controller starts it through the forced command in this machine's `authorized_keys` line. To use a newer "
             "release, change the program path in that `authorized_keys` line, on this machine, to the new release's `forgecommand-worker` (the command is `<release folder>/venv/bin/forgecommand-worker "
             "--root <this folder> stdio`), and leave the old release folder in place until the controller has used the new one.")


class Refused(Exception):
    """The upgrade cannot be planned from what is here (the plain reason, with what to do, is the message)."""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest_of(plan: dict[str, Any]) -> str:
    return _sha(json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"))


def _tidy(out: str) -> str:
    return " ".join(out.split())[:200] or "no output"


def build_plan(root: Path, target: UnitTarget) -> dict[str, Any]:
    """Read-only.  The plan dict (machine, unit, both programs, both digests), or ``Refused`` with the plain reason.  ``same`` is true when the unit already runs this release."""
    root = Path(os.path.abspath(root))
    config = load_config(root)
    if not config.machine_id:
        raise Refused(f"{root} holds no enrollment, so there is no worker here to upgrade. Nothing was changed. Enroll first with `forgecommand-worker setup`.")
    machine_id = config.machine_id
    marker = root / "transport"
    if marker.is_file() and marker.read_text(encoding="utf-8").strip() == "ssh":
        raise Refused(f"Upgrade covers only workers started as a user unit by `setup`. {_SSH_STEP} Nothing was changed.")
    record = read_progress(root)
    unit = record.get("unit") if record else None
    if record is None or not isinstance(unit, dict) or record["step"] != "worker-started" or record["machine_id"] != machine_id:
        raise Refused("Upgrade covers only workers that `forgecommand-worker setup` started as a user unit, and setup's record here does not show one that finished starting. It matters because "
                      "upgrade only rewrites a unit it can prove setup wrote. Nothing was changed. If setup stopped part-way, run `forgecommand-worker setup --resume`; if the worker is run another "
                      "way (an SSH machine, a system unit, your own script), change the program path there by hand.")
    try:
        name = unit_name(machine_id)
    except UnitRefused as exc:
        raise Refused(f"{exc} Nothing was changed.") from exc
    if name != unit["name"]:
        raise Refused("The recorded unit name does not fit this machine, so nothing was changed. Look at setup's record, or set the worker up again in a new folder with `--root`.")
    folder = unit_folder(target)
    path = folder / name
    state, detail = _unit_state(folder, name, unit["sha256"])
    if state != "match":
        raise Refused(f"The unit file {path} is not what setup wrote: {detail}. Upgrade never rewrites a unit that may have been changed on purpose, so nothing was changed. "
                      "Compare it with the new release's program path, edit it by hand, then run `systemctl --user daemon-reload` and `systemctl --user restart " + name + "`.")
    old = path.read_bytes().decode("utf-8", errors="replace")
    found = _EXEC.search(old)
    if found is None or Path(found.group(2)) != root:
        raise Refused(f"The unit file {path} does not have the ExecStart line setup writes for the folder {root}, so upgrade cannot say what it would change. Nothing was changed. Edit it by hand.")
    old_exe, new_exe = Path(found.group(1)), target.executable()
    if not (new_exe.is_file() and os.access(new_exe, os.X_OK)):
        raise Refused(f"The worker program {new_exe} is not an executable file. Nothing was changed. Run this command from an installed release (`./install.sh --worker`).")
    try:
        new = unit_text(machine_id, new_exe, root)
    except UnitRefused as exc:
        raise Refused(f"{exc} Nothing was changed.") from exc
    return {"machine_id": machine_id, "root": str(root), "unit": name, "unit_path": str(path), "from_executable": str(old_exe), "to_executable": str(new_exe),
            "from_sha256": unit["sha256"], "to_sha256": _sha(new.encode("utf-8")), "same": old_exe == new_exe and old == new, "old_text": old, "new_text": new}


def _public(plan: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in plan.items() if key not in ("old_text", "new_text")}


def plan_lines(plan: dict[str, Any], digest: str) -> list[str]:
    return [f"Upgrade plan for the worker {plan['machine_id']} (this changed nothing):",
            f"    unit file:   {plan['unit_path']}",
            f"    runs now:    {plan['from_executable']}",
            f"    will run:    {plan['to_executable']}",
            "    only the program on the ExecStart line changes; the old release folder is kept, and if the new one does not start the old unit is put back.",
            f"Plan digest: {digest}",
            f"To carry it out: forgecommand-worker --root {shlex.quote(plan['root'])} upgrade --confirm {digest}"]


def _apply(plan: dict[str, Any], target: UnitTarget, say: Callable[[str], None]) -> str:
    root, name = Path(plan["root"]), plan["unit"]
    folder, path = unit_folder(target), Path(plan["unit_path"])
    ran: list[str] = []

    def command(argv: list[str]) -> tuple[int, str]:
        code, out = target.run(argv, True)
        ran.append(shlex.join(argv))
        return code, out

    def wait_active() -> tuple[bool, str]:
        state = ""
        for attempt in range(ACTIVE_TRIES):
            code, out = command(["systemctl", "--user", "is-active", name])
            state = out.strip()
            if code == 0 and state == "active":
                return True, state
            if attempt + 1 < ACTIVE_TRIES:
                target.sleep(ACTIVE_WAIT_SECONDS)
        return False, state

    def record(sha256: str) -> None:
        current = read_progress(root)
        if current is None:
            raise OSError("setup's progress record could not be read")
        write_progress(root, step=current["step"], mode=current["mode"], machine_id=current["machine_id"], address=current["address"], service=current.get("service"),
                       unit={"name": name, "sha256": sha256})

    code, out = command(["systemctl", "--user", "daemon-reload"])      # first, with nothing changed: no user service manager means stop here
    if code != 0:
        say(f"This account has no working user service manager right now (`systemctl --user daemon-reload`: {_tidy(out)}). It usually means a login without a user session (for example `su` "
            "or `sudo -u`), or no systemctl. Nothing was changed. Log in as the account that runs the worker (directly or over ssh) and run the upgrade again.")
        return REFUSED
    state, detail = _unit_state(folder, name, plan["from_sha256"])
    if state != "match":
        say(f"The unit file changed while the upgrade was starting ({detail}), so nothing was changed. Run the upgrade again and read the plan.")
        return REFUSED
    try:
        _write_unit(folder, path, plan["new_text"].encode("utf-8"))
        record(plan["to_sha256"])
    except OSError as exc:
        say(f"The new unit could not be written ({exc}). It matters because the worker would not run the new release. Putting the old unit back.")
        _restore(plan, folder, path, record, command, say)
        return FAILED
    say(f"Wrote {path} (sha256 {plan['to_sha256']}).")
    for argv in (["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "restart", name]):
        code, out = command(argv)
        if code != 0:
            say(f"`{shlex.join(argv)}` failed (exit {code}: {_tidy(out)}). Putting the old unit back and starting it again.")
            return _rollback(plan, folder, path, record, command, wait_active, say)
    active, state = wait_active()
    if not active:
        say(f"The restarted worker is not active (it says: {state or 'nothing'}). Putting the old unit back and starting it again.")
        return _rollback(plan, folder, path, record, command, wait_active, say)
    say(f"The worker {plan['machine_id']} now runs {plan['to_executable']} as {name}. The old release folder was left in place. Check it with `forgecommand-worker status`.")
    problem = verify_delegation(target, name)
    if problem is not None:
        say(f"WARNING: the delegation check FAILED: {problem}. The worker runs without a per-job cgroup, so the machine page shows its stop bound UNQUALIFIED.")
    return DONE


def _restore(plan: dict[str, Any], folder: Path, path: Path, record: Callable[[str], None], command: Callable[[list[str]], tuple[int, str]], say: Callable[[str], None]) -> bool:
    try:
        _write_unit(folder, path, plan["old_text"].encode("utf-8"))
        record(plan["from_sha256"])
    except OSError as exc:
        say(f"The old unit could NOT be put back ({exc}). Put this text in {path} by hand, then run `systemctl --user daemon-reload` and `systemctl --user restart {plan['unit']}`:\n"
            + plan["old_text"].rstrip("\n"))
        return False
    return True


def _rollback(plan: dict[str, Any], folder: Path, path: Path, record: Callable[[str], None], command: Callable[[list[str]], tuple[int, str]],
              wait_active: Callable[[], tuple[bool, str]], say: Callable[[str], None]) -> str:
    if not _restore(plan, folder, path, record, command, say):
        return FAILED
    for argv in (["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "restart", plan["unit"]]):
        code, out = command(argv)
        if code != 0:
            say(f"`{shlex.join(argv)}` failed again (exit {code}: {_tidy(out)}). The old unit text is back in {path}, but the worker may not be running. See `journalctl --user -u {plan['unit']}`.")
            return FAILED
    active, state = wait_active()
    if active:
        say(f"The old unit is back and the worker is running the old release again ({plan['from_executable']}). The upgrade did not happen; see `journalctl --user -u {plan['unit']}` for why.")
    else:
        say(f"The old unit is back, but the worker is not active (it says: {state or 'nothing'}). See `journalctl --user -u {plan['unit']}`.")
    return FAILED


def run_upgrade(args: argparse.Namespace, *, target: UnitTarget | None = None, ask: Callable[[str], str] = terminal_ask, out: Callable[[str], None] = print,
                interactive: Callable[[], bool] = lambda: sys.stdin.isatty()) -> int:
    target = target or UnitTarget()
    root = Path(os.path.abspath(Path(args.root).expanduser()))
    as_json = bool(getattr(args, "json", False))
    steps: list[str] = []
    say: Callable[[str], None] = steps.append if as_json else out

    def finish(result: str, code: int, plan: dict[str, Any] | None = None, digest: str | None = None) -> int:
        if as_json:
            out(json.dumps({"result": result, "plan": _public(plan) if plan else None, "digest": digest, "steps": steps}, indent=2, sort_keys=True))
        return code
    if target.uid() == 0:
        say(f"{REFUSED}: it is running as root, and a worker's user unit belongs to the ordinary account that runs it. Nothing was changed. Run it again as that account.")
        return finish(REFUSED, 1)
    try:
        plan = build_plan(root, target)
    except Refused as exc:
        say(f"{REFUSED}: {exc}")
        return finish(REFUSED, 1)
    digest = _digest_of(_public(plan))
    if plan["same"]:
        say(f"{SAME}: the worker {plan['machine_id']} already runs this release ({plan['to_executable']}). Nothing was changed.")
        return finish(SAME, 0, plan, digest)
    given = getattr(args, "confirm", None)
    if given is not None and given != digest:
        say(f"{REFUSED}: the plan on this machine is not the one you confirmed (its digest is {digest}, you gave {given}), so nothing was changed. Something changed since you read the plan, or the "
            f"digest was mistyped. Run `forgecommand-worker --root {shlex.quote(str(root))} upgrade` to see the plan again.")
        return finish(REFUSED, 1, plan, digest)
    if given is None:
        if not as_json:
            say("\n".join(plan_lines(plan, digest)))
        if as_json or not interactive():
            say("Nothing was changed: there is no terminal to ask on. Read the plan, then run the `upgrade --confirm` command above." if not as_json else "Nothing was changed: give --confirm DIGEST to carry it out.")
            return finish("UPGRADE_PLAN", 0, plan, digest)
        if not confirm(ask, say, f"Switch {plan['unit']} to run {plan['to_executable']}? [y/N] "):
            say("Not confirmed, so nothing was changed.")
            return finish(REFUSED, 1, plan, digest)
    result = _apply(plan, target, say)
    return finish(result, 0 if result == DONE else 1, plan, digest)
