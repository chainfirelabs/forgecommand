"""FC-44i: setup runs a model host's worker as a systemd *user* service of the person who ran setup.

The unit is named for the machine (``forgecommand-worker-<machine id>.service``), so it never collides with a system unit of any other name.  Setup shows the whole unit and where it goes and
asks before writing it; a different file already there is never replaced.  Nothing here runs as root or uses sudo: the user's own service manager starts the worker, and lingering (so the worker
keeps running after the person logs out) is turned on only when the person agrees.  Every command goes through an injectable runner, so tests never touch a real service manager.

PX-R8 S3 (ECO-D-146): the unit carries ``Delegate=yes`` (the worker makes a per-job cgroup ``fc-job-<id>`` under its own unit's cgroup, which only a delegated unit may) and
``KillMode=mixed`` (a stop or restart sends SIGTERM to the worker alone; the worker stops its jobs itself within ``PLANNED_STOP_SECONDS`` and records each end; after
``TimeoutStopSec`` systemd kills whatever is left).  No job survives the worker and none is reattached.  After the start, setup reads the unit back from the service manager
(``systemctl --user show``) and checks the delegation, the kill mode and that the unit's cgroup is where ``job_group.unit_parents`` looks; anything missing is said plainly and the
worker itself then reports its stop bound UNQUALIFIED on the machine page.
"""
from __future__ import annotations

import getpass
import hashlib
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..terminal_input import confirm
from .services import MACHINE_ID_PATTERN

UNIT_PREFIX = "forgecommand-worker-"
SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/-]+$")
SAFE_USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
ACTIVE_TRIES = 5
ACTIVE_WAIT_SECONDS = 1.0
PLANNED_STOP_SECONDS = 60      # (PX-R8 S3: the worker's own bounded shutdown on SIGTERM: stop every job and record its end)
STOP_TIMEOUT_SECONDS = 90      # (the unit's TimeoutStopSec: longer than the worker's own bound; then systemd SIGKILLs the rest of the unit's cgroup)
UNIT_PROPERTIES = ("Delegate", "KillMode", "ControlGroup")
Runner = Callable[[list[str], bool], tuple[int, str]]      # (argv, capture) -> (exit code, output: stdout and stderr together)


def run_command(argv: list[str], capture: bool) -> tuple[int, str]:
    """Run one command; output is captured (stderr with stdout) only when asked, so a password prompt (lingering) reaches the person's own terminal.  A missing program is exit 127."""
    try:
        done = subprocess.run(argv, stdout=subprocess.PIPE if capture else None, stderr=subprocess.STDOUT if capture else None, text=True, check=False)
    except OSError as exc:
        return 127, f"{argv[0]}: {exc.strerror or exc}"
    return done.returncode, done.stdout or ""


def _default_executable() -> Path:
    return Path(sys.executable).parent / "forgecommand-worker"


@dataclass(frozen=True)
class UnitTarget:
    """Where the unit goes and how it is started.  The defaults are the real account; tests inject a home folder, an environment, a user, a runner and a clock."""
    home: Callable[[], Path] = Path.home
    env: Mapping[str, str] = field(default_factory=lambda: os.environ)
    uid: Callable[[], int] = os.getuid
    user: Callable[[], str] = getpass.getuser
    executable: Callable[[], Path] = _default_executable
    run: Runner = run_command
    sleep: Callable[[float], None] = time.sleep


@dataclass(frozen=True)
class UnitStarted:
    name: str
    sha256: str


class UnitRefused(Exception):
    """The unit cannot be planned from what is here (the plain reason is the message)."""


def unit_name(machine_id: str) -> str:
    if MACHINE_ID_PATTERN.fullmatch(machine_id) is None:
        raise UnitRefused(f"The machine name {machine_id!r} is not a name the worker's unit can carry.")
    return f"{UNIT_PREFIX}{machine_id}.service"


def unit_text(machine_id: str, executable: Path, root: Path) -> str:
    for label, value in (("The worker program", str(executable)), ("The worker's folder", str(root))):
        if SAFE_PATH.fullmatch(value) is None:
            raise UnitRefused(f"{label} is at {value}, which has characters a unit file cannot hold safely without special quoting. Only letters, digits and . _ / - are used; use a folder "
                              "and an installation path made of those (for the folder, with `--root`).")
    return (f"[Unit]\nDescription=ForgeCommand worker ({machine_id})\nAfter=network-online.target\n\n"
            f"[Service]\nExecStart={executable} --root {root} run\nNoNewPrivileges=yes\nUMask=0077\nRestart=on-failure\nRestartSec=10\n"
            f"Delegate=yes\nKillMode=mixed\nKillSignal=SIGTERM\nTimeoutStopSec={STOP_TIMEOUT_SECONDS}\n\n"
            "[Install]\nWantedBy=default.target\n")


def unit_folder(target: UnitTarget) -> Path:
    configured = target.env.get("XDG_CONFIG_HOME", "")
    base = Path(configured) if configured and os.path.isabs(configured) else target.home() / ".config"
    return base / "systemd" / "user"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _manual(say: Callable[[str], None], name: str, path: Path, text: str, user: str, resume: str, *, wrote: bool) -> None:
    if wrote:
        say(f"The unit file is in place at {path}. To finish by hand, as this account (not root), run these commands:")
    else:
        say(f"To do it by hand, as this account (not root): put this text in {path} (a plain file, mode 0644):")
        say(text.rstrip("\n"))
        say("Then run these commands:")
    for command in (["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", name], ["systemctl", "--user", "is-active", name],
                    ["loginctl", "enable-linger", user]):
        say("    " + shlex.join(command))
    say(f"The last one keeps the worker running after you log out. When it is running, run: {resume}")


def _read_existing(path: Path) -> bytes | None:
    if os.path.islink(path) or (os.path.lexists(path) and not path.is_file()):
        raise UnitRefused(f"{path} is a link or not a plain file, so setup did not touch it. Look at it, move it aside, then run setup --resume.")
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _make_folders(folder: Path) -> None:
    for item in reversed([folder, *[p for p in folder.parents][:2]]):
        if not item.exists():
            item.mkdir(mode=0o700, parents=True, exist_ok=True)


def _write_unit(folder: Path, path: Path, data: bytes) -> None:
    _make_folders(folder)
    descriptor, temporary = tempfile.mkstemp(prefix=".forgecommand-worker-unit-", dir=folder)      # 0600 until it is complete
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    directory = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _show_both(say: Callable[[str], None], path: Path, existing: bytes, planned: bytes) -> None:
    say(f"The file that is there now ({path}, sha256 {_digest(existing)}):")
    say(existing.decode("utf-8", errors="replace").rstrip("\n"))
    say(f"The file setup would write (sha256 {_digest(planned)}):")
    say(planned.decode("utf-8", errors="replace").rstrip("\n"))


def _lingering(target: UnitTarget, user: str, ask: Callable[[str], str], say: Callable[[str], None]) -> None:
    """Check lingering and offer to turn it on; never stops setup, but says plainly when the worker will stop at logout."""
    enable = f"loginctl enable-linger {user}"
    stops = f"Without lingering the worker stops when you log out and does not start at boot. To keep it running, run: {enable}"
    if SAFE_USER.fullmatch(user) is None:
        say(f"Lingering was not checked: the account name {user!r} is not one setup will pass to a command. {stops}")
        return
    code, out = target.run(["loginctl", "show-user", user, "--property=Linger", "--value"], True)
    state = out.strip()
    if code != 0 or state not in ("yes", "no"):
        say(f"Setup could not tell whether lingering is on for {user} (loginctl: {' '.join(out.split())[:120] or 'no answer'}). {stops}")
        return
    if state == "yes":
        say(f"Lingering is on for {user}, so the worker keeps running after you log out.")
        return
    say(f"Lingering is off for {user}. A user service normally stops when its owner logs out, so the worker would stop at logout and not start at boot. Turning lingering on keeps it running; "
        "it changes only this account's setting (it may ask for your password).")
    if not confirm(ask, say, f"Turn on lingering for {user} with `{enable}`? [y/N] "):
        say(stops)
        return
    code, _out = target.run(["loginctl", "enable-linger", user], False)
    again_code, again = target.run(["loginctl", "show-user", user, "--property=Linger", "--value"], True)
    if code == 0 and again_code == 0 and again.strip() == "yes":
        say(f"Lingering is now on for {user}.")
        return
    say(f"Lingering is still off for {user} (the command {'failed' if code != 0 else 'ran, but the check still says no'}). {stops}")


def delegation_problem(name: str, uid: int, shown: str) -> str | None:
    """PX-R8 S3: what is wrong with the running unit as the service manager reports it (``systemctl --user show``), or None.  Delegation and the kill mode must be on, and the unit's
    cgroup must sit where ``job_group.unit_parents`` looks (``user@<uid>.service/`` or its ``app.slice/``, named for the machine)."""
    values = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    if values.get("Delegate") != "yes":
        return f"the service manager says Delegate={values.get('Delegate', 'nothing')} for {name}, so the worker cannot make a cgroup for each job"
    if values.get("KillMode") != "mixed":
        return f"the service manager says KillMode={values.get('KillMode', 'nothing')} for {name}, so a stop would not leave the jobs' ends to the worker"
    group = values.get("ControlGroup", "")
    manager = f"/user.slice/user-{uid}.slice/user@{uid}.service"
    if group not in (f"{manager}/{name}", f"{manager}/app.slice/{name}"):
        return f"the unit's cgroup is {group or 'not reported'}, not under {manager}, so a restarted worker and the audited reset would not find its job groups"
    return None


def verify_delegation(target: UnitTarget, name: str) -> str | None:
    """Read the running unit back from the user's service manager; the problem in plain words, or None when it is delegated as setup wrote it."""
    code, out = target.run(["systemctl", "--user", "show", name, *[f"--property={item}" for item in UNIT_PROPERTIES]], True)
    if code != 0:
        return f"the service manager could not be asked about {name} (exit {code}: {' '.join(out.split())[:120] or 'no output'})"
    return delegation_problem(name, target.uid(), out)


def _no_manager(code: int, out: str) -> bool:
    return code == 127 or "Failed to connect" in out


def start_user_unit(*, root: Path, machine_id: str, ask: Callable[[str], str], say: Callable[[str], None], target: UnitTarget, resume: str,
                    on_written: Callable[[UnitStarted], None]) -> UnitStarted | None:
    """Write (after a yes), enable and start this worker's user unit.  ``None`` when the step is not finished (the reason, and what to do, was said); ``on_written`` is called once the unit
    file is in place and read back, so a later ``--resume`` skips the writing."""
    if target.uid() == 0:
        say("Setup is running as root, so it did not write a user unit: a user service for root is not what a worker should run as. Run setup again as the ordinary account that should run "
            "the worker. (A system unit is a documented option; setup does not write one.) Nothing was changed.")
        return None
    user = target.user()
    try:
        name = unit_name(machine_id)
        executable = target.executable()
        if not (executable.is_file() and os.access(executable, os.X_OK)):
            raise UnitRefused(f"The worker program {executable} is not an executable file, so no unit was written. Install ForgeCommand's worker with ./install.sh --worker and run setup from there.")
        text = unit_text(machine_id, executable, Path(os.path.abspath(root)))
    except UnitRefused as exc:
        say(f"{exc} Nothing was changed. After fixing that, run: {resume}")
        return None
    planned = text.encode("utf-8")
    folder = unit_folder(target)
    path = folder / name
    try:
        existing = _read_existing(path)
    except (UnitRefused, OSError) as exc:
        say(f"The unit was not written: {exc} Nothing was changed.")
        return None
    if existing is not None and existing != planned:
        say(f"The unit was not written: {path} already exists and differs from what setup would write. Setup never replaces a unit it did not write, in case you changed it on purpose.")
        _show_both(say, path, existing, planned)
        say(f"Nothing was changed. Compare them; to use the new text, move the old file aside, then run: {resume}")
        return None
    if existing == planned:
        say(f"{path} already holds exactly this unit (sha256 {_digest(planned)}), so it was not written again.")
    else:
        say(f"This worker runs as a systemd user service of {user}, so it needs no root. Setup will write {path} (mode 0644, in your own folder) with exactly this text (sha256 {_digest(planned)}):")
        say(text.rstrip("\n"))
        if not confirm(ask, say, f"Install this unit at {path}? [y/N] "):
            say("Not confirmed, so nothing was written and the worker was not started.")
            _manual(say, name, path, text, user, resume, wrote=False)
            return None
        try:
            _write_unit(folder, path, planned)
            back = _read_existing(path)
        except (UnitRefused, OSError) as exc:
            say(f"The unit was not written ({exc}). Nothing was started. Fix that, then run: {resume}")
            return None
        if back is None or _digest(back) != _digest(planned):
            say(f"The unit was written but reading it back gave another digest ({_digest(back) if back is not None else 'no file'}, not {_digest(planned)}), so nothing was started. Look at {path}, then run: {resume}")
            return None
        say(f"Wrote {path} and read it back: sha256 {_digest(planned)}.")
    started = UnitStarted(name, _digest(planned))
    on_written(started)
    _lingering(target, user, ask, say)
    for command in (["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", name]):
        code, out = target.run(command, True)
        if code == 0:
            continue
        detail = " ".join(out.split())[:200] or "no output"
        if _no_manager(code, out):
            say(f"This account has no user service manager to talk to right now ({shlex.join(command)}: {detail}). It usually means a login without a user session (for example `su` or `sudo -u`). "
                "Log in as the account directly (or over ssh), or start it by hand.")
            _manual(say, name, path, text, user, resume, wrote=True)
        else:
            say(f"`{shlex.join(command)}` failed (exit {code}: {detail}). The worker was not started. The unit is in place; look at it with `journalctl --user -u {name}`, fix the cause, then run: {resume}")
        return None
    state = ""
    for attempt in range(ACTIVE_TRIES):
        code, out = target.run(["systemctl", "--user", "is-active", name], True)
        state = out.strip()
        if code == 0 and state == "active":
            say(f"The worker is running as the user service {name} (`systemctl --user status {name}`).")
            problem = verify_delegation(target, name)
            if problem is None:
                say(f"Checked with the service manager: {name} is delegated (Delegate=yes), stops with KillMode=mixed, and its cgroup is where the worker's job groups are looked for.")
            else:
                say(f"WARNING: the delegation check FAILED: {problem}. The worker runs, but without a per-job cgroup: the machine page shows its stop bound UNQUALIFIED, and a job the "
                    f"space guard stops closes admission until the audited reset. A user service manager older than systemd 240 or a changed unit can cause this; see "
                    f"`systemctl --user show {name} -p Delegate -p KillMode -p ControlGroup`.")
            return started
        if attempt + 1 < ACTIVE_TRIES:
            target.sleep(ACTIVE_WAIT_SECONDS)
    say(f"The service {name} was started but is not active (it says: {state or 'nothing'}). It matters because the controller sees nothing from this machine until the worker runs. "
        f"See why with `journalctl --user -u {name}`, fix the cause, then run: {resume}")
    return None


def started_record(started: UnitStarted) -> dict[str, Any]:
    return {"name": started.name, "sha256": started.sha256}
