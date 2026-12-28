"""FC-BACKUP-SCHEDULE a: schedule backups on a source or workstation install with a systemd *user* timer.

``plan`` shows both unit files in full, where they go, the exact backup command and what the retention does, with a digest.  ``apply --confirm DIGEST`` re-plans, checks the digest, writes the
service and the timer (a different file already there is never replaced) and starts the timer through the person's own service manager.  ``list`` reads the unit files this root wrote; ``remove``
is planned and confirmed the same way and deletes only the two files this command wrote, never a backup.  Nothing here runs as root.  Every command goes through the injectable runner of
``worker.user_unit``, so tests never touch a real service manager.  The backup command the unit runs is the ordinary ``backup create --scheduled --keep N``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Mapping

from .config import Settings
from .errors import ConfigurationError, ConfirmationRequired
from .worker.user_unit import SAFE_PATH, UnitRefused, UnitTarget, _read_existing, _write_unit, unit_folder

NAME_PREFIX = "forgecommand-backup-"
MARKER = "# Written by `forgecommand backup schedule`"
EVERY = ("daily", "weekly")
AT_PATTERN = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])$")
KEEP_MIN, KEEP_MAX = 1, 365


class ScheduleRefused(ConfigurationError):
    code = "BACKUP_SCHEDULE_REFUSED"


def stable_launcher(env: Mapping[str, str] | None = None) -> Path | None:
    """The launcher the workstation service unit runs (``~/.local/bin/forgecommand``), from the same code that writes that unit; None when HOME is unusable."""
    from .workstation_setup import service_artifact_paths
    try:
        return service_artifact_paths(env)[0]
    except ConfigurationError:
        return None


def schedule_program(env: Mapping[str, str] | None = None) -> Path:
    """The stable launcher when it exists, because an upgrade re-points it; this release's own program only when there is no launcher (a source install)."""
    launcher = stable_launcher(env)
    if launcher is not None and launcher.is_file():
        return launcher
    return Path(sys.executable).parent / "forgecommand"


def default_target() -> UnitTarget:
    return UnitTarget(executable=schedule_program)


def schedule_name(root: Path) -> str:
    """One name per controller root: two roots on one account never share a unit."""
    return NAME_PREFIX + hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:10]


def _check_options(every: str, at: str, keep: int) -> None:
    if every not in EVERY:
        raise ScheduleRefused(f"--every must be one of {', '.join(EVERY)}; got {every!r}. Nothing was changed.")
    if AT_PATTERN.fullmatch(at) is None:
        raise ScheduleRefused(f"--at must be a 24-hour time written HH:MM, such as 03:00; got {at!r}. Nothing was changed.")
    if not KEEP_MIN <= keep <= KEEP_MAX:
        raise ScheduleRefused(f"--keep must be a whole number from {KEEP_MIN} to {KEEP_MAX}; got {keep}. Nothing was changed.")


def _refuse_root(target: UnitTarget) -> None:
    if target.uid() == 0:
        raise ScheduleRefused("This command schedules backups for your own account and will not run as root. Run it as the ordinary user that owns the controller, without sudo.")


def _safe(label: str, value: str) -> str:
    if SAFE_PATH.fullmatch(value) is None:
        raise ScheduleRefused(f"{label} is at {value}, which has characters a unit file cannot hold safely without special quoting. Only letters, digits and . _ / - are used; "
                              "choose a folder made of those (for the controller folder, with `--root`; for the backups, with `--dest`).")
    return value


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _paths(target: UnitTarget, name: str) -> tuple[Path, Path, Path]:
    folder = unit_folder(target)
    return folder, folder / f"{name}.service", folder / f"{name}.timer"


def _header(root: Path) -> str:
    return f"{MARKER} for the controller at {root}. Remove it with `forgecommand --root {root} backup schedule remove`."


def _service_text(root: Path, command: list[str]) -> str:
    """The service unit exactly as ``apply`` writes it; the upgrade plan re-renders it to tell an untouched unit from one edited by hand."""
    return (f"{_header(root)}\n[Unit]\nDescription=ForgeCommand scheduled backup ({root})\n\n[Service]\nType=oneshot\nExecStart={' '.join(command)}\nNoNewPrivileges=yes\nUMask=0077\n")


def _timer_text(root: Path, name: str, calendar: str) -> str:
    """The timer unit exactly as ``apply`` writes it."""
    return (f"{_header(root)}\n[Unit]\nDescription=ForgeCommand scheduled backup timer ({root})\n\n[Timer]\nOnCalendar={calendar}\nPersistent=true\nUnit={name}.service\n\n"
            "[Install]\nWantedBy=timers.target\n")


def header_line(root: Path) -> str:
    """The first line every unit written for ``root`` carries (``setup reset`` matches it to find this controller's units)."""
    return _header(root)


def render_unit(kind: str, root: Path, name: str, command: list[str] | str) -> str:
    """The unit text ``apply`` writes: ``kind`` is ``service`` (``command`` is the argument list) or ``timer`` (``command`` is the OnCalendar value)."""
    return _service_text(root, list(command)) if kind == "service" else _timer_text(root, name, str(command))


def unit_untouched(kind: str, root: Path, name: str, data: bytes) -> bool:
    """True when ``data`` is byte for byte a unit ``apply`` writes (the program, the folder and the calendar are read from it; nothing else may differ).
    ``setup reset`` removes a unit only while this holds, so a unit someone edited is kept."""
    text = data.decode("utf-8", "replace")
    if kind == "service":
        words = _exec_words(text)
        line = next((line for line in text.splitlines() if line.startswith("ExecStart=")), "")
        shaped = f" --root {root} backup create --scheduled --keep " in line
        return bool(words) and shaped and _service_text(root, words).encode() == data
    calendar = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("OnCalendar=")), "")
    return _period(calendar) is not None and _timer_text(root, name, calendar).encode() == data


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _systemctl(target: UnitTarget, *words: str, capture: bool = True) -> tuple[int, str]:
    return target.run(["systemctl", "--user", *words], capture)


def plan_schedule(root: Path, *, every: str = "daily", at: str = "03:00", keep: int = 7, dest: str | None = None, include_config: bool = False,
                  target: UnitTarget | None = None) -> dict[str, Any]:
    target = target or default_target()
    _refuse_root(target)
    _check_options(every, at, keep)
    root = Path(root).resolve()
    executable = target.executable()
    if not executable.is_file():
        raise ScheduleRefused(f"The forgecommand program was not found at {executable}, so the schedule would have nothing to run. Install ForgeCommand into the environment you are running it from, then plan again.")
    folder = Path(dest).expanduser().resolve() if dest else Path(Settings.from_root(root).runtime_dir) / "backups"
    command = [_safe("The forgecommand program", str(executable)), "--root", _safe("The controller folder", str(root)), "backup", "create", "--scheduled", "--keep", str(keep)]
    if dest:
        command += ["--dest", _safe("The backup folder", str(folder))]
    else:
        _safe("The backup folder", str(folder))
    if include_config:
        command.append("--include-config")
    name = schedule_name(root)
    unit_dir, service_path, timer_path = _paths(target, name)
    when = f"every day at {at}" if every == "daily" else f"every Monday at {at}"
    calendar = f"*-*-* {at}:00" if every == "daily" else f"Mon *-*-* {at}:00"
    service =_service_text(root, command)
    timer = _timer_text(root, name, calendar)
    retention = (f"Runs {when}. After each backup it keeps the newest {keep} scheduled backups in {folder}; backups you make yourself and pre-upgrade backups are never removed by the schedule. "
                 "If the computer was off at the scheduled time, the backup runs when it is next on. The copy off this machine is still yours to make.")
    core = {"name": name, "service_path": str(service_path), "timer_path": str(timer_path), "service": service, "timer": timer}
    return {"status": "PLAN", "name": name, "unit_folder": str(unit_dir), "service_path": str(service_path), "timer_path": str(timer_path), "command": shlex.join(command),
            "folder": str(folder), "retention": retention, "service_text": service, "timer_text": timer, "plan_digest": _digest(core),
            "next": [f"Nothing was changed. To schedule it, run: forgecommand --root {root} backup schedule apply --confirm {_digest(core)}"
                     + "".join(f" --{flag} {value}" for flag, value in (("every", every), ("at", at), ("keep", str(keep))))
                     + (f" --dest {folder}" if dest else "") + (" --include-config" if include_config else "")]}


def _check_plan(plan: dict[str, Any], confirm: str) -> None:
    if confirm != plan["plan_digest"]:
        raise ConfirmationRequired("The confirmation digest does not match this schedule plan (the options or the controller changed). Nothing was changed. Run `forgecommand backup schedule plan` with the same options again and confirm the digest it prints.")


def _unavailable(reason: str) -> ScheduleRefused:
    return ScheduleRefused("Your account's service manager (`systemctl --user`) is not available" + (f" ({reason.strip()[:200]})" if reason.strip() else "") +
                           ", so the timer cannot be set up and nothing was written. A timer needs a systemd user session: on a server, log in normally (not with `su`) or ask an administrator to enable "
                           "lingering for your account, then run this again. Otherwise run `forgecommand backup create --scheduled --keep N` from your own scheduler.")


def apply_schedule(root: Path, *, confirm: str, every: str = "daily", at: str = "03:00", keep: int = 7, dest: str | None = None, include_config: bool = False,
                   target: UnitTarget | None = None) -> dict[str, Any]:
    target = target or default_target()
    plan = plan_schedule(root, every=every, at=at, keep=keep, dest=dest, include_config=include_config, target=target)
    _check_plan(plan, confirm)
    unit_dir, service_path, timer_path = Path(plan["unit_folder"]), Path(plan["service_path"]), Path(plan["timer_path"])
    wanted = {service_path: plan["service_text"].encode(), timer_path: plan["timer_text"].encode()}
    try:
        existing = {path: _read_existing(path) for path in wanted}
    except UnitRefused as exc:
        raise ScheduleRefused(str(exc)) from exc
    for path, data in wanted.items():
        if existing[path] is not None and existing[path] != data:
            raise ScheduleRefused(f"A different file is already at {path}, so nothing was written. Look at it; if it is an earlier schedule for this controller, run `forgecommand backup schedule remove` "
                                  "first, then apply again with the new options.")
    code, output = _systemctl(target, "show-environment")
    if code != 0:
        raise _unavailable(output)
    for path, data in wanted.items():
        if existing[path] is None:
            _write_unit(unit_dir, path, data)
    steps = [("daemon-reload",), ("enable", "--now", f"{plan['name']}.timer")]
    for step in steps:
        code, output = _systemctl(target, *step)
        if code != 0:
            raise ScheduleRefused(f"`systemctl --user {' '.join(step)}` failed ({output.strip()[:200] or 'exit ' + str(code)}). The unit files are in place at {unit_dir}, "
                                  f"but the timer is not running. Fix the problem it names, then run `systemctl --user {' '.join(step)}` by hand, or remove the schedule with `forgecommand backup schedule remove`.")
    return {"status": "SCHEDULED", "name": plan["name"], "service_path": str(service_path), "timer_path": str(timer_path), "folder": plan["folder"], "retention": plan["retention"],
            "next": [f"See when it runs next: forgecommand --root {Path(root).resolve()} backup schedule list", "Check the first backup it makes with `forgecommand backup verify`, and copy backups off this machine yourself."]}


def _ours(path: Path, root: Path) -> bytes | None:
    """The file's bytes when it is a plain file this command wrote for this root; None when absent; a refusal when it is anything else."""
    try:
        data = _read_existing(path)
    except UnitRefused as exc:
        raise ScheduleRefused(str(exc)) from exc
    if data is None:
        return None
    if not data.startswith(f"{MARKER} for the controller at {root}.".encode()):
        raise ScheduleRefused(f"{path} was not written by `forgecommand backup schedule` for this controller, so it will not be touched. Nothing was changed.")
    return data


def _installed(root: Path, target: UnitTarget) -> tuple[str, Path, Path, bytes | None, bytes | None]:
    root = Path(root).resolve()
    name = schedule_name(root)
    _unit_dir, service_path, timer_path = _paths(target, name)
    return name, service_path, timer_path, _ours(service_path, root), _ours(timer_path, root)


def list_schedule(root: Path, *, target: UnitTarget | None = None, now: datetime | None = None) -> dict[str, Any]:
    target = target or default_target()
    result = _list(root, target)
    if result["status"] != "NOT_SCHEDULED":
        result.update(_health(Path(root).resolve(), target, result, now or datetime.now(UTC)))
    result.pop("service_text", None)
    return result


_FACT_LIMIT = 1_048_576


def _exec_words(service_text: str) -> list[str]:
    line = next((line.split("=", 1)[1] for line in service_text.splitlines() if line.startswith("ExecStart=")), "")
    try:
        return shlex.split(line)
    except ValueError:
        return []


def _period(calendar: str) -> tuple[timedelta, str] | None:
    """The schedule's period from its OnCalendar line, as ``apply`` writes it; None for a calendar this command does not write."""
    if re.fullmatch(r"\*-\*-\* \d\d:\d\d:00", calendar):
        return timedelta(days=1), "daily"
    if re.fullmatch(r"Mon \*-\*-\* \d\d:\d\d:00", calendar):
        return timedelta(days=7), "weekly"
    return None


def _newest_scheduled(folder: Path) -> datetime | None:
    """When the newest SCHEDULED backup in ``folder`` was made, from its manifest; read only, no verification (``backup verify`` does that)."""
    newest: datetime | None = None
    try:
        entries = list(folder.iterdir()) if folder.is_dir() else []
    except OSError:
        return None
    for entry in entries:
        manifest = entry / "manifest.json"
        if entry.is_symlink() or not entry.name.startswith("forgecommand-backup_") or not manifest.is_file():
            continue
        try:
            with open(manifest, "rb") as handle:
                body = json.loads(handle.read(_FACT_LIMIT))
            made = datetime.fromisoformat(str(body.get("created_at")))
        except (OSError, ValueError, AttributeError):
            continue
        if body.get("kind") == "SCHEDULED":
            made = made if made.tzinfo else made.replace(tzinfo=UTC)
            newest = made if newest is None or made > newest else newest
    return newest


def _health(root: Path, target: UnitTarget, listed: dict[str, Any], now: datetime) -> dict[str, Any]:
    """Whether scheduled backups are actually being made: the last run, the program the unit runs, and the age of the newest scheduled backup."""
    causes: list[str] = []
    name = listed["name"]
    code, output = _systemctl(target, "show", f"{name}.service", "--property=Result,ActiveState,ExecMainStatus")
    if code == 0:
        facts = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        outcome, state = facts.get("Result", ""), facts.get("ActiveState", "")
        if state == "failed" or outcome not in ("", "success"):
            causes.append(f"the last scheduled run failed (systemd: result {outcome or state}, exit status {facts.get('ExecMainStatus') or 'unknown'}); "
                          f"see `journalctl --user -u {name}.service`")
    words = _exec_words(listed.get("service_text", ""))
    if words and not Path(words[0]).is_file():
        causes.append(f"the program the schedule runs, {words[0]}, is missing (its release folder was removed); run `forgecommand upgrade plan` to point the schedule at this release")
    period = _period(listed.get("schedule", ""))
    if period is not None:
        length, word = period
        try:
            folder = Path(words[words.index("--dest") + 1]) if "--dest" in words else Path(Settings.from_root(root).runtime_dir) / "backups"
        except (ConfigurationError, IndexError):
            folder = None
        newest = None if folder is None else _newest_scheduled(folder)
        days = (2 * length).days
        if newest is not None and now - newest > 2 * length:
            causes.append(f"the newest scheduled backup was written more than {days} days ago (two {word} periods), on {newest.isoformat(timespec='minutes')}, in {folder}")
        elif newest is None and folder is not None:
            try:
                since = datetime.fromtimestamp(Path(listed["service_path"]).stat().st_mtime, UTC)
            except OSError:
                since = None
            if since is not None and now - since > 2 * length:
                causes.append(f"no scheduled backup was written in the last {days} days (two {word} periods) in {folder}, although the schedule was set up on "
                              f"{since.isoformat(timespec='minutes')}")
    return {"health": "DEGRADED" if causes else "HEALTHY", "causes": causes}


def schedule_diagnostic(root: Path, *, target: UnitTarget | None = None) -> tuple[str, str, str | None] | None:
    """``doctor``'s ``backup.schedule`` line: ``(status, reason, remediation)``, or None when no schedule (or no file this command wrote) is there."""
    try:
        listed = list_schedule(root, target=target)
    except ScheduleRefused:
        return None
    if listed["status"] == "NOT_SCHEDULED":
        return None
    if listed["health"] == "HEALTHY":
        return "HEALTHY", "scheduled backups are running", None
    return ("DEGRADED", "scheduled backups are not working: " + "; ".join(listed["causes"]),
            f"See `forgecommand --root {Path(root).resolve()} backup schedule list`, fix the cause it names, then check the next backup with `forgecommand backup verify`.")


def _list(root: Path, target: UnitTarget) -> dict[str, Any]:
    name, service_path, timer_path, service, timer = _installed(root, target)
    if service is None and timer is None:
        return {"status": "NOT_SCHEDULED", "name": name, "next": [f"Schedule one: forgecommand --root {Path(root).resolve()} backup schedule plan"]}
    timer_text = (timer or b"").decode("utf-8", "replace")
    service_text = (service or b"").decode("utf-8", "replace")
    calendar = next((line.split("=", 1)[1] for line in timer_text.splitlines() if line.startswith("OnCalendar=")), "unknown")
    command = next((line.split("=", 1)[1] for line in service_text.splitlines() if line.startswith("ExecStart=")), "unknown")
    result: dict[str, Any] = {"status": "SCHEDULED" if service is not None and timer is not None else "INCOMPLETE", "name": name, "service_path": str(service_path),
                              "timer_path": str(timer_path), "schedule": calendar, "command": command, "next_run": "unknown", "timer_state": "unknown",
                              "service_text": service_text}
    code, output = _systemctl(target, "show", f"{name}.timer", "--property=ActiveState,NextElapseUSecRealtime")
    if code == 0:
        facts = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        result["timer_state"] = facts.get("ActiveState", "unknown") or "unknown"
        result["next_run"] = facts.get("NextElapseUSecRealtime") or "unknown"
    if result["status"] == "INCOMPLETE":
        result["next"] = ["One of the two unit files is missing. Remove the schedule with `backup schedule remove`, then plan it again."]
    return result


def plan_remove(root: Path, *, target: UnitTarget | None = None) -> dict[str, Any]:
    target = target or default_target()
    _refuse_root(target)
    name, service_path, timer_path, service, timer = _installed(root, target)
    if service is None and timer is None:
        return {"status": "NOT_SCHEDULED", "name": name, "next": ["Nothing is scheduled for this controller, so there is nothing to remove."]}
    present = [str(path) for path, data in ((service_path, service), (timer_path, timer)) if data is not None]
    core = {"name": name, "remove": present, "sha256": [hashlib.sha256(data).hexdigest() for data in (service, timer) if data is not None]}
    digest = _digest(core)
    return {"status": "PLAN", "name": name, "will_stop_and_remove": present, "plan_digest": digest,
            "retention": "Your backups are not touched: removing the schedule only stops the timer and deletes these unit files.",
            "next": [f"Nothing was changed. To remove it, run: forgecommand --root {Path(root).resolve()} backup schedule remove --confirm {digest}"]}


def apply_remove(root: Path, *, confirm: str, target: UnitTarget | None = None) -> dict[str, Any]:
    target = target or default_target()
    plan = plan_remove(root, target=target)
    if plan["status"] != "PLAN":
        return plan
    _check_plan(plan, confirm)
    name = plan["name"]
    code, output = (0, "")
    if any(path.endswith(".timer") for path in plan["will_stop_and_remove"]):      # an incomplete schedule (service only) has no timer to stop
        code, output = _systemctl(target, "disable", "--now", f"{name}.timer")
    if code != 0:
        raise ScheduleRefused(f"`systemctl --user disable --now {name}.timer` failed ({output.strip()[:200] or 'exit ' + str(code)}), so the files were left in place. "
                              "Check that your service manager is running (`systemctl --user status`), then try again.")
    for path in plan["will_stop_and_remove"]:
        os.unlink(path)
    _systemctl(target, "daemon-reload")
    return {"status": "REMOVED", "name": name, "removed": plan["will_stop_and_remove"], "next": ["Your backups were not touched."]}


def release_units(root: Path, *, target: UnitTarget | None = None) -> list[dict[str, Any]]:
    """For the upgrade plan (read only): each backup service unit written for this root whose ExecStart runs a program other than the one a new schedule would.

    ``REWRITE`` when the file is still exactly what ``apply`` wrote (only the program changes); ``KEEP``, with the reason, when it was edited by hand or
    the new program is not usable.  The entry's ``sha256`` is the file as planned: the rewrite refuses a file that changed after that.
    """
    target = target or default_target()
    root = Path(root).resolve()
    folder = unit_folder(target)
    header = f"{MARKER} for the controller at {root}.".encode()
    try:
        paths = sorted(folder.glob(NAME_PREFIX + "*.service")) if folder.is_dir() else []
    except OSError:
        paths = []
    entries: list[dict[str, Any]] = []
    program: Path | None = None
    for path in paths:
        try:
            data = _read_existing(path)
        except UnitRefused:
            continue
        if data is None or not data.startswith(header):
            continue
        words = _exec_words(data.decode("utf-8", "replace"))
        program = program or target.executable()
        if not words or words[0] == str(program):
            continue
        entry = {"path": str(path), "action": "REWRITE", "from": words[0], "to": str(program), "sha256": _sha256(data), "reason": "it runs another release's program"}
        if _service_text(root, words).encode() != data:
            entry.update(action="KEEP", reason="it was changed since `backup schedule apply` wrote it; to update it, remove the schedule and plan it again")
        elif not program.is_file() or SAFE_PATH.fullmatch(str(program)) is None:
            entry.update(action="KEEP", reason=f"this release's program {program} is not a usable plain path, so the unit is left as it is")
        entries.append(entry)
    return entries


def rewrite_release_units(root: Path, entries: list[dict[str, Any]], *, target: UnitTarget | None = None) -> dict[str, list[str]]:
    """Part of the confirmed upgrade change: rewrite each planned ``REWRITE`` unit to run the new program, only while it is byte for byte as planned."""
    target = target or default_target()
    root = Path(root).resolve()
    rewritten: list[str] = []
    problems: list[str] = []
    for entry in entries:
        if entry.get("action") != "REWRITE":
            continue
        path = Path(entry["path"])
        try:
            data = _read_existing(path)
        except UnitRefused as exc:
            problems.append(str(exc))
            continue
        if data is None or _sha256(data) != entry["sha256"]:
            problems.append(f"{path} changed after the plan was made, so it was left as it is. Run `forgecommand upgrade plan` again to see it.")
            continue
        words = _exec_words(data.decode("utf-8", "replace"))
        _write_unit(path.parent, path, _service_text(root, [entry["to"], *words[1:]]).encode())
        rewritten.append(str(path))
    if rewritten:
        code, output = _systemctl(target, "daemon-reload")
        if code != 0:
            problems.append(f"`systemctl --user daemon-reload` failed ({output.strip()[:200] or 'exit ' + str(code)}). The backup units are rewritten; run "
                            "`systemctl --user daemon-reload` yourself so the next scheduled backup uses them.")
    return {"rewritten": rewritten, "problems": problems}
