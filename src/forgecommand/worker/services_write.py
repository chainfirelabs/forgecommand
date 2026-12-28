"""FC-44h3b: setup writes a model host's restartable-services list to its own root-owned path, ``/etc/forgecommand-worker/machines/<machine id>/services.json``.

Setup itself never runs as root and never writes outside its own folder.  The file is therefore put in place with ``sudo``, after the person has seen the destination, the exact text and its
digest and said yes.  The copy that sudo makes is checked against the digest that was shown *after* it is in the root-owned folder (so a file swapped while the question was open can never
reach the destination), the destination is looked at again just before the move, and the result is read back with the same safe reader the worker uses.  Anything that does not match
fails closed: the old file stays, and the worker's own ``worker.json`` is left alone.

Every folder from the anchor down to the machine's own is examined without following links (a walk of no-follow descriptors).  A folder that already exists and is a link, is not a folder, is not
root-owned or can be written by anyone else is refused, never "repaired"; only missing folders are created, one at a time, parent first, and the whole chain is examined again just before the copy.
``sudo`` and every privileged tool are run by a verified absolute path from a fixed list of system folders (never through ``PATH``), with ``--`` before the operands and a minimal environment.
"""
from __future__ import annotations

import hashlib
import json
import os
import errno
import secrets
import shlex
import stat
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..terminal_input import confirm
from .services import MACHINE_SERVICES_ROOT, ServiceEntry, ServicesError, _read_checked, file_problem, load_services, machine_services_path

SERVICE_NAME = "model-server"
TRUSTED_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")      # the only places sudo and the privileged tools are looked for; never PATH
CLEAN_PATH = "/usr/bin:/bin"                                    # the whole environment the privileged commands get (besides what sudo itself sets)
TOOLS = ("env", "install", "sha256sum", "chmod", "mv", "rm")
Runner = Callable[[list[str], bool], tuple[int, str]]      # (argv, capture stdout) -> (exit code, stdout)


def run_command(argv: list[str], capture: bool) -> tuple[int, str]:
    """Run one command on the person's own terminal (so sudo can ask for a password); only the output of a digest check is captured.  The child gets a minimal environment, not setup's."""
    done = subprocess.run(argv, stdout=subprocess.PIPE if capture else None, text=True, check=False, env={"PATH": CLEAN_PATH, "LC_ALL": "C", "TERM": os.environ.get("TERM", "dumb")})
    return done.returncode, done.stdout or ""


class ToolRefused(Exception):
    """A privileged program could not be found or trusted; the message is plain words."""


@dataclass(frozen=True)
class ServicesTarget:
    """Where the list goes and how it is put there.  The defaults are the real system; tests inject a folder, an owner and a runner."""
    machines_root: str = MACHINE_SERVICES_ROOT
    owner_uid: int = 0
    anchor: str = "/"
    run: Runner = run_command
    trusted_dirs: tuple[str, ...] = TRUSTED_DIRS


def planned_bytes(endpoint: str, service: dict[str, str]) -> bytes:
    entry = {"name": SERVICE_NAME, "unit": service["unit"], "scope": service["scope"], "endpoint": endpoint, **({"container": service["container"]} if service.get("container") else {})}
    return (json.dumps({"schema_version": "1.0", "services": [entry]}, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _read_destination(path: str, target: ServicesTarget) -> bytes | None:
    """The destination's bytes read the way the worker reads it (judged and read through one descriptor), ``None`` when there is no file; raises when it cannot be trusted."""
    problem = file_problem(path, owner_uid=target.owner_uid, anchor=target.anchor)
    if problem is not None:
        raise ServicesError(problem)
    try:
        return _read_checked(Path(path), target.owner_uid).encode("utf-8")
    except FileNotFoundError:
        return None


def _who(owner_uid: int) -> str:
    return "root" if owner_uid == 0 else "the trusted account"


def _judge_folder(descriptor: int, shown: str, owner_uid: int) -> str | None:
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode):
        return f"{shown} is not a folder"
    if info.st_uid != owner_uid:
        return f"{shown} is not owned by {_who(owner_uid)}"
    if info.st_mode & 0o022:
        return f"{shown} can be changed by someone other than its owner"
    return None


def _inspect_folders(destination: str, target: ServicesTarget) -> tuple[list[str], str | None]:
    """Walk from the anchor down to the destination's folder with no-follow descriptors (each step opened relative to the one before, judged with ``fstat``).  Returns ``(missing, problem)``: the
    folders that do not exist yet (parent first, only ever a tail of the chain), or the plain reason an existing one cannot be trusted.  Nothing is created or changed here."""
    folder = Path(destination).parent
    try:
        parts = folder.relative_to(Path(target.anchor)).parts
    except ValueError:
        return [], f"{folder} is not under {target.anchor}"
    flags = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
    try:
        descriptor = os.open(os.path.realpath(target.anchor), flags)
    except OSError as exc:
        return [], f"{target.anchor} cannot be examined ({type(exc).__name__})"
    try:
        problem = _judge_folder(descriptor, str(target.anchor), target.owner_uid)
        if problem:
            return [], problem
        for index, part in enumerate(parts):
            shown = str(Path(target.anchor, *parts[: index + 1]))
            try:
                following = os.open(part, flags | os.O_NOFOLLOW, dir_fd=descriptor)
            except FileNotFoundError:
                return [str(Path(target.anchor, *parts[: later + 1])) for later in range(index, len(parts))], None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    return [], f"{shown} is a link or not a folder"
                return [], f"{shown} cannot be examined ({type(exc).__name__})"
            os.close(descriptor)
            descriptor = following
            problem = _judge_folder(descriptor, shown, target.owner_uid)
            if problem:
                return [], problem
        return [], None
    finally:
        os.close(descriptor)


@dataclass(frozen=True)
class Tools:
    sudo: str | None
    paths: dict[str, str]


def resolve_tool(name: str, target: ServicesTarget) -> str | None:
    """The absolute path of ``name`` in the first trusted folder that has it, or ``None`` when none does.  A program that is there but cannot be trusted (not a regular executable, not owned by the
    trusted account, or writable by anyone else - the program, the folder it is reached through, or the folder it really lives in) is refused, never skipped for a later one."""
    for folder in target.trusted_dirs:
        candidate = os.path.join(folder, name)
        if not os.path.lexists(candidate):
            continue
        try:
            real = os.path.realpath(candidate)
            for place in dict.fromkeys((folder, os.path.dirname(real))):
                info = os.stat(place)
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != target.owner_uid or info.st_mode & 0o022:
                    raise ToolRefused(f"the folder {place}, where {candidate} lives, is not owned by {_who(target.owner_uid)} or can be changed by someone else")
            info = os.stat(real)
        except OSError as exc:
            raise ToolRefused(f"{candidate} cannot be examined ({type(exc).__name__})") from exc
        if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
            raise ToolRefused(f"{candidate} is not an ordinary program")
        if info.st_uid != target.owner_uid or info.st_mode & 0o022:
            raise ToolRefused(f"{candidate} is not owned by {_who(target.owner_uid)} or can be changed by someone else")
        return candidate
    return None


def resolve_tools(target: ServicesTarget) -> Tools:
    """``sudo`` (``None`` when this machine has none) and every tool the commands use, each by a verified absolute path; raises ``ToolRefused`` in plain words."""
    where = ", ".join(target.trusted_dirs)
    paths: dict[str, str] = {}
    for name in TOOLS:
        found = resolve_tool(name, target)
        if found is None:
            raise ToolRefused(f"`{name}` was not found in {where}")
        paths[name] = found
    return Tools(resolve_tool("sudo", target), paths)


def _command(tools: Tools, name: str, args: list[str], *, privileged: bool) -> list[str]:
    """One privileged command as an exact argument list: ``<sudo> -- env -i PATH=... <tool> ...`` (just ``env -i ...`` for the person who is already root), tools by absolute path."""
    inner = [tools.paths["env"], "-i", f"PATH={CLEAN_PATH}", tools.paths[name], *args]
    return [tools.sudo, "--", *inner] if privileged and tools.sudo else inner


def _verify(destination: str, planned: bytes, expected: tuple[ServiceEntry, ...], target: ServicesTarget) -> str | None:
    """Read the destination back as the worker will; ``None`` when it is exactly the plan, else the plain reason."""
    missing, problem = _inspect_folders(destination, target)
    if problem is not None:
        return problem
    if missing:
        return f"{missing[0]} is not there"
    try:
        loaded = load_services(destination, owner_uid=target.owner_uid, anchor=target.anchor)
        data = _read_destination(destination, target)
    except (ServicesError, OSError, UnicodeDecodeError) as exc:
        return str(exc).rstrip(". ")
    if data is None:
        return f"{destination} is not there"
    if _digest(data) != _digest(planned):
        return f"{destination} holds a file with another digest ({_digest(data)}) than the one shown ({_digest(planned)})"
    if loaded != expected:
        return f"{destination} does not list exactly the service that was shown"
    return None


def _show_both(say: Callable[[str], None], destination: str, existing: bytes, planned: bytes) -> None:
    say(f"The file that is there now ({destination}, sha256 {_digest(existing)}):")
    say(_text(existing).rstrip("\n"))
    say(f"The file setup would write (sha256 {_digest(planned)}):")
    say(_text(planned).rstrip("\n"))


def _plan(machine_id: str, endpoint: str, service: dict[str, str], target: ServicesTarget) -> tuple[str, bytes, tuple[ServiceEntry, ...]]:
    expected = (ServiceEntry(SERVICE_NAME, service["unit"], service["scope"], endpoint, service.get("container") or None),)
    return f"{target.machines_root}/{machine_id}/services.json", planned_bytes(endpoint, service), expected


def services_problem(machine_id: str, endpoint: str, service: dict[str, str], target: ServicesTarget) -> str | None:
    """``None`` when this machine's own list is in place exactly as setup would write it (folders, file, owner and digest all read back the way the worker reads them), else the plain reason.  Used on
    resume: a progress record is a cursor, never proof that the file is there."""
    destination, planned, expected = _plan(machine_id, endpoint, service, target)
    return _verify(destination, planned, expected, target)


def write_machine_services(*, root: Path, machine_id: str, endpoint: str, service: dict[str, str], ask: Callable[[str], str], say: Callable[[str], None], target: ServicesTarget,
                           resume: str) -> bool:
    """Put this machine's services list in place.  ``True`` only when the destination was read back and is exactly the plan (or already was); otherwise the reason was said and nothing was left half done."""
    try:
        machine_services_path(machine_id)
    except ServicesError as exc:
        say(f"The services list was not written: {exc} Nothing was changed.")
        return False
    destination, planned, expected = _plan(machine_id, endpoint, service, target)
    missing, folder_problem = _inspect_folders(destination, target)
    if folder_problem is not None:
        say(f"The services list was not written: {folder_problem}. It matters because the worker trusts a list only under folders that nobody but root can change, and setup never changes or "
            f"\"repairs\" an existing folder with root's rights. Nothing was changed. Fix that folder as root, then run: {resume}")
        return False
    existing: bytes | None = None
    if not missing:
        try:
            existing = _read_destination(destination, target)
        except (ServicesError, OSError, UnicodeDecodeError) as exc:
            say(f"The services list was not written: what is at {destination} cannot be trusted ({exc}). It matters because the worker restarts only what a list it can trust names. "
                f"Nothing was changed. Fix or remove that file as root, then run: {resume}")
            return False
    if existing is not None and existing != planned:
        say(f"The services list was not written: {destination} already exists and differs from what setup would write. Setup never replaces a list it did not write, in case it names something you want kept.")
        _show_both(say, destination, existing, planned)
        say(f"Nothing was changed. Compare them; to use the new text, move the old file aside as root, then run: {resume}")
        return False
    if existing == planned:
        say(f"{destination} already holds exactly this list (sha256 {_digest(planned)}), so it was not written again.")
        problem = _verify(destination, planned, expected, target)
        if problem is not None:
            say(f"But reading it back as the worker does failed: {problem}. The worker's settings were not changed. Fix that as root, then run: {resume}")
            return False
        return True
    staged_name = ""
    try:
        descriptor, staged_name = tempfile.mkstemp(prefix=".services-staged-", dir=root)
        staged_name = os.path.abspath(staged_name)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(planned)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(staged_name, 0o600)
        try:
            checked = load_services(staged_name, owner_uid=os.getuid(), anchor=root)
        except ServicesError as exc:
            say(f"The services list was not written: the list setup built does not pass the worker's own check ({exc}). Nothing was changed. Report this; it is a fault in setup.")
            return False
        if checked != expected:
            say("The services list was not written: the list setup built does not read back as planned. Nothing was changed. Report this; it is a fault in setup.")
            return False
        return _install(destination=destination, staged=staged_name, planned=planned, existing=existing, expected=expected, missing=missing, ask=ask, say=say, target=target, resume=resume)
    finally:
        if staged_name:
            try:
                os.unlink(staged_name)
            except OSError:
                pass


class _Stopped(Exception):
    """A privileged command could not be run to its end (it would not start, or the person pressed Ctrl-C); the message says what, in plain words."""


def _install(*, destination: str, staged: str, planned: bytes, existing: bytes | None, expected: tuple[ServiceEntry, ...], missing: list[str], ask: Callable[[str], str],
             say: Callable[[str], None], target: ServicesTarget, resume: str) -> bool:
    digest = _digest(planned)
    try:
        tools = resolve_tools(target)
    except ToolRefused as exc:
        say(f"The services list was not written: {exc}. It matters because a root command is only run from a program that cannot have been swapped. Nothing was changed. "
            f"Fix that on this machine (as root), then run: {resume}")
        return False
    sudo = tools.sudo is not None
    temporary = f"{Path(destination).parent}/.services.json.{secrets.token_hex(6)}"

    def build(privileged: bool) -> tuple[list[list[str]], list[str], list[str], list[str], list[str], list[str]]:
        folders = [_command(tools, "install", ["-d", "-o", "root", "-g", "root", "-m", "0755", "--", folder], privileged=privileged) for folder in missing]      # one at a time, parent first
        # The copy is private (0600) until its digest has been checked, so a staged file swapped for a link to something secret is never readable by others; only then is it made 0644 and moved.
        return (folders, _command(tools, "install", ["-o", "root", "-g", "root", "-m", "0600", "--", staged, temporary], privileged=privileged),
                _command(tools, "sha256sum", ["--", temporary], privileged=privileged), _command(tools, "chmod", ["--", "0644", temporary], privileged=privileged),
                _command(tools, "mv", ["-f", "--", temporary, destination], privileged=privileged), _command(tools, "rm", ["-f", "--", temporary], privileged=privileged))
    folder_commands, copy, check, publish, move, remove = build(sudo)
    say(f"This machine's restartable-services list goes to {destination} (a root-owned file, so root has to put it there). It is the only file outside setup's own folder that setup writes.")
    say(f"The exact text (sha256 {digest}):")
    say(_text(planned).rstrip("\n"))
    commands = [*folder_commands, copy, check, publish, move]
    if not sudo:
        manual = build(False)
        manual_commands = [*manual[0], manual[1], manual[2], manual[3], manual[4]]
        say(f"sudo was not found on this machine. As root (for example from `su -` or your usual way of becoming root), run these commands, in this order. The text above is staged at {staged} "
            "for the copy command:")
        for command in manual_commands:
            say("    " + shlex.join(command))
        say(f"The sha256sum command prints the digest of the copy. Compare it with the digest shown above ({digest}); if it differs, stop and do not run the last two commands (remove {temporary} "
            f"as root with `{shlex.join(manual[5])}`), because the staged file was changed after you read it.")
        ask("Press Enter when you have run them and setup will read the file back ")
        problem = _verify(destination, planned, expected, target)
        if problem is not None:
            say(f"The services list is not in place: {problem}. The worker's settings were not changed. Run the commands again as root, then: {resume}")
            return False
        return True
    say("Setup will run these with sudo (it may ask for your password):")
    for command in commands:
        say("    " + shlex.join(command))
    if not confirm(ask, say, f"Install this file at {destination} with sudo? [y/N] "):
        say(f"Not confirmed, so nothing was written. When you are ready, run: {resume}")
        return False
    created = False         # True from the moment the copy command is started: a root-owned temporary may exist and is then removed on every way out

    def run(command: list[str], capture: bool = False, *, creates: bool = False) -> tuple[int, str]:
        nonlocal created
        created = created or creates
        try:
            return target.run(command, capture)
        except KeyboardInterrupt:
            raise _Stopped(f"Setup was interrupted while this command was running: {shlex.join(command)}. It may or may not have finished, and nothing more was run.") from None
        except OSError as exc:
            created = created and not creates
            raise _Stopped(f"This command could not be started ({exc.strerror or type(exc).__name__}): {shlex.join(command)}. Nothing more was run.") from exc

    try:
        for command in folder_commands:
            code, _out = run(command)
            if code != 0:
                say(f"A command failed (exit {code}): {shlex.join(command)}. Nothing was put in place. Fix that, then run: {resume}")
                return False
        again, folder_problem = _inspect_folders(destination, target)
        if folder_problem is not None or again:
            say(f"Nothing was copied: {folder_problem or f'{again[0]} is not there'}. It matters because the worker trusts a list only under folders that nobody but root can change. "
                f"Nothing was changed. Fix that as root, then run: {resume}")
            return False
        code, _out = run(copy, creates=True)
        if code != 0:
            say(f"A command failed (exit {code}): {shlex.join(copy)}. Nothing was put in place. Fix that, then run: {resume}")
            return False
        code, out = run(check, True)
        reported = out.split()[0] if code == 0 and out.split() else ""
        if reported != digest:
            say(f"The copy that sudo made does not match the text shown above (its digest was {reported or 'not available'}, not {digest}); the staged file may have been changed after you read it. "
                f"The old file was kept. Run again: {resume}")
            return False
        try:
            now = _read_destination(destination, target)
        except (ServicesError, OSError, UnicodeDecodeError) as exc:
            say(f"{destination} can no longer be trusted ({exc}), so it was left alone. Run again: {resume}")
            return False
        if now != existing:
            say(f"{destination} changed while setup was working, so it was left alone.")
            if now is not None:
                _show_both(say, destination, now, planned)
            say(f"Look at the file that is there, then run: {resume}")
            return False
        code, _out = run(publish)
        if code != 0:
            say(f"Making the checked copy readable failed (exit {code}). The old file was kept. Run again: {resume}")
            return False
        code, _out = run(move)
        if code != 0:
            say(f"The move into place failed (exit {code}). The old file was kept. Run again: {resume}")
            return False
        created = False         # the temporary is now the destination
        problem = _verify(destination, planned, expected, target)
        if problem is not None:
            say(f"The file was moved into place but reading it back failed: {problem}. The worker's settings were not changed. Inspect {destination} as root, then run: {resume}")
            return False
        return True
    except _Stopped as stopped:
        say(str(stopped))
        say(f"The worker's settings were not changed. Run again (it looks at what is there first): {resume}")
        return False
    finally:
        if created:
            _discard(remove, temporary, target, say)


def _discard(remove: list[str], temporary: str, target: ServicesTarget, say: Callable[[str], None]) -> None:
    """Remove the root-owned temporary copy, and say plainly if that did not work: the person must then remove it, and is told exactly how."""
    reason = ""
    try:
        code, _out = target.run(remove, False)
        if code != 0:
            reason = f"the command failed (exit {code})"
    except KeyboardInterrupt:
        reason = "it was interrupted"
    except OSError as exc:
        reason = f"the command could not be started ({exc.strerror or type(exc).__name__})"
    if reason:
        say(f"The temporary copy {temporary} could not be removed: {reason}. It is root-owned and holds only the list shown above, but it should not be left there. Remove it as root with: {shlex.join(remove)}")
    else:
        say(f"The temporary copy {temporary} was removed.")
