"""Whether a catalog check program may run, decided from ``lstat`` alone (P8-04 b1a-1a; contract 13.2, 14.5, 14.8, 15.2 and 15.8).

A catalog check names a program file.  That file, every directory above it, every symbolic link on the way and the interpreter its first line names must be
owned by root and not group- or world-writable, and must lie under ``/usr``.  Nothing here follows a link: the walk reads each component with ``lstat`` and
``readlink`` and resolves ``..`` the way the kernel does (by popping the part of the path already walked), never with ``os.path.realpath``.

``resolve_and_inspect`` is pure apart from the three reads of the ``fs`` seam.  ``exec_command`` builds the shell text that runs the *resolved* paths, so neither
the kernel nor ``env`` resolves a link or a ``PATH`` lookup between the inspection and ``execve``.  Root on the host can still change any of these files; that is the
residual risk, stated in the plan, and no other account can.
"""
from __future__ import annotations

import os
import re
import shlex
import stat
from dataclasses import dataclass
from typing import Any, Protocol, Sequence

MAX_LINKS = 8
HEAD_BYTES = 256
ROOT_PREFIX = "/usr/"
ENV_PATH = "/usr/bin/env"
INTERPRETER_DIR = "/usr/bin"
_ENV_LINE = re.compile(r"#![ \t]*/usr/bin/env[ \t]+([A-Za-z0-9_][A-Za-z0-9._+-]{0,63})[ \t]*")
_DIRECT_LINE = re.compile(r"#![ \t]*(/[A-Za-z0-9._+/-]+)(?:[ \t]+([A-Za-z0-9._+=:,/-]{1,64}))?[ \t]*")
_PYTHON = re.compile(r"python[0-9.]*")
_OWNER_FIX = "make it owned by root and not group- or world-writable, or choose a program under /usr"


class FileSystem(Protocol):
    """The three reads this module makes; a test supplies a fake tree."""
    def lstat(self, path: str) -> Any: ...      # st_mode and st_uid; raises OSError (never follows a link)
    def readlink(self, path: str) -> str: ...
    def read_head(self, path: str, size: int) -> bytes: ...     # opened with O_RDONLY | O_NOFOLLOW


class RealFileSystem:
    def lstat(self, path: str) -> Any:
        return os.lstat(path)

    def readlink(self, path: str) -> str:
        return os.readlink(path)

    def read_head(self, path: str, size: int) -> bytes:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        try:
            return os.read(descriptor, size)
        finally:
            os.close(descriptor)


@dataclass(frozen=True)
class Resolved:
    path_given: str
    path_real: str
    interpreter_real: str | None
    interpreter_arg: str | None
    exec_name: str


@dataclass(frozen=True)
class Refused:
    words: str


def _shown(text: str) -> str:
    return text[:120].encode("ascii", "backslashreplace").decode("ascii")


def _normalised(path: str) -> bool:
    return path.startswith("/") and all(part not in ("", ".", "..") for part in path[1:].split("/")) and all(32 <= ord(char) < 127 for char in path)


def _walk(fs: FileSystem, path: str, label: str) -> tuple[str, Any] | Refused:
    """Resolve ``path`` (absolute, normalised, under /usr) to a real path and its lstat, checking every directory and link on the way."""
    remaining = path[1:].split("/")[::-1]       # a stack: the next component is last
    real: list[str] = []
    links = 0
    last_link = ""

    def current() -> str:
        return "/" + "/".join(real)

    def directory_problem(where: str) -> str | None:
        try:
            info = fs.lstat(where)
        except OSError as exc:
            return f"{where} cannot be inspected ({exc.strerror or 'error'}); {label} needs {path} to exist under /usr."
        if not stat.S_ISDIR(info.st_mode):
            return f"{where} is not a directory, so {path} cannot be reached; give the full path of the installed program."
        if info.st_uid != 0:
            return f"{where} is owned by uid {info.st_uid}, not root; {_OWNER_FIX}."
        if info.st_mode & 0o022:
            who = "its group" if info.st_mode & 0o020 and not info.st_mode & 0o002 else "everyone" if info.st_mode & 0o002 and not info.st_mode & 0o020 else "its group and everyone"
            return f"{where} is writable by {who}; {_OWNER_FIX} (a sticky bit does not make it safe)."
        return None

    problem = directory_problem("/")
    if problem:
        return Refused(problem)
    while remaining:
        part = remaining.pop()
        if part in ("", "."):
            continue
        if part == "..":
            if real:
                real.pop()
            if not real:
                return Refused(f"{last_link or path} leads to /, which is outside /usr; the check sandbox shows only /usr; name the program it points to instead (for example /usr/bin/mawk).")
            continue
        found = current().rstrip("/") + "/" + part
        if not real and part != "usr":
            return Refused(f"{last_link or path} leads to {found}{'/' + '/'.join(reversed(remaining)) if remaining else ''}, which is outside /usr; the check sandbox shows only /usr; "
                           "name the program it points to instead (for example /usr/bin/mawk).")
        try:
            info = fs.lstat(found)
        except OSError as exc:
            return Refused(f"{found} cannot be inspected ({exc.strerror or 'error'}); {label} must name an installed program under /usr, for example /usr/bin/example-tool.")
        if stat.S_ISLNK(info.st_mode):
            links += 1
            if links > MAX_LINKS:
                return Refused(f"{path} passes more than {MAX_LINKS} symbolic links (at {found}); name the program the links lead to instead.")
            if info.st_uid != 0:
                return Refused(f"The symbolic link {found} is owned by uid {info.st_uid}, not root; replace it with a root-owned link or name its target, a program under /usr, instead.")
            try:
                target = fs.readlink(found)
            except OSError as exc:
                return Refused(f"The symbolic link {found} cannot be read ({exc.strerror or 'error'}); name the program under /usr it points to instead.")
            if not target or "\x00" in target:
                return Refused(f"The symbolic link {found} has an unusable target; name the program under /usr it points to instead.")
            last_link = found
            if target.startswith("/"):
                real = []
            remaining.extend(reversed(target.split("/")))
            continue
        if remaining:
            problem = directory_problem(found)
            if problem:
                return Refused(problem)
        real.append(part)
    if not real:
        return Refused(f"{path} resolves to /, which is not a program.")
    where = current()
    return where, fs.lstat(where)


def _file_problem(where: str, info: Any, label: str) -> str | None:
    if not stat.S_ISREG(info.st_mode):
        return f"{where} is not a regular file; {label} must name an installed program file under /usr."
    if not info.st_mode & 0o111:
        return f"{where} has no execute permission; make it executable (and owned by root), or choose another program under /usr."
    if info.st_uid != 0:
        return f"{where} is owned by uid {info.st_uid}, not root; {_OWNER_FIX}."
    if info.st_mode & 0o022:
        who = "its group" if info.st_mode & 0o020 and not info.st_mode & 0o002 else "everyone" if info.st_mode & 0o002 and not info.st_mode & 0o020 else "its group and everyone"
        return f"{where} is writable by {who}; {_OWNER_FIX}."
    return None


def _inspect_file(fs: FileSystem, path: str, label: str) -> tuple[str, bytes] | Refused:
    if not path.startswith(ROOT_PREFIX) or not _normalised(path):
        if not _normalised(path):
            return Refused(f"{_shown(path)!r} is not a plain absolute path (no ., .., empty or unusual parts); give it the way an installer wrote it, for example /usr/bin/example-tool.")
        return Refused(f"{path} is outside /usr; check programs must be installed under /usr (for example /usr/local/bin); the check sandbox shows only /usr, "
                       "so a program elsewhere could not find its own files.")
    walked = _walk(fs, path, label)
    if isinstance(walked, Refused):
        return walked
    where, info = walked
    problem = _file_problem(where, info, label)
    if problem:
        return Refused(problem)
    try:
        head = fs.read_head(where, HEAD_BYTES)
    except OSError as exc:
        return Refused(f"{where} cannot be opened to read its first line ({exc.strerror or 'error'}); {label} must be a readable program file.")
    return where, head


def _python_hint(line: str) -> str:
    found = _PYTHON.search(line)
    return f" To run a Python program, name the interpreter as the program and the module as an argument: /usr/bin/{found.group(0)} -m <module>." if found else ""


def resolve_and_inspect(path: Any, *, fs: FileSystem | None = None) -> Resolved | Refused:
    """Decide whether the catalog program ``path`` may run; the refusal words name the component and the fix."""
    fs = fs or RealFileSystem()
    if not isinstance(path, str) or not path:
        return Refused("The program must be an absolute path under /usr, for example /usr/bin/example-tool.")
    if not path.startswith("/"):
        return Refused(f"{_shown(path)!r} is not an absolute path (it must start with /); the controller runs a check without searching for it, so give the full path, for example /usr/bin/example-tool.")
    inspected = _inspect_file(fs, path, "a check program")
    if isinstance(inspected, Refused):
        return inspected
    real, head = inspected
    if head[:4] == b"\x7fELF":
        return Resolved(path, real, None, None, path)
    if head[:2] != b"#!":
        return Refused(f"{real} is neither a compiled program nor a script that starts with #!; it would run through the host's fallback rules, which are not inspected. "
                       "Name a compiled program or a script with a #!/usr/bin/env NAME or #!/usr/... first line under /usr.")
    newline = head.find(b"\n")
    if newline < 0:
        return Refused(f"The first line of {real} does not end within {HEAD_BYTES} bytes, so its interpreter cannot be checked; shorten the #! line to an interpreter path under /usr.")
    try:
        line = head[:newline].decode("ascii")
    except UnicodeDecodeError:
        line = ""
    if not line or "\r" in line:
        return Refused(f"The first line of {real} is not plain text without a carriage return, so its interpreter cannot be checked; use #!/usr/bin/env NAME or #!/usr/... with unix line ends.")
    fixed = _ENV_LINE.fullmatch(line)
    arg: str | None = None
    if fixed:
        name = fixed.group(1)
        interpreter = f"{INTERPRETER_DIR}/{name}"
        exec_name = name
    else:
        direct = _DIRECT_LINE.fullmatch(line)
        if not direct or direct.group(1) == ENV_PATH or not _normalised(direct.group(1)) or not direct.group(1).startswith(ROOT_PREFIX):
            return Refused(f"{real} starts with {_shown(line)!r}, which is not allowed: the first line must be #!/usr/bin/env NAME (no options, no NAME=VALUE, NAME a plain name found in /usr/bin) "
                           f"or #!/ABSOLUTE/PATH [ONE-ARGUMENT] under /usr (not env).{_python_hint(line)}")
        interpreter, arg = direct.group(1), direct.group(2)
        exec_name = interpreter
    resolved = _inspect_file(fs, interpreter, "the interpreter")
    if isinstance(resolved, Refused):
        return Refused(f"{real} names the interpreter {interpreter}: {resolved.words}")
    interpreter_real, interpreter_head = resolved
    if interpreter_head[:4] != b"\x7fELF":
        return Refused(f"The interpreter {interpreter_real} named by {real} is itself a script (or not a compiled program); an interpreter must be a compiled program, "
                       f"so name the program it runs instead.{_python_hint(interpreter)}")
    return Resolved(path, real, interpreter_real, arg, exec_name)


def exec_argv(resolved: Resolved, argv: Sequence[str]) -> tuple[str, list[str]]:
    """What to execute over the resolved paths, as ``(executable, argument list)``; the list's first item is the program's own argv[0] (the given name, or the env NAME or interpreter path).

    No interpreter: ``(REAL, [GIVEN, ARGS...])``.  Interpreter: ``(INTERPRETER-REAL, [NAME-or-ABS, [INTERPRETER-ARG], SCRIPT-REAL, ARGS...])`` (what the kernel and ``env`` would have built,
    with the resolved paths).  Both the inline shell text (``exec_command``) and the Job runner's ``Popen`` (P8-04 b1a-2a) derive from this one place, so they agree."""
    rest = list(argv[1:])
    if resolved.interpreter_real is None:
        return resolved.path_real, [resolved.exec_name, *rest]
    middle = [resolved.interpreter_arg] if resolved.interpreter_arg else []
    return resolved.interpreter_real, [resolved.exec_name, *middle, resolved.path_real, *rest]


def exec_command(resolved: Resolved, argv: Sequence[str]) -> str:
    """The text for ``bash -c``: ``exec -a NAME REAL [INTERPRETER-ARG] [SCRIPT] ARGS...`` over the resolved paths, quoted so every argument reaches the program literally."""
    executable, arguments = exec_argv(resolved, argv)
    return shlex.join(["exec", "-a", arguments[0], executable, *arguments[1:]])


def normalised_under_usr(path: Any) -> bool:
    """True for a plain absolute path under ``/usr/`` (the shape ``_verify_record`` demands of the attested ``real`` and ``interpreter``)."""
    return isinstance(path, str) and path.startswith(ROOT_PREFIX) and _normalised(path)


def refusal_text(check_id: str, words: str) -> str:
    """The one wording for a stored catalog check whose program fails inspection, used by the run-time refusal and by ``doctor`` (P8-04 b1a-1b)."""
    return (f"The catalog check {check_id} cannot run: {words} To fix it, set it again with a program that is owned by root under /usr: "
            f"`forgecommand policy set check {check_id} -- PROGRAM [ARG ...]`, or remove it with `forgecommand policy set check {check_id} --remove`. "
            f"On the Admin page: Policies > Checks, find {check_id}, then choose Change (type such a program) or Remove.")


def catalog_problems(policy_body: Any, *, fs: FileSystem | None = None) -> list[tuple[str, str]]:
    """Every stored catalog check whose program fails inspection now, as ``(check id, refusal_text)`` in id order."""
    catalog = policy_body.get("check_catalog") if isinstance(policy_body, dict) else None
    checks = catalog.get("checks") if isinstance(catalog, dict) else None
    problems: list[tuple[str, str]] = []
    if not isinstance(checks, dict):
        return problems
    for check_id in sorted(k for k in checks if isinstance(k, str)):
        entry = checks[check_id]
        argv = entry.get("argv") if isinstance(entry, dict) else None
        inspected = resolve_and_inspect(argv[0] if isinstance(argv, list) and argv else None, fs=fs)
        if isinstance(inspected, Refused):
            problems.append((check_id, refusal_text(check_id, inspected.words)))
    return problems
