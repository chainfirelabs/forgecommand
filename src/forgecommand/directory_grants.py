"""Directory grants (FC-32.2): read-only directories that the agents of one work project may read.

A grant lets the agents of a work project **read** a directory on this machine, and everything under it.  It is the one place where the controller hands an agent files that are not part of the
project's own working copy, so every rule here fails closed.

* **Roots come from the host.**  Only a directory inside a root named in ``controller.json`` (``directory_grant_roots``, empty by default) can ever be granted.  The roots are read when the controller
  starts (``load_roots``): each one must be an absolute path to an existing directory reached without a symbolic link in any component, and none may be ``/``, the controller root, the workspace root,
  the home folder, a system directory, or lie above or below those.  They are never set from the web page, a settings import or an agent.
* **Read-only, recursive, nothing else.**  A grant has no mode and no depth: it is the directory and everything under it, mounted read-only.  Nothing is ever mounted for writing, and the only mount points
  are ``/grants/1`` to ``/grants/8`` (chosen here, in grant order), never a path a person or an agent names.
* **No link is ever followed.**  A path is checked and later opened by walking it one component at a time from ``/`` with ``O_DIRECTORY | O_NOFOLLOW`` (``open_directory``); a link in any component, or a
  component that is not a directory, refuses.  The sandbox gets the **open descriptor** (``--ro-bind-fd``), never a path, so a link swapped in after the check cannot redirect the mount, and the device and inode
  the controller saw at dispatch must be the ones the supervisor opens (``OpenedGrants``).
* **A person decides, once, in writing.**  A grant is created only by the owner of the work project (or an administrator, or the workstation) allowing a ``directory_access`` decision.  The grant row and the
  decision's answer are one transaction, and the path is checked again inside it.  A revoke is recorded once; steps already running keep what they were given, the next step does not get it.
* **Frozen into the step.**  When a step's packet is built, the live grants are frozen into it (``freeze``); at dispatch every one is checked again against the ledger, the roots and the filesystem
  (``recheck``), and a step that cannot be given them on its runtime is refused before anything is claimed.

This module touches no model, provider or product.  It writes only the grant ledger (through the callers' transactions) and reads the filesystem.
"""
from __future__ import annotations

import errno
import json
import os
import re
import secrets
import sqlite3
import stat
import subprocess
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any, Callable, Iterable, Mapping, Sequence

from .errors import ConductorError

MOUNT_ROOT = "/grants"
MAX_LIVE = 8
MAX_ROOTS = 16
MAX_PATH_BYTES = 400
MAX_WHY = 500
MAX_REASON = 500
MAX_READ_BYTES = 1024 * 1024
GRANT_ID = re.compile(r"^dg-[0-9a-f]{16}$")
MOUNT = re.compile(r"^/grants/([1-8])$")
FD_FLAG = "--ro-bind-fd"
FD_PLACEHOLDER = "@grant-fd:"
SOURCE = "directory_access"
SYSTEM_DIRECTORIES = ("/usr", "/etc", "/proc", "/sys", "/dev", "/boot", "/run", "/var", "/bin", "/sbin", "/lib", "/lib64", "/opt")
_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ_ONLY_WORDS = "Directories shared with this project are read-only. Nothing was written."
STILL_RUNNING_WORDS = "Steps already running keep reading it until they finish; the next step will not have it."

NO_ROOTS = ("No directory can be shared on this installation: the administrator has not allowed any (directory_grant_roots is empty). Nothing was requested. "
            "An administrator can allow a folder on the host with: forgecommand setup setting directory_grant_roots --add FOLDER.")
NOT_ABSOLUTE = "The path must be an absolute path such as /srv/example/data. Nothing was requested."


REPAIR_NEXT = "Run: forgecommand setup setting repair (it shows what it changes first), then restart the controller."


class DirectoryGrantError(ConductorError):
    """A directory grant was refused; the text says what failed, why it matters and what to do."""


class DirectoryGrantUnavailable(ConductorError):
    """A step carries directory grants that cannot be provided, so it must not start.  Shaped like ``skill_loading.CapabilityUnavailable`` so the dispatcher blocks the step the same way."""

    capability_type = "directory_grant"

    def __init__(self, grant_id: str, detail: str, *, kind: str = "grant", digest: str | None = None) -> None:
        self.capability_id, self.detail, self.kind, self.digest = str(grant_id)[:80], detail, kind, digest
        super().__init__(f"assigned directory unavailable: {self.capability_id}. {detail}")

    @property
    def headline(self) -> str:
        return f"assigned directory unavailable: {self.capability_id}"


# ====================================================================================================== paths
def components(path: Any) -> tuple[str, ...]:
    """The folder names of an absolute, already-normal path; ``DirectoryGrantError`` for anything else (relative, ``.`` or ``..``, an empty name, a trailing slash, a NUL, too long)."""
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        raise DirectoryGrantError(NOT_ABSOLUTE)
    try:
        size = len(path.encode("utf-8"))
    except UnicodeError:
        raise DirectoryGrantError("The path is not valid text, so it was refused. Nothing was requested.") from None
    if size > MAX_PATH_BYTES:
        raise DirectoryGrantError(f"The path is longer than {MAX_PATH_BYTES} bytes, so it was refused. Nothing was requested.")
    if path == "/":
        return ()
    parts = tuple(path[1:].split("/"))
    if any(part in {".", ".."} for part in parts):
        raise DirectoryGrantError("The path uses . or .. , which could lead somewhere else than it says, so it was refused. Give the full path without them. Nothing was requested.")
    if any(part == "" for part in parts):
        raise DirectoryGrantError("The path has an empty folder name (a doubled or trailing slash), so it was refused. Give the path in its plain form. Nothing was requested.")
    return parts


def _walk_error(path: str, part: str, directory_fd: int, exc: OSError) -> DirectoryGrantError:
    shown = path if len(path) <= 160 else path[:157] + "..."
    if exc.errno in {errno.ELOOP, errno.ENOTDIR, errno.EMLINK}:
        try:
            link = stat.S_ISLNK(os.lstat(part, dir_fd=directory_fd).st_mode)
        except OSError:
            link = False
        if link:
            return DirectoryGrantError(f"{shown} goes through a symbolic link ({part}). A link could lead an agent somewhere else than the folder you named, so it was refused. Give the real path. Nothing was requested.")
        return DirectoryGrantError(f"{shown} goes through {part}, which is not a directory. Give the path of a directory. Nothing was requested.")
    if exc.errno == errno.ENOENT:
        return DirectoryGrantError(f"{shown} does not exist on this machine, so it was refused. Check the path. Nothing was requested.")
    if exc.errno in {errno.EACCES, errno.EPERM}:
        return DirectoryGrantError(f"{shown} cannot be opened by the controller (permission denied), so it was refused. Nothing was requested.")
    return DirectoryGrantError(f"{shown} could not be opened ({exc.strerror or 'file error'}), so it was refused. Nothing was requested.")


def open_directory(path: str) -> int:
    """Open ``path`` by walking it from ``/`` one component at a time with ``O_DIRECTORY | O_NOFOLLOW`` and return the descriptor (the caller closes it).  A symbolic link in any component, a component
    that is not a directory, or a missing one raises ``DirectoryGrantError``.  No path is ever resolved by the kernel in one step, so a link cannot be followed."""
    parts = components(path)
    descriptor = os.open("/", _OPEN_FLAGS)
    try:
        for part in parts:
            try:
                following = os.open(part, _OPEN_FLAGS, dir_fd=descriptor)
            except OSError as exc:
                raise _walk_error(path, part, descriptor, exc) from None
            os.close(descriptor)
            descriptor = following
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def identity_of(descriptor: int) -> tuple[int, int]:
    """(device, inode) of an open descriptor."""
    details = os.fstat(descriptor)
    return int(details.st_dev), int(details.st_ino)


def inspect_directory(path: str) -> tuple[int, int]:
    """(device, inode) of a directory reached without following any link, or ``DirectoryGrantError``."""
    descriptor = open_directory(path)
    try:
        return identity_of(descriptor)
    finally:
        os.close(descriptor)


def _inside(path_parts: tuple[str, ...], root_parts: tuple[str, ...]) -> bool:
    return path_parts[:len(root_parts)] == root_parts


def _related(first: tuple[str, ...], second: tuple[str, ...]) -> bool:
    return _inside(first, second) or _inside(second, first)


inside = _inside        # (folder names compared as whole names; for the writable folders, which share these rules)
related = _related


# ====================================================================================================== roots (controller.json)
@dataclass(frozen=True)
class RootWords:
    """The words a configured folder's refusals use, so one set of rules serves the folders agents may read (``ROOT_WORDS``) and the folders the controller may write (``writable_folders``) with each one's own
    reason.  Every message names the key and the entry at fault and says what to do."""
    example: str
    top: str
    system: str
    protected: str


ROOT_WORDS = RootWords("/srv/example/shared", "which would share every file on this machine", "which agents must never read", "so agents could read the controller's own files, other projects or credentials")


def guard_list(protected: Sequence[tuple[str, str, bool]]) -> list[tuple[str, tuple[str, ...], bool]]:
    """The ``protected`` folders of ``load_roots`` as ``(name, folder names, whether below it is refused too)``; entries that are not absolute paths are left out."""
    return [(name, components(os.path.normpath(path)), both) for name, path, both in protected if isinstance(path, str) and path.startswith("/")]


def validate_root_path(item: Any, label: str, guarded: Sequence[tuple[str, tuple[str, ...], bool]], words: RootWords) -> tuple[str, ...]:
    """The per-folder rules of a configured folder (``label`` names the key and the entry): a string holding an absolute, plain path to an existing directory reached without a symbolic link; not ``/``, not a
    system directory or inside one, not a ``guarded`` folder or above or below one.  Returns its folder names; raises ``DirectoryGrantError`` naming the entry."""
    if not isinstance(item, str) or not item.strip():
        raise DirectoryGrantError(f"{label} must be a folder path. {REPAIR_NEXT}")
    try:
        parts = components(item)
    except DirectoryGrantError:
        raise DirectoryGrantError(f"{label} ({item!r}) must be an absolute path in its plain form (no ~, no . or .., no doubled or trailing slash), for example {words.example}. {REPAIR_NEXT}") from None
    if not parts:
        raise DirectoryGrantError(f"{label} is the filesystem root, {words.top}. Name a dedicated folder instead.")
    for system in SYSTEM_DIRECTORIES:
        if _inside(parts, components(system)):
            raise DirectoryGrantError(f"{label} ({item!r}) is a system directory or inside one ({system}), {words.system}. Name a dedicated folder elsewhere.")
    for name, other, both in guarded:
        if _inside(other, parts) or (both and _inside(parts, other)):
            raise DirectoryGrantError(f"{label} ({item!r}) is {name}{' or lies above or below it' if both else ' or a parent of it'}, {words.protected}. Name a separate folder.")
    try:
        inspect_directory(item)
    except DirectoryGrantError as exc:
        raise DirectoryGrantError(f"{label} ({item!r}) cannot be used: {str(exc).replace(' Nothing was requested.', '')} It must be an existing directory reached without any symbolic link. {REPAIR_NEXT}") from None
    return parts


def load_roots(value: Any, *, protected: Sequence[tuple[str, str, bool]]) -> tuple[str, ...]:
    """``directory_grant_roots`` from controller.json: absent means none.  Raises ``ConductorError`` (the caller turns it into a configuration error) naming the key and the root at fault.

    Each root must be a string holding an absolute, normal path to an existing directory reached without a symbolic link in any component; none may be ``/``, a system directory or inside one, or lie
    above or below any ``protected`` folder (``(name, absolute path, whether below it is refused too)``: the controller root and the workspace root, each as written and as resolved, and the home folder, which is refused only as itself or a parent); none may be listed twice."""
    if value is None:
        return ()
    if not isinstance(value, list):
        raise DirectoryGrantError('controller config directory_grant_roots must be a list of folder paths, for example ["/srv/example/shared"], or [] for none.')
    if len(value) > MAX_ROOTS:
        raise DirectoryGrantError(f"controller config directory_grant_roots lists more than {MAX_ROOTS} folders. Keep only the folders agents really need.")
    guarded = guard_list(protected)
    found: list[str] = []
    for index, item in enumerate(value):
        label = f"controller config directory_grant_roots[{index}]"
        validate_root_path(item, label, guarded, ROOT_WORDS)
        if item in found:
            raise DirectoryGrantError(f"{label} ({item!r}) is listed twice. List each folder once.")
        found.append(item)
    return tuple(found)


# ====================================================================================================== a request's path
@dataclass(frozen=True)
class Checked:
    """A path that passed every test now: the path, the configured root it lies in, and the device and inode of the directory that was opened."""
    path: str
    root: str
    dev: int
    ino: int


def root_of(path: str, roots: Iterable[str]) -> str | None:
    """The longest configured root that is ``path`` or contains it (compared as whole folder names), or ``None``."""
    parts = components(path)
    best: str | None = None
    for root in roots:
        if _inside(parts, components(root)) and (best is None or len(root) > len(best)):
            best = root
    return best


def check_path(path: Any, roots: Sequence[str]) -> Checked:
    """Everything that must hold for a directory to be granted: roots are configured, the path is plain, lies in a root, and is an existing directory reached without a link.  Raises ``DirectoryGrantError``."""
    if not roots:
        raise DirectoryGrantError(NO_ROOTS)
    components(path)
    root = root_of(path, roots)
    if root is None:
        raise DirectoryGrantError(f"{path} is not inside a folder the administrator allows for sharing, so it was refused. Nothing was requested. An administrator can allow its folder on the host with: forgecommand setup setting directory_grant_roots --add FOLDER.")
    inspect_directory(root)         # (the root itself is checked again: a link swapped in for a root, or a root that is gone, refuses every path under it)
    dev, ino = inspect_directory(path)
    return Checked(path, root, dev, ino)


# ====================================================================================================== mounts and descriptors
def refuse_system_path(path: str) -> None:
    """``/``, a system directory and anything inside one is never shared, whoever names it (the ledger's roots rule it out already; this is the last gate before a directory is opened)."""
    parts = components(path)
    if not parts:
        raise DirectoryGrantError("The filesystem root cannot be shared, so the step was not started.")
    for system in SYSTEM_DIRECTORIES:
        if _inside(parts, components(system)):
            raise DirectoryGrantError(f"{path} is a system directory or inside one ({system}), which is never shared, so the step was not started.")


@dataclass(frozen=True)
class GrantMount:
    """One frozen grant as the sandbox will see it: the ledger id, the host path, ``/grants/<n>``, and the device and inode the controller saw when it checked the directory."""
    grant_id: str
    path: str
    mount: str
    dev: int = 0
    ino: int = 0

    def to_config(self) -> dict[str, Any]:
        return {"grant_id": self.grant_id, "path": self.path, "mount": self.mount, "dev": self.dev, "ino": self.ino}

    @classmethod
    def from_config(cls, body: Any) -> "GrantMount":
        if (not isinstance(body, dict) or set(body) != {"grant_id", "path", "mount", "dev", "ino"} or not isinstance(body["grant_id"], str) or not GRANT_ID.fullmatch(body["grant_id"])
                or not isinstance(body["mount"], str) or not MOUNT.fullmatch(body["mount"])
                or any(isinstance(body[key], bool) or not isinstance(body[key], int) or body[key] < 1 for key in ("dev", "ino"))):
            raise DirectoryGrantError("A shared directory in the supervisor configuration is malformed, so the step was not started.")
        refuse_system_path(body["path"])
        return cls(body["grant_id"], body["path"], body["mount"], int(body["dev"]), int(body["ino"]))


def mounts_from_config(value: Any) -> tuple[GrantMount, ...]:
    """The strict reading of a list of mounts (``supervisor.json``): at most 8, mounts ``/grants/1``.. in order, no id or mount twice."""
    if value is None:
        return ()
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_LIVE:
        raise DirectoryGrantError("The shared directories in the supervisor configuration are not a list of one to eight, so the step was not started.")
    mounts = tuple(GrantMount.from_config(item) for item in value)
    if [item.mount for item in mounts] != [f"{MOUNT_ROOT}/{number}" for number in range(1, len(mounts) + 1)] or len({item.grant_id for item in mounts}) != len(mounts):
        raise DirectoryGrantError("The shared directories in the supervisor configuration are not numbered /grants/1.. in order without repeats, so the step was not started.")
    return mounts


def bind_arguments(grants: Iterable[GrantMount]) -> tuple[str, ...]:
    """The sandbox arguments for these grants: for each, ``--ro-bind-fd <placeholder> /grants/<n>``.  The placeholder is replaced by the number of an open descriptor when the sandbox is started
    (``OpenedGrants.substitute``); no path of a grant appears in an argument vector."""
    arguments: list[str] = []
    for grant in grants:
        match = MOUNT.fullmatch(grant.mount)
        if match is None:
            raise DirectoryGrantError("A shared directory has no valid mount point, so the sandbox was not built.")
        arguments.extend((FD_FLAG, f"{FD_PLACEHOLDER}{match.group(1)}", grant.mount))
    return tuple(arguments)


# The sandbox options the builders emit, with how many values each takes.  The vector is read the way the sandbox program reads it: an option takes exactly its values (even when a value is "--"), and the
# first "--" in option position starts the program.  An option that is not listed makes the vector unsafe, so a new or hidden option never passes by being unknown.
_OPTION_ARITY: dict[str, int] = {
    "--die-with-parent": 0, "--new-session": 0, "--clearenv": 0, "--unshare-user": 0, "--unshare-pid": 0, "--unshare-ipc": 0, "--unshare-uts": 0, "--unshare-cgroup": 0, "--unshare-net": 0,
    "--cap-drop": 1, "--proc": 1, "--dev": 1, "--tmpfs": 1, "--chdir": 1, "--dir": 1,
    "--ro-bind": 2, "--bind": 2, "--symlink": 2, "--setenv": 2, FD_FLAG: 2,
}
_PATH_BINDS = ("--ro-bind", "--bind")


def _sandbox_options(arguments: Sequence[str]) -> list[tuple[str, tuple[str, ...]]] | None:
    """The sandbox options of a vector as ``(option, values)``, up to the ``--`` that starts the program (the first element is the sandbox program itself); ``None`` when the vector is not in the
    shape the builders produce: an unknown option, a missing value, a word that is neither, or no ``--`` at all."""
    flat = list(arguments)
    index, found = 1, []
    while index < len(flat):
        word = flat[index]
        if word == "--":
            return found if index + 1 < len(flat) else None
        arity = _OPTION_ARITY.get(word)
        if arity is None or index + arity >= len(flat):
            return None
        found.append((word, tuple(flat[index + 1:index + 1 + arity])))
        index += 1 + arity
    return None


def _path_parts(path: str) -> tuple[str, ...] | None:
    """The folder names of an absolute path, whatever its length or form (``None`` for a relative one or one with a NUL): a source in a vector is compared, not validated."""
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        return None
    return tuple(part for part in os.path.normpath(path).split("/") if part)


def argv_is_safe(arguments: Sequence[str], grants: Iterable[GrantMount]) -> bool:
    """True only when the sandbox options of the argument vector mount exactly these grants, each by ``--ro-bind-fd`` at its own ``/grants/<n>``, and nothing else is at or under ``/grants``.  The options are
    read with each option's number of values (``_OPTION_ARITY``), so a "--" that is an option's value does not end them; an unknown option, or no program separator, is unsafe.  No path-based bind (``--ro-bind``,
    ``--bind``) may have a source that is, contains or lies inside a grant's directory (compared by folder names, and again after links are resolved), and no option value names a grant path.  What follows
    the separator is the program and its arguments (a terminal command may name a path under /grants/<n>).  A check made on every vector that carries a grant, where it is built and again where it is started."""
    shared = tuple(grants)
    options = _sandbox_options(arguments)
    if options is None:
        return False
    if [word for option, values in options if option == FD_FLAG for word in (option, *values)] != list(bind_arguments(shared)):
        return False
    granted = [(grant.path, _path_parts(grant.path), _path_parts(os.path.realpath(grant.path))) for grant in shared]
    for option, values in options:
        if option == FD_FLAG:
            continue
        for value in values:
            if value == MOUNT_ROOT or value.startswith(MOUNT_ROOT + "/") or value.startswith(FD_PLACEHOLDER):
                return False
            if any(path == value or path in value.split("=") for path, _parts, _real in granted):
                return False
        if option in _PATH_BINDS:
            source = values[0]
            seen = {_path_parts(source), _path_parts(os.path.realpath(source))}
            if None in seen:
                return False
            for _path, parts, real in granted:
                for known in (parts, real):
                    if known is None:
                        return False
                    if any(_inside(known, other) or _inside(other, known) for other in seen if other is not None):
                        return False
    return True


# ====================================================================================================== other filesystems mounted inside a grant
MOUNTINFO = "/proc/self/mountinfo"


def read_mountinfo() -> str:
    """The text of this process's mount table (a function of its own so tests can supply another source)."""
    with open(MOUNTINFO, encoding="utf-8", errors="surrogateescape") as handle:
        return handle.read()


def _unescape(field: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), field)


def mount_points(text: str) -> list[str]:
    """Every mount point named in the text of a mount table (the fifth field of a line, its octal escapes such as ``\\040`` decoded)."""
    found = []
    for line in text.splitlines():
        fields = line.split(" ")
        if len(fields) >= 5:
            found.append(_unescape(fields[4]))
    return found


def submounts(path: str, reader: Callable[[], str] | None = None) -> list[str]:
    """The mount points that lie strictly below ``path`` (compared by folder names).  A mount table that cannot be read raises ``DirectoryGrantError``: unknown means not shared."""
    try:
        text = (reader or read_mountinfo)()
    except (OSError, ValueError):
        raise DirectoryGrantError("The list of what is mounted on this machine could not be read, so it is not known whether another filesystem is mounted inside a shared directory, and the step was not started.") from None
    parts = _path_parts(path)
    if parts is None:
        raise DirectoryGrantError("The shared directory has no usable path, so the step was not started.")
    below = []
    for point in mount_points(text):
        other = _path_parts(point)
        if other is not None and len(other) > len(parts) and other[:len(parts)] == parts:
            below.append(point)
    return below


def refuse_submounts(path: str, reader: Callable[[], str] | None = None) -> None:
    """Refuse a directory with another filesystem mounted anywhere below it: the descriptor mount would carry that filesystem too, and what it holds was never looked at when the directory was allowed."""
    found = submounts(path, reader)
    if found:
        raise DirectoryGrantError(f"The directory {path} has another filesystem mounted inside it ({found[0]}), which would be shared with it, so the step was not started. "
                                  "A shared directory must not contain other mounts: unmount it, or ask the project's owner to share a directory without one.")


class OpenedGrants:
    """The granted directories, opened by the no-follow walk and checked to be the ones the controller saw (same device and inode).  Close it when the sandbox it was passed to has ended."""

    def __init__(self, descriptors: dict[str, int]) -> None:
        self._descriptors = descriptors

    @classmethod
    def open(cls, grants: Sequence[GrantMount], mountinfo: Callable[[], str] | None = None) -> "OpenedGrants":
        """Open every grant now.  Any link, missing directory, changed identity or filesystem mounted inside a directory raises ``DirectoryGrantError`` and leaves nothing open."""
        opened: dict[str, int] = {}
        try:
            for grant in grants:
                refuse_submounts(grant.path, mountinfo)
                descriptor = open_directory(grant.path)
                opened[grant.mount] = descriptor
                if (grant.dev, grant.ino) != identity_of(descriptor):
                    raise DirectoryGrantError(f"The shared directory {grant.path} is no longer the directory that was checked when the step was prepared (it was replaced), so the step was not started. "
                                              "Nothing was shared. Prepare the step again.")
        except BaseException:
            for descriptor in opened.values():
                os.close(descriptor)
            raise
        return cls(opened)

    @property
    def descriptors(self) -> tuple[int, ...]:
        return tuple(self._descriptors.values())

    def substitute(self, arguments: Sequence[str]) -> tuple[str, ...]:
        """The argument vector with each placeholder replaced by the descriptor number of its grant; any placeholder without an open grant, or a grant without a placeholder, raises."""
        used: set[str] = set()
        result: list[str] = []
        for item in arguments:
            if item.startswith(FD_PLACEHOLDER):
                mount = f"{MOUNT_ROOT}/{item[len(FD_PLACEHOLDER):]}"
                if mount not in self._descriptors:
                    raise DirectoryGrantError("The sandbox names a shared directory that was not opened, so the step was not started.")
                used.add(mount)
                result.append(str(self._descriptors[mount]))
            else:
                result.append(item)
        if used != set(self._descriptors):
            raise DirectoryGrantError("A shared directory was opened but the sandbox does not mount it, so the step was not started.")
        return tuple(result)

    def close(self) -> None:
        for descriptor in self._descriptors.values():
            try:
                os.close(descriptor)
            except OSError:
                pass
        self._descriptors = {}


# ====================================================================================================== reading through the controller (the ACP file callback)
class GrantReader:
    """Serves ``fs/read_text_file`` for paths under ``/grants/<n>``: no link is followed (each component is opened with ``O_NOFOLLOW``), only regular files are read, and every write is refused."""

    def __init__(self, grants: Sequence[GrantMount]) -> None:
        self.grants = tuple(grants)

    @staticmethod
    def handles(path: Any) -> bool:
        return isinstance(path, str) and (path == MOUNT_ROOT or path.startswith(MOUNT_ROOT + "/"))

    def _split(self, raw_path: Any) -> tuple[GrantMount, tuple[str, ...]]:
        if not self.handles(raw_path) or "\x00" in raw_path:
            raise DirectoryGrantError("That path is not a shared directory.")
        parts = PurePosixPath(raw_path).parts       # ("/", "grants", "1", ...)
        if len(parts) < 4 or any(part in {"", ".", ".."} for part in parts[3:]) or raw_path != "/" + "/".join(parts[1:]):
            raise DirectoryGrantError("The file path under a shared directory must be plain (no . or .. and no doubled slash).")
        mount = f"{MOUNT_ROOT}/{parts[2]}"
        for grant in self.grants:
            if grant.mount == mount:
                return grant, tuple(parts[3:])
        raise DirectoryGrantError("That shared directory is not available to this step.")

    def read_text(self, raw_path: str) -> str:
        grant, relative = self._split(raw_path)
        descriptor = open_directory(grant.path)
        try:
            if (grant.dev, grant.ino) != identity_of(descriptor):
                raise DirectoryGrantError("The shared directory was replaced since the step was prepared, so nothing was read.")
            for part in relative[:-1]:
                try:
                    following = os.open(part, _OPEN_FLAGS, dir_fd=descriptor)
                except OSError:
                    raise DirectoryGrantError("The path crosses a link or something that is not a folder, so it was not read.") from None
                os.close(descriptor)
                descriptor = following
            try:      # (looked at before it is opened: a pipe, a device or a socket is never opened, since opening a pipe waits for a writer)
                kind = os.stat(relative[-1], dir_fd=descriptor, follow_symlinks=False).st_mode
            except OSError as exc:
                raise DirectoryGrantError(f"The file could not be read: {exc.strerror or 'file error'}.") from None
            if not stat.S_ISREG(kind):
                raise DirectoryGrantError("The file is a link or not a regular file, so it was not read.")
            try:
                handle = os.open(relative[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=descriptor)
            except OSError as exc:
                if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                    raise DirectoryGrantError("The file is a link or not a regular file, so it was not read.") from None
                raise DirectoryGrantError(f"The file could not be read: {exc.strerror or 'file error'}.") from None
            try:
                if not stat.S_ISREG(os.fstat(handle).st_mode):      # (and again on the open file: it may have been replaced in between)
                    raise DirectoryGrantError("The file is not a regular file, so it was not read.")
                data = b""
                while len(data) <= MAX_READ_BYTES:
                    part = os.read(handle, min(65536, MAX_READ_BYTES + 1 - len(data)))
                    if not part:
                        break
                    data += part
                if len(data) > MAX_READ_BYTES:
                    raise DirectoryGrantError("The file is larger than the read limit, so it was not read.")
                try:
                    return data.decode("utf-8")
                except UnicodeDecodeError:
                    raise DirectoryGrantError("The file is not text, so it was not read.") from None
            finally:
                os.close(handle)
        finally:
            os.close(descriptor)

    @staticmethod
    def refuse_write(_raw_path: Any = None) -> None:
        raise DirectoryGrantError(READ_ONLY_WORDS)


# ====================================================================================================== the sandbox tool
_FD_BINDS_SEEN: set[str] = set()


def bwrap_supports_descriptor_binds(bwrap: str = "/usr/bin/bwrap") -> bool:
    """Whether the sandbox program can mount an open descriptor (``--ro-bind-fd``).  Asked of the program's own help text; unknown or failing means no (the step is then refused).  A yes is remembered for
    the life of the process; a no is asked again next time (the program may have been updated)."""
    if bwrap in _FD_BINDS_SEEN:
        return True
    try:
        done = subprocess.run([bwrap, "--help"], stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False, env={"PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.SubprocessError):
        return False
    found = FD_FLAG.encode() in (done.stdout + done.stderr)
    if found:
        _FD_BINDS_SEEN.add(bwrap)
    return found


# ====================================================================================================== the ledger
def _stamp(clock: Callable[[], datetime]) -> str:
    return clock().astimezone(UTC).isoformat(timespec="seconds")


def new_id() -> str:
    return "dg-" + secrets.token_hex(8)


def project_of_task(connection: sqlite3.Connection, task_id: str) -> str | None:
    """The work project a step belongs to (its plan's request is linked to the project), or ``None`` for a step outside any work project."""
    row = connection.execute("SELECT wr.work_project_id FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id JOIN work_project_requests wr ON wr.request_id=l.request_id "
                             "WHERE pn.task_id=? ORDER BY wr.linked_at, wr.request_id LIMIT 1", (task_id,)).fetchone()
    return None if row is None else str(row[0])


MAX_NAME = 60
_NAME_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})      # (controls, format characters such as the bidirectional controls, and the line and paragraph separators)
NAME_WORDS = f"The name must be 1 to {MAX_NAME} characters of text with no control characters. Nothing was allowed."
MEMORY_WITHOUT_REMOTE = "Keeping the copy in memory only applies when managed machines may use a copy of this folder. Nothing was allowed."
FROZEN_KEYS_OLD = frozenset({"grant_id", "path", "mount"})      # (a packet frozen before schema 95, retried after the upgrade)
FROZEN_KEYS = FROZEN_KEYS_OLD | {"name", "remote_ok", "require_memory"}


def _clean_name(text: str) -> str:
    return "".join(character for character in text if unicodedata.category(character) not in _NAME_REFUSED_CATEGORIES).strip()


def check_name(value: Any, taken: Iterable[str]) -> str:
    """A person's name for a grant: text, 1 to 60 characters once trimmed, no control, format or separator characters, and not the name of another live grant of the project
    (compared case-insensitively).  Returns the trimmed name; raises ``DirectoryGrantError`` with plain words."""
    if not isinstance(value, str):
        raise DirectoryGrantError(f"The name must be text. {NAME_WORDS}")
    name = value.strip()
    if not 1 <= len(name) <= MAX_NAME or any(unicodedata.category(character) in _NAME_REFUSED_CATEGORIES for character in name):
        raise DirectoryGrantError(NAME_WORDS)
    if name.casefold() in {str(other).casefold() for other in taken}:
        raise DirectoryGrantError(f"Another directory of this project is already named {name}. Choose a different name. Nothing was allowed.")
    return name


def default_name(path: str, taken: Iterable[str]) -> str:
    """The name a grant gets when the person gives none: the folder's last path component, made valid and cut to 60 characters, then "-2", "-3" and so on until no live grant of the project has it."""
    used = {str(other).casefold() for other in taken}
    base = _clean_name(PurePosixPath(str(path)).name)[:MAX_NAME].strip() or "folder"
    candidate, number = base, 1
    while candidate.casefold() in used:
        number += 1
        suffix = f"-{number}"
        candidate = base[:MAX_NAME - len(suffix)] + suffix
    return candidate


def live_names(connection: sqlite3.Connection, work_project_id: str) -> list[str]:
    return [str(row[0]) for row in connection.execute("SELECT name FROM project_path_grants WHERE work_project_id=? AND revoked_at IS NULL AND name IS NOT NULL", (work_project_id,))]


def _field(row: Mapping[str, Any], key: str) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError):
        return None


def mounts_for(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The frozen form of live grant rows (already in grant order): ``{grant_id, path, mount, name, remote_ok, require_memory}`` (``name`` is ``None`` for a grant that has none)."""
    return [{"grant_id": str(row["grant_id"]), "path": str(row["path"]), "mount": f"{MOUNT_ROOT}/{number}",
             "name": None if _field(row, "name") is None else str(_field(row, "name")), "remote_ok": bool(_field(row, "remote_ok")), "require_memory": bool(_field(row, "require_memory"))}
            for number, row in enumerate(rows, start=1)]


def live_rows(connection: sqlite3.Connection, work_project_id: str) -> list[sqlite3.Row]:
    return connection.execute("SELECT * FROM project_path_grants WHERE work_project_id=? AND revoked_at IS NULL ORDER BY granted_at, grant_id", (work_project_id,)).fetchall()


def local_only(items: Sequence[Mapping[str, Any]]) -> list[Any]:
    """RC-FB: the grants, live rows or frozen items, that no person approved for remote use (``remote_ok`` off or missing), in their order."""
    return [item for item in items if not _field(item, "remote_ok")]


def local_only_rows(connection: sqlite3.Connection, task_id: str) -> list[sqlite3.Row]:
    """RC-FB: the live grants of the step's work project that no person approved for remote use (``remote_ok`` off), in grant order; ``[]`` for a step outside any work project."""
    project = project_of_task(connection, task_id)
    return [] if project is None else local_only(live_rows(connection, project))


def has_live(connection: sqlite3.Connection, task_id: str) -> bool:
    """RC-FB: whether the step's project has a live grant without ``remote_ok``, so the step is kept for this machine.  One such grant is enough: a project with mixed grants stays here."""
    return bool(local_only_rows(connection, task_id))


COPY_ANYWHERE = "copy"
COPY_IN_MEMORY = "memory"


def copy_need(connection: sqlite3.Connection, task_id: str) -> str | None:
    """RC-F3b: what another machine must offer to take the step's folders as copies, read like ``freeze`` (read only).  ``COPY_IN_MEMORY`` when one of them may only be copied into
    memory, ``COPY_ANYWHERE`` when every one is approved for remote use and none requires memory, ``None`` when the step has no folder or has one kept for this machine (``has_live``)."""
    items = freeze(connection, task_id)
    if not items or local_only(items):
        return None
    return COPY_IN_MEMORY if any(item["require_memory"] for item in items) else COPY_ANYWHERE


def omission_words(folder: str, omitted: Mapping[str, int]) -> str:
    """RC-FB (R54 Part 3): the fallback words for a folder whose snapshot left something out (``omitted``: ``{"links": 2, "special files": 1}``, counts above zero only are named).  The step
    waits for this machine; it is never sent with part of the folder."""
    singular = {"links": "link", "special files": "special file", "mount points": "mount point"}
    parts = [f"{count} {kind if count != 1 else singular.get(kind, kind)}" for kind, count in omitted.items() if count > 0]
    found = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1] if parts else "files"
    return f"The shared folder {str(folder)[:MAX_NAME]} has {found}, which can't be copied to another machine, so this step waits for this machine."


def freeze(connection: sqlite3.Connection, task_id: str) -> list[dict[str, str]]:
    """The live grants of the step's work project, for the task packet (``[]`` when it has none, in which case the packet carries no key).  A project that is archived or deleted freezes none."""
    project = project_of_task(connection, task_id)
    if project is None:
        return []
    state = connection.execute("SELECT state FROM work_projects WHERE work_project_id=?", (project,)).fetchone()
    if state is None or state[0] in {"ARCHIVED", "DELETED"}:
        return []
    return mounts_for(live_rows(connection, project))


def _frozen_item_ok(item: Any) -> bool:
    """One frozen grant in either shape: the three keys a packet had before schema 95, or the six it has since (a name that is text or null, two true-or-false flags).  Nothing else."""
    if not isinstance(item, dict) or set(item) not in (FROZEN_KEYS_OLD, FROZEN_KEYS) or not all(isinstance(item[key], str) for key in FROZEN_KEYS_OLD):
        return False
    if set(item) == FROZEN_KEYS_OLD:
        return True
    return (item["name"] is None or isinstance(item["name"], str)) and type(item["remote_ok"]) is bool and type(item["require_memory"]) is bool


def frozen_mounts(packet: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The packet's frozen grants, strictly read.  A packet that carries the key in any other shape raises ``DirectoryGrantUnavailable`` (never read loosely)."""
    value = packet.get("directory_grants")
    if value is None:
        return []
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_LIVE or not all(_frozen_item_ok(item) for item in value):
        raise DirectoryGrantUnavailable("unreadable", "The step was prepared with a list of shared directories that cannot be read, so it was not started. Retry it so it is prepared again.", kind="unreadable")
    if ([item["mount"] for item in value] != [f"{MOUNT_ROOT}/{number}" for number in range(1, len(value) + 1)] or len({item["grant_id"] for item in value}) != len(value)
            or any(GRANT_ID.fullmatch(item["grant_id"]) is None for item in value)):
        raise DirectoryGrantUnavailable("unreadable", "The step was prepared with shared directories that are not numbered in order, so it was not started. Retry it so it is prepared again.", kind="unreadable")
    return [dict(item) for item in value]


def refuse_unsupported(packet: Mapping[str, Any], where: str, machine: str | None = None) -> None:
    """A step whose packet carries directory grants on a runtime that cannot bind them (another machine, the pane transport, a worker service, a cluster pod, an environment preview) does not start:
    never silently without them.  Nothing has been claimed when this runs."""
    found = frozen_mounts(packet)
    if found and machine:
        folder = found[0].get("name") or found[0]["grant_id"]      # (R54: the folder's name when it has one, else its id; a name is at most 60 characters)
        raise DirectoryGrantUnavailable(found[0]["grant_id"], f"The step would run on {machine[:60]}, and the shared folder {folder[:MAX_NAME]} cannot be copied there (it is not approved for remote use, or that machine takes no folders), so the step was not started without it. "
                                        "Run the step on this machine, or remove the folder from the step.", kind="runtime")
    if found:
        raise DirectoryGrantUnavailable(found[0]["grant_id"], f"The step would run {where}, and shared directories are read only by work on this machine's sandboxed agent, so the step was not started without them. "
                                        "Run the step on this machine, or ask the project's owner to revoke the directory.", kind="runtime")


def refuse_environment_packet(packet: Mapping[str, Any]) -> None:
    """An environment preview never carries a grant (its packet is built without one); a packet that does fails closed."""
    refuse_unsupported(packet, "as an environment preview")


class DirectoryGrants:
    """The grant ledger and the rules around it.  ``roots`` returns the configured roots (read when needed, so a saved change reaches the next step without a restart)."""

    def __init__(self, db: Any, roots: Callable[[], Sequence[str]], decisions: Any, clock: Callable[[], datetime] | None = None, mountinfo: Callable[[], str] | None = None) -> None:
        self.db = db
        self._mountinfo = mountinfo
        self._roots = roots
        self.decisions = decisions
        self._clock = clock or (lambda: datetime.now(UTC))

    @property
    def roots(self) -> tuple[str, ...]:
        return tuple(self._roots())

    # ---- reads
    def _who(self, principal_id: Any) -> Any:
        """A name for a recorded actor: the account's name when the actor is a person's device, "the workstation" for the local operator, else the recorded id (an automation principal's own name)."""
        if not isinstance(principal_id, str):
            return principal_id
        from . import accounts as accounts_module
        try:
            found = accounts_module.account_of_principal(self.db, principal_id)
        except sqlite3.Error:
            found = None
        if found:
            return str(found["name"])
        return "the workstation" if principal_id.startswith("local:") else principal_id

    def _render(self, row: Mapping[str, Any]) -> dict[str, Any]:
        return {"grant_id": str(row["grant_id"]), "path": str(row["path"]), "state": "revoked" if row["revoked_at"] else "live", "granted_by": self._who(str(row["granted_by"])), "granted_at": str(row["granted_at"]),
                "decision_id": str(row["decision_id"]), "revoked_at": row["revoked_at"], "revoked_by": self._who(row["revoked_by"]), "revoke_reason": row["revoke_reason"],
                "name": row["name"], "remote_ok": bool(row["remote_ok"]), "remote_ok_by": self._who(row["remote_ok_by"]), "remote_ok_at": row["remote_ok_at"], "require_memory": bool(row["require_memory"])}

    def suggested_name(self, work_project_id: str, path: Any) -> str | None:
        """The name the owner's Allow form starts with for a requested path (the default a grant gets when no name is given), or ``None`` when the path is not text."""
        if not isinstance(path, str):
            return None
        with self.db.transaction(immediate=False) as connection:
            return default_name(path, live_names(connection, work_project_id))

    def list_for(self, work_project_id: str) -> dict[str, Any]:
        """Live grants (in grant order) and revoked ones (newest first) of one work project; the caller has judged that the reader may read the project."""
        with self.db.transaction(immediate=False) as connection:
            rows = connection.execute("SELECT * FROM project_path_grants WHERE work_project_id=? ORDER BY granted_at, grant_id", (work_project_id,)).fetchall()
        live = [self._render(row) for row in rows if not row["revoked_at"]]
        revoked = [self._render(row) for row in reversed(rows) if row["revoked_at"]]
        configured = bool(self.roots)
        return {"work_project_id": work_project_id, "available": configured, "live": live, "revoked": revoked, "limit": MAX_LIVE,
                "read_only": True, "note": "Agents of this project can read these directories and everything under them, read-only." if live else None,
                "unavailable_reason": None if configured else NO_ROOTS.replace(" Nothing was requested.", "")}

    def get(self, grant_id: str) -> dict[str, Any] | None:
        rows = self.db.query("SELECT * FROM project_path_grants WHERE grant_id=?", (grant_id,))
        return self._render(rows[0]) if rows else None

    def facts(self, grant_id: str) -> dict[str, Any]:
        found = self.get(grant_id)
        return {"grant_id": grant_id, "state": None if found is None else found["state"]}

    # ---- asking
    def check_request(self, connection: sqlite3.Connection, work_project_id: str, path: Any) -> Checked:
        """Every test a request must pass before a decision exists (and again, for the same path, when it is approved).  Raises ``DirectoryGrantError``; nothing is written."""
        row = connection.execute("SELECT state FROM work_projects WHERE work_project_id=?", (work_project_id,)).fetchone()
        if row is None or row[0] == "DELETED":
            raise DirectoryGrantError("That project is not known, so no directory was requested.")
        if row[0] == "ARCHIVED":
            raise DirectoryGrantError("This project is archived, so it takes no new directory. Unarchive it first. Nothing was requested.")
        checked = check_path(path, self.roots)
        live = live_rows(connection, work_project_id)
        for grant in live:
            if checked.path == grant["path"]:
                raise DirectoryGrantError(f"{checked.path} is already allowed for this project. Nothing was requested.")
            if _inside(components(checked.path), components(str(grant["path"]))):
                raise DirectoryGrantError(f"{checked.path} is already readable through {grant['path']}, which is allowed for this project. Nothing was requested.")
        if len(live) >= MAX_LIVE:
            raise DirectoryGrantError(f"This project already has {MAX_LIVE} directories, the most it can have. Revoke one first. Nothing was requested.")
        return checked

    def request(self, work_project_id: str, path: Any, why: Any, who: str, *, origin: str, actor: str, task_id: str | None = None) -> dict[str, Any]:
        """A member's or an agent's request: validate the path, and only then create the ``directory_access`` decision (with its first event).  An invalid request creates nothing.
        ``origin`` is ``person`` or ``agent``; ``who`` names the person in the decision's words only (an account name or "A person") and is ignored for an agent.  ``actor`` is
        what the audit row records: the person's principal in ledger form, or the system word ``agent``."""
        reason = "" if why is None else why
        if not isinstance(reason, str) or len(reason) > MAX_WHY or "\x00" in reason:
            raise DirectoryGrantError(f"The reason must be text of at most {MAX_WHY} characters. Nothing was requested.")
        with self.db.transaction() as connection:
            checked = self.check_request(connection, work_project_id, path)
            for waiting in connection.execute("SELECT d.recommended_json FROM decisions d WHERE d.work_project_id=? AND d.source=? AND "
                                              "(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1)='PENDING'", (work_project_id, SOURCE)).fetchall():
                if json.loads(str(waiting[0])).get("path") == checked.path:
                    raise DirectoryGrantError(f"{checked.path} is already waiting for the owner's answer. Nothing more was requested.")
            decision_id = self.decisions.create_directory_request(connection, work_project_id, checked.path, who="An agent" if origin == "agent" else who, why=reason,
                                                                  agent=origin == "agent", task_id=task_id)
            self.db.audit(connection, actor=actor, event_type="DIRECTORY_REQUESTED", reason="a read-only directory was asked for; nothing is allowed until the owner answers",
                          controller_version=_version(), policy_version=POLICY, details={"work_project_id": work_project_id, "decision_id": decision_id, "origin": origin, "root": checked.root},
                          correlation={"outcome_class": "SUCCEEDED"})
        return {"decision_id": decision_id, "path": checked.path, "state": "PENDING",
                "message": "Asked. Nothing is shared until the project's owner allows it. Steps that start after that can read it, read-only."}

    def prepare_agent_request(self, task_id: str, path: Any, why: Any) -> Callable[[], dict[str, Any]]:
        """An agent's request, in two steps so that an invalid one creates nothing: this checks that the step is in a work project that takes a directory and that the path passes every test (read only), and
        returns the call that records the request.  Raises ``DirectoryGrantError`` with plain words."""
        if not isinstance(why, str) or len(why) > MAX_WHY or "\x00" in why:
            raise DirectoryGrantError(f"The reason must be text of at most {MAX_WHY} characters. Nothing was requested.")
        with self.db.transaction(immediate=False) as connection:
            project = project_of_task(connection, task_id)
            if project is None:
                raise DirectoryGrantError("This step is not part of a work project, so no directory can be asked for. Nothing was requested.")
            self.check_request(connection, project, path)
        return lambda: self.request(project, path, why, "An agent", origin="agent", actor="agent", task_id=task_id)

    # ---- answering
    def approve(self, decision_id: str, choice: str, actor: str, *, name: str | None = None, remote_ok: bool = False, require_memory: bool = False) -> dict[str, Any]:
        """Answer a ``directory_access`` decision.  ``recommended`` allows (the grant row and the decision's answer are written in one transaction, after the path is checked again inside it); ``alternative``
        declines (the answer only).  Raises ``DirectoryGrantError`` and writes nothing when the question is not pending or the path no longer passes.
        Only a person's Allow passes ``name``, ``remote_ok`` and ``require_memory``: the grant gets the default name when ``name`` is ``None``, and ``remote_ok`` records ``actor`` and the time as the consent."""
        from .decisions import NEWEST
        if choice != "recommended" and (name is not None or remote_ok or require_memory):
            raise DirectoryGrantError("A name and remote use go only with Allow. Nothing was changed.")
        if require_memory and not remote_ok:
            raise DirectoryGrantError(MEMORY_WITHOUT_REMOTE)
        with self.db.transaction() as connection:
            row = connection.execute(f"SELECT d.*, {NEWEST} AS state FROM decisions d WHERE d.decision_id=? AND d.source=?", (decision_id, SOURCE)).fetchone()
            if row is None:
                raise DirectoryGrantError("That question is not a directory request.")
            if row["state"] != "PENDING":
                raise DirectoryGrantError("This question was already answered or settled, so nothing was applied. Look at the project's thread for what happened.")
            project = str(row["work_project_id"])
            option = json.loads(str(row["recommended_json"]))
            grant_id = None
            if choice == "recommended":
                if not isinstance(option.get("path"), str):
                    raise DirectoryGrantError("This request does not name a directory, so nothing was allowed.")
                checked = self.check_request(connection, project, option["path"])
                taken = live_names(connection, project)
                chosen = default_name(checked.path, taken) if name is None else check_name(name, taken)
                grant_id = new_id()
                stamp = _stamp(self._clock)
                done = self.decisions.apply(decision_id, choice, None, actor, connection=connection)      # (first: the ledger takes a grant only for a question already answered with Allow)
                connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at,name,remote_ok,remote_ok_by,remote_ok_at,require_memory) "
                                   "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                                   (grant_id, project, checked.path, checked.root, decision_id, actor[:200], stamp, chosen, int(remote_ok), actor[:200] if remote_ok else None, stamp if remote_ok else None,
                                    int(require_memory)))
                self.db.audit(connection, actor=actor, event_type="DIRECTORY_GRANTED", reason="the project's owner allowed agents to read a directory, read-only",
                              controller_version=_version(), policy_version=POLICY,
                              details={"work_project_id": project, "grant_id": grant_id, "decision_id": decision_id, "path": checked.path, "root": checked.root, "name": chosen,
                                       "remote_ok": bool(remote_ok), "require_memory": bool(require_memory)}, correlation={"outcome_class": "SUCCEEDED"})
            elif choice == "alternative":
                done = self.decisions.apply(decision_id, choice, None, actor, connection=connection)
            else:
                raise DirectoryGrantError("This question is answered with Allow or Do not allow. Nothing was changed.")
        return {**done, "grant_id": grant_id, "granted": grant_id is not None, **({"message": "Allowed, read-only. Steps that start from now on can read it."} if grant_id else {"message": "Not allowed. Nothing was shared."})}

    def revoke(self, grant_id: str, reason: str, actor: str) -> dict[str, Any]:
        """Revoke one live grant, once.  Steps already running keep reading it until they finish; the next step will not have it."""
        with self.db.transaction() as connection:
            row = connection.execute("SELECT * FROM project_path_grants WHERE grant_id=?", (grant_id,)).fetchone()
            if row is None:
                raise DirectoryGrantError("That directory grant is not known. Nothing was changed.")
            if row["revoked_at"]:
                raise DirectoryGrantError("That directory was already revoked. Nothing was changed.")
            stamp = _stamp(self._clock)
            connection.execute("UPDATE project_path_grants SET revoked_at=?,revoked_by=?,revoke_reason=? WHERE grant_id=? AND revoked_at IS NULL", (stamp, actor[:200], reason, grant_id))
            self.db.audit(connection, actor=actor, event_type="DIRECTORY_REVOKED", reason="a directory grant was revoked", controller_version=_version(), policy_version=POLICY,
                          details={"work_project_id": str(row["work_project_id"]), "grant_id": grant_id, "path": str(row["path"])}, correlation={"outcome_class": "SUCCEEDED"})
        return {"grant_id": grant_id, "state": "revoked", "work_project_id": str(row["work_project_id"]), "message": f"Revoked. {STILL_RUNNING_WORDS}"}

    # ---- dispatch
    def recheck(self, task_id: str, packet: Mapping[str, Any]) -> tuple[GrantMount, ...]:
        """Before anything is claimed: every frozen grant must still be live in the ledger for this step's own project, still lie in a configured root, and still be a directory reached without a link.
        Returns the mounts with the device and inode seen now.  Raises ``DirectoryGrantUnavailable`` (plain words) for the first that fails."""
        frozen = frozen_mounts(packet)
        if not frozen:
            return ()
        roots = self.roots
        with self.db.transaction(immediate=False) as connection:
            project = project_of_task(connection, task_id)
            state = connection.execute("SELECT state FROM work_projects WHERE work_project_id=?", (project,)).fetchone() if project else None
            rows = {item["grant_id"]: connection.execute("SELECT * FROM project_path_grants WHERE grant_id=?", (item["grant_id"],)).fetchone() for item in frozen}
        mounts: list[GrantMount] = []
        for item in frozen:
            grant_id, row = item["grant_id"], rows[item["grant_id"]]
            if project is None or state is None or state[0] in {"ARCHIVED", "DELETED"}:
                raise DirectoryGrantUnavailable(grant_id, "The step no longer belongs to a project that accepts directories, so it was not started. Nothing was shared.", kind="project")
            if row is None or str(row["work_project_id"]) != project or str(row["path"]) != item["path"]:
                raise DirectoryGrantUnavailable(grant_id, "The directory this step was prepared with is not one of this project's allowed directories, so the step was not started. Nothing was shared.", kind="unknown")
            if row["revoked_at"]:
                raise DirectoryGrantUnavailable(grant_id, f"The directory {item['path']} was revoked after this step was prepared, so the step was not started. It will be prepared again without it.", kind="revoked")
            if not roots or root_of(item["path"], roots) is None:
                raise DirectoryGrantUnavailable(grant_id, f"The directory {item['path']} is allowed for this project but is no longer inside a folder the administrator allows for sharing (directory_grant_roots in controller.json), "
                                                "so the step was not started. Ask an administrator to restore the folder, or the project's owner to revoke the directory.", kind="root")
            try:
                check_path(item["path"], roots)
                dev, ino = inspect_directory(item["path"])
                refuse_submounts(item["path"], self._mountinfo)
            except DirectoryGrantError as exc:
                raise DirectoryGrantUnavailable(grant_id, f"The directory {item['path']} can no longer be shared: {str(exc).replace(' Nothing was requested.', '')} The step was not started. Ask the project's owner to revoke or replace it.", kind="filesystem") from None
            mounts.append(GrantMount(grant_id, item["path"], item["mount"], dev, ino))
        return tuple(mounts)


POLICY = "directory-grants-1"


def _version() -> str:
    from . import __version__
    return __version__

