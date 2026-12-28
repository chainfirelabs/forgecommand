"""ForgeCommand sets up Git in a person's folder that has none (PX-1h, Option A of the Git offer).

Unlike folder import, which never writes to the folder, this writes exactly one thing into it: a ``.git`` folder.  Nothing else in the person's tree is created, changed or removed, and a failure removes only what this
call made.

* **Plan, then perform.**  ``plan`` walks the folder (the walker of folder import, with limits of its own) and writes nothing: the files to commit, the names left out, the secret-looking files (each left out
  unless the person chooses it) and a digest that binds the files, those secret-looking files and "there was no ``.git`` entry".  A folder with a ``.git`` of any kind (a folder, a file, a link) is refused.
  ``perform`` walks again and must reach the same digest, otherwise it stops ("the folder changed since the plan") with nothing written.
* **Built outside, moved in exclusively.**  The repository is made in a fresh temporary folder (random name, mode 0700) created in the held folder descriptor, because a rename cannot cross a file system.
  The skeleton (``objects``, ``refs``, ``HEAD``, ``config``) is written by descriptor and Git never runs ``init``; Git runs only against ``/proc/self/fd/<held descriptor>`` of that temporary folder, never against a path through the person's folder and never with the folder as its current directory.  The configuration is
  written by the controller (hooks off, no filters, no fsmonitor), the commit is made by ``git fast-import`` with no conversion of any kind (modes 100644 and 100755, author and committer are the person), the index
  is written by ``read-tree``, and the names left out go in ``info/exclude``.  The tree is listed and compared with the files chosen.  The folder is then moved to ``.git`` with
  ``renameat2(RENAME_NOREPLACE)``: a ``.git`` that appeared in the meantime, of any kind, makes the move fail.  Immediately before and after the move the entry is looked up by name and must be the descriptor held
  since it was made; if not, whatever is there is left alone.
* **Limits.**  The content may not pass the project size cap, and the built ``.git`` may not either (the cap counts twice); at most 20,000 files and 100 MiB for one file (a larger file is left out).  At most two
  setups run at once, each reserves twice its content before it starts, and the file system must keep 10% (at least 5 GiB) free after the reservations.
* **Rollback.**  On any failure only the folder this call made is removed, by descriptor: every step down is ``openat(O_DIRECTORY | O_NOFOLLOW)``, every removal is ``unlinkat`` relative to a held descriptor, the
  identity (device and inode) is checked, and any surprise (a link, a special file, another device, a changed identity) stops the removal and the error says what was left and where.  Never ``rmtree``, never a path string.

Failures are in plain words (what failed, why it matters, what to do) and name no path outside the folder and no file contents.  This module names no model, provider or product.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import secrets
import stat
import subprocess
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Iterable

from . import folder_import as fi
from . import folder_swap as fs
from .folder_import import FolderChanged, FolderImportError, LeftOut, ScannedFile

POLICY = "project-init-1"
MAX_FILES = 20_000
MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_AT_ONCE = 2
MAX_READS_AT_ONCE = 2                       # (folder reads for a plan; separate from the setup slots, so reads never block a setup and setups never block reads)
FLOOR_FRACTION = 10                         # (a tenth of the file system ...)
FLOOR_BYTES = 5 * 1024 * 1024 * 1024        # (... or this, whichever is larger, must stay free)
MIB = 1024 * 1024
DOT_GIT = ".git"
TEMP_PREFIX = ".forgecommand-init-"
TEMP_NAME = re.compile(r"^\.forgecommand-init-[0-9a-f]{32}$")
TEMP_WORDS = "it is a temporary folder from an earlier attempt to set up Git here, which is never committed"
COMMIT_MESSAGE = "First commit"
_GIT_TIMEOUT = 300
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CONFIG_FILE = (
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n"
    "\tautocrlf = false\n"       # (no hooksPath or fsmonitor key: the controller's own checkout check refuses those names; the empty template leaves no hooks, and fsmonitor is off by default)
)
_EXCLUDE_HEADER = ("# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n"
                   "# ForgeCommand left these out of the first commit when it set up Git here:\n")

# A hook for tests: called with a stage name ("created", "built", "before-check", "before-rename", "moved") at the points where a test must act.
HOOK: Callable[[str], None] | None = None


def _hook(stage: str) -> None:
    if HOOK is not None:
        HOOK(stage)


class ProjectInitError(FolderImportError):
    """Git was not set up; the text says what failed, why it matters and what to do."""


class GitAppeared(ProjectInitError):
    """A ``.git`` is there (at plan time, or it appeared while the setup ran)."""


class Busy(ProjectInitError):
    """Too many setups at once, or not enough free room."""


class FolderReplaced(ProjectInitError):
    """The folder ForgeCommand was building in is not the one it made."""


# ====================================================================================================== system calls (small, so a test can replace one)
def _renameat2(directory: int, old: str, new: str, flags: int) -> None:
    fs._renameat2(directory, old, new, flags)


def _free_space(descriptor: int) -> tuple[int, int]:
    """(bytes free to this process, bytes in the file system) of the file system holding ``descriptor``."""
    vfs = os.fstatvfs(descriptor)
    return vfs.f_bavail * vfs.f_frsize, vfs.f_blocks * vfs.f_frsize


def _stat_at(name: str, directory: int) -> os.stat_result:
    return os.stat(name, dir_fd=directory, follow_symlinks=False)


def _identity(details: os.stat_result) -> tuple[int, int]:
    return details.st_dev, details.st_ino


# ====================================================================================================== the plan
@dataclass(frozen=True)
class InitPlan:
    count: int                                  # files that will be committed (without the secret-looking ones)
    bytes: int                                  # their total size
    files: tuple[ScannedFile, ...]
    left_out: tuple[LeftOut, ...]               # what is shown (at most ``fi.MAX_LEFT_OUT_SHOWN``)
    left_out_more: int
    secret_candidates: tuple[LeftOut, ...]      # (name, reason): each left out unless chosen
    secret_files: tuple[ScannedFile, ...]       # the same files, scanned, in the same order
    content_bytes: int                          # everything scanned, the secret-looking files too (what the cap counts)
    exclude_names: tuple[str, ...]              # every name left out, as the walk saw it
    digest: str
    device: int
    inode: int
    cap_mib: int

    def to_fact(self) -> dict[str, object]:
        return {"count": self.count, "bytes": self.bytes, "digest": self.digest, "left_out": [item.to_fact() for item in self.left_out], "left_out_more": self.left_out_more,
                "secret_candidates": [item.to_fact() for item in self.secret_candidates]}


def _plan_digest(files: Iterable[ScannedFile], secret_files: Iterable[ScannedFile]) -> str:
    text = "project-init-1\nno-git-entry\n" + fi._digest(files) + "\nsecret-looking\n" + fi._digest(secret_files)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _too_large(exc: fi.FolderTooLarge, cap_mib: int) -> ProjectInitError:
    if exc.what == "bytes":
        return ProjectInitError(f"The files in this folder come to more than {cap_mib} MiB, the size limit for a project, so ForgeCommand did not set up Git. Nothing in the folder was changed. "
                                "Move the large files out of the folder, ask an administrator to raise the limit, or set up Git yourself.")
    if exc.what == "files":
        return ProjectInitError(f"This folder holds more than {exc.limit:,} files, which is more than ForgeCommand will put in a first commit, so it did not set up Git. Nothing in the folder was changed. "
                                "Move the bulk (archives, build output, caches) out of the folder, or set up Git yourself.")
    return ProjectInitError("This folder holds too many items (files, folders and links together) for ForgeCommand to read, so it did not set up Git. Nothing in the folder was changed. "
                            "Move the bulk (archives, build output, caches) out of the folder, or set up Git yourself.")


def _scan(folder_fd: int, cap_mib: int) -> tuple[fi._Walker, int, int]:
    """Walk the folder with this module's limits; ``GitAppeared`` when it has a ``.git`` of any kind.  Writes nothing."""
    try:
        details = os.fstat(folder_fd)
        if not stat.S_ISDIR(details.st_mode):
            raise ProjectInitError("ForgeCommand was not given a folder to set up Git in, so nothing was done.")
        if any(name.casefold() == DOT_GIT for name in os.listdir(folder_fd)):
            raise GitAppeared("This folder already has a .git (a Git repository, or a file or link with that name). ForgeCommand only sets up Git where there is none, so it changed nothing. "
                              "Add the folder as an existing Git repository, or move the .git out of the way and check again.")
        walker = fi._Walker(details.st_dev, max_files=MAX_FILES, max_bytes=cap_mib * MIB, max_file_bytes=MAX_FILE_BYTES, keep_secret_files=True,
                            skip_names=TEMP_NAME, skip_reason=TEMP_WORDS)
        walker.walk(folder_fd, "", 0)
    except fi.FolderTooLarge as exc:
        raise _too_large(exc, cap_mib) from None
    except OSError:
        raise ProjectInitError("ForgeCommand could not read this folder, so it did not set up Git. Nothing in the folder was changed. Check that the folder can be read, then try again.") from None
    return walker, details.st_dev, details.st_ino


def _by_path(items: Iterable[ScannedFile]) -> tuple[ScannedFile, ...]:
    return tuple(sorted(items, key=lambda item: item.path.encode("utf-8")))


def plan(folder_fd: int, *, cap_mib: int) -> InitPlan:
    """What setting up Git in the folder held by ``folder_fd`` would do.  Writes nothing.  ``cap_mib`` is the project size cap."""
    if not isinstance(cap_mib, int) or isinstance(cap_mib, bool) or cap_mib < 1:
        raise ProjectInitError("The project size limit is not a usable number, so ForgeCommand did not set up Git. Ask an administrator to check the limit.")
    _take_read_slot()
    try:
        walker, device, inode = _scan(folder_fd, cap_mib)
    finally:
        _release_read_slot()
    files = _by_path(walker.files)
    secret = sorted(walker.secret_files, key=lambda pair: pair[0].path.encode("utf-8"))
    secret_files = tuple(item for item, _reason in secret)
    left = tuple(sorted(walker.left_out, key=lambda item: (item.name.encode("utf-8", "replace"), item.reason)))
    return InitPlan(
        count=len(files), bytes=sum(item.size for item in files), files=files, left_out=left[:fi.MAX_LEFT_OUT_SHOWN], left_out_more=max(0, len(left) - fi.MAX_LEFT_OUT_SHOWN),
        secret_candidates=tuple(LeftOut(item.path, reason) for item, reason in secret), secret_files=secret_files, content_bytes=walker.total,
        exclude_names=tuple(sorted(set(walker.left_names), key=os.fsencode)), digest=_plan_digest(files, secret_files), device=device, inode=inode, cap_mib=cap_mib)


# ====================================================================================================== the empty first commit (RC-ADD-PROJECT-ONE-STEP-1)
SETUP_EMPTY = "empty-commit"
KIND_NEW_FOLDER, KIND_NO_REPOSITORY, KIND_NO_COMMIT = "new-folder", "no-repository", "no-commit"
EMPTY_KINDS = (KIND_NEW_FOLDER, KIND_NO_REPOSITORY, KIND_NO_COMMIT)
EMPTY_AUTHOR = "ForgeCommand <forgecommand@localhost>"
_BUILT_COMMANDS = (
    "git fast-import: stores one commit with no files, named First commit, on the branch main, in a temporary Git folder that ForgeCommand makes inside the folder",
    "git ls-tree: checks that the commit holds no files",
    "git read-tree: writes the empty index",
)
_UNBORN_COMMANDS = (
    "git rev-parse: checks that the repository still has no commit",
    "git fast-import: stores one commit with no files, named First commit, on the branch that .git/HEAD already names, inside the folder's existing .git",
    "git ls-tree: checks that the commit holds no files",
)
_NEVER_WORDS = "No file is added or staged, no git init or git commit runs in your folder, and ForgeCommand reads none of its files."


@dataclass(frozen=True)
class EmptyPlan:
    """What the empty first commit would do: ``kind`` says where it starts (a folder made now, a folder with no Git, or a repository that has no commit); ``branch`` is the branch the commit goes on."""
    kind: str
    branch: str

    @property
    def commands(self) -> tuple[str, ...]:
        return _UNBORN_COMMANDS if self.kind == KIND_NO_COMMIT else _BUILT_COMMANDS

    def to_fact(self) -> dict[str, object]:
        return {"setup": SETUP_EMPTY, "kind": self.kind, "branch": self.branch, "author": EMPTY_AUTHOR, "message": COMMIT_MESSAGE, "creates_folder": self.kind == KIND_NEW_FOLDER,
                "commands": list(self.commands), "words": _NEVER_WORDS}


def empty_plan(kind: str, branch: str) -> EmptyPlan:
    if kind not in EMPTY_KINDS or not isinstance(branch, str) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", branch) or ".." in branch or branch.startswith(("/", "-")) or branch.endswith(("/", ".lock")):
        raise ProjectInitError("The branch for the first commit cannot be used, so ForgeCommand did not plan to set up Git. Nothing was changed. Check the repository's HEAD, or set up Git yourself.")
    return EmptyPlan(kind, branch)


# ====================================================================================================== limits across setups
_LOCK = threading.Lock()
_ACTIVE = 0
_READING = 0                        # folder reads for a plan in progress now (``perform`` does its own walk under a setup slot and takes no read slot)
_RESERVED: dict[int, int] = {}      # by file system (st_dev): bytes reserved by the setups running now


def _take_read_slot() -> None:
    global _READING
    with _LOCK:
        if _READING >= MAX_READS_AT_ONCE:
            raise Busy(f"ForgeCommand is already reading {MAX_READS_AT_ONCE} folders to plan setting up Git, so it did not read this one. Nothing was changed. Try again in a minute.")
        _READING += 1


def _release_read_slot() -> None:
    global _READING
    with _LOCK:
        _READING -= 1


def _admit(folder_fd: int, device: int, reserve: int) -> None:
    global _ACTIVE
    with _LOCK:
        if _ACTIVE >= MAX_AT_ONCE:
            raise Busy(f"ForgeCommand is already setting up Git in {MAX_AT_ONCE} folders, which is as many as it does at once, so it did not start. Nothing in the folder was changed. Try again in a few minutes.")
        free, total = _free_space(folder_fd)
        floor = max(total // FLOOR_FRACTION, FLOOR_BYTES)
        if free - _RESERVED.get(device, 0) - reserve < floor:
            raise Busy("There is not enough free room on the disk that holds this folder to set up Git safely (ForgeCommand needs twice the size of the files, and the disk must keep a tenth of its space, "
                       "and at least 5 GiB, free afterward), so it did not start. Nothing in the folder was changed. Free some space, or set up Git yourself.")
        _ACTIVE += 1
        _RESERVED[device] = _RESERVED.get(device, 0) + reserve


def _release(device: int, reserve: int) -> None:
    global _ACTIVE
    with _LOCK:
        _ACTIVE -= 1
        left = _RESERVED.get(device, 0) - reserve
        if left > 0:
            _RESERVED[device] = left
        else:
            _RESERVED.pop(device, None)


# ====================================================================================================== Git, only against the held descriptor
def _git(held: int, *args: str, what: str) -> bytes:
    """One hardened Git call whose repository is the held descriptor (``/proc/self/fd/<n>``, which Git resolves in its own process); the current directory is ``/``, never the person's folder."""
    command = ["git", f"--git-dir=/proc/self/fd/{held}", *sum((["-c", item] for item in fi._CONFIG), []), *args]
    try:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, env=dict(fi._ENV), pass_fds=(held,), cwd="/", timeout=_GIT_TIMEOUT, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProjectInitError(f"Git could not run to {what}, so ForgeCommand did not set up Git. Your files were not changed. Check that git is installed, then try again, or ask an administrator.") from exc
    if done.returncode != 0:
        detail = done.stderr.decode("utf-8", errors="replace").strip().splitlines()[-1:] or ["no detail"]
        raise ProjectInitError(f"Git stopped while ForgeCommand was trying to {what} ({detail[0][:200]}), so it did not set up Git. Your files were not changed. Try again, or set up Git yourself.")
    return done.stdout


def _write_file(directory: int, name: str, data: bytes) -> None:
    descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=directory)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(descriptor, view):]
    finally:
        os.close(descriptor)


def _exclude_pattern(relative: str) -> bytes:
    """A ``.git/info/exclude`` line that names exactly this path (anchored to the folder, glob characters escaped; a new line cannot be written, so it becomes ``?``)."""
    out = bytearray(b"/")
    for byte in os.fsencode(relative):
        if byte in (0x5C, 0x2A, 0x3F, 0x5B):
            out += b"\\" + bytes([byte])
        elif byte in (0x0A, 0x0D):
            out += b"?"
        else:
            out.append(byte)
    if out.endswith(b" "):
        out[-1:] = b"\\ "
    return bytes(out)


# ====================================================================================================== the held tree: measuring, permissions, removal
class _Surprise(Exception):
    """Something inside the folder being built or removed is not what a repository holds (a link, a special file, another device, a changed identity)."""

    def __init__(self, relative: str, why: str) -> None:
        super().__init__(why)
        self.relative, self.why = relative, why


def _descend(directory: int, device: int, relative: str, on_file: Callable[[int, os.stat_result], None] | None, on_dir: Callable[[int], None] | None, remove: bool) -> None:
    """Walk what ``directory`` holds, by descriptor: every step down is ``openat(O_DIRECTORY | O_NOFOLLOW)`` and must be what ``fstatat`` saw; only regular files and folders on ``device`` are allowed.
    With ``remove`` each entry is unlinked relative to ``directory`` after it was emptied."""
    if on_dir is not None:
        on_dir(directory)
    try:
        names = os.listdir(directory)
    except OSError as exc:
        raise _Surprise(relative or "./", exc.strerror or "cannot be listed") from None
    for name in names:
        path = relative + name
        try:
            seen = _stat_at(name, directory)
        except OSError as exc:
            raise _Surprise(path, exc.strerror or "cannot be looked at") from None
        if seen.st_dev != device:
            raise _Surprise(path, "it is on another file system")
        if stat.S_ISDIR(seen.st_mode):
            try:
                child = os.open(name, _DIRECTORY, dir_fd=directory)
            except OSError as exc:
                raise _Surprise(path, exc.strerror or "cannot be opened") from None
            try:
                if _identity(os.fstat(child)) != _identity(seen):
                    raise _Surprise(path, "it was replaced while it was being read")
                _descend(child, device, path + "/", on_file, on_dir, remove)
            finally:
                os.close(child)
            if remove:
                try:
                    os.rmdir(name, dir_fd=directory)
                except OSError as exc:
                    raise _Surprise(path, exc.strerror or "cannot be removed") from None
        elif stat.S_ISREG(seen.st_mode):
            if on_file is not None:
                try:
                    handle = os.open(name, _FILE, dir_fd=directory)
                except OSError as exc:
                    raise _Surprise(path, exc.strerror or "cannot be opened") from None
                try:
                    details = os.fstat(handle)
                    if _identity(details) != _identity(seen) or not stat.S_ISREG(details.st_mode):
                        raise _Surprise(path, "it was replaced while it was being read")
                    on_file(handle, details)
                except OSError as exc:
                    raise _Surprise(path, exc.strerror or "cannot be changed") from None
                finally:
                    os.close(handle)
            if remove:
                try:
                    os.unlink(name, dir_fd=directory)
                except OSError as exc:
                    raise _Surprise(path, exc.strerror or "cannot be removed") from None
        else:
            raise _Surprise(path, "it is a link or a special file")


def _finish_tree(held: int) -> tuple[int, int]:
    """Give the built folder the permissions a person's own folder has (0755, files 0644: what umask 022 gives) and return (files, bytes) in it."""
    totals = [0, 0]

    def on_file(handle: int, details: os.stat_result) -> None:
        os.fchmod(handle, 0o644)
        totals[0] += 1
        totals[1] += details.st_size

    _descend(held, os.fstat(held).st_dev, "", on_file, lambda directory: os.fchmod(directory, 0o755), remove=False)
    return totals[0], totals[1]


def _identity_of_name(folder_fd: int, name: str) -> tuple[int, int] | None:
    try:
        return _identity(_stat_at(name, folder_fd))
    except FileNotFoundError:
        return None


def _rollback(folder_fd: int, name: str, held: int, identity: tuple[int, int]) -> str | None:
    """Remove what this call made, which is at ``name`` in the folder, and nothing else.  ``None`` when it is gone; otherwise plain words about what was left and where."""
    try:
        now = _identity_of_name(folder_fd, name)
    except OSError:
        return f"ForgeCommand could not check the folder it made ({name}) and left it. It is safe to delete once you have looked at it."
    if now is None:
        return None
    if now != identity:
        return (f"Something else is now named {name} in the folder, so ForgeCommand left it alone and removed nothing. ForgeCommand's own temporary folder, "
                "which holds only Git's data, may remain in the folder under another name; look for one starting with .forgecommand-init-.")
    try:
        _descend(held, identity[0], "", None, None, remove=True)
        if _identity_of_name(folder_fd, name) != identity:
            return f"The folder ForgeCommand made ({name}) was emptied, but it was replaced before it could be removed, so the replacement was left alone."
        os.rmdir(name, dir_fd=folder_fd)
    except _Surprise as stop:
        return (f"ForgeCommand stopped removing what it made because {stop.relative} inside {name} is not what it wrote ({stop.why}). The rest was left where it is, in the folder named {name}; "
                "look at it, and delete it yourself if you do not need it.")
    except OSError as exc:
        return f"ForgeCommand could not finish removing the folder it made ({exc.strerror}). What is left is in the folder named {name}; delete it yourself if you do not need it."
    return None


# ====================================================================================================== perform
def _epoch(when: object) -> int:
    if isinstance(when, bool):
        raise ProjectInitError("The first commit has no valid time, so ForgeCommand did not set up Git.")
    if isinstance(when, int):
        return when
    if isinstance(when, datetime):
        if when.tzinfo is None:
            raise ProjectInitError("The first commit has no valid time, so ForgeCommand did not set up Git.")
        return int(when.timestamp())
    try:
        return fi._epoch(when)
    except FolderImportError:
        raise ProjectInitError("The first commit has no valid time, so ForgeCommand did not set up Git.") from None


def _person(name: str, email: str) -> str:
    bad = re.compile(r"[<>\x00-\x1f\x7f]")
    if not isinstance(name, str) or not isinstance(email, str) or not name.strip() or not email.strip() or len(name) > 200 or len(email) > 200 or bad.search(name) or bad.search(email):
        raise ProjectInitError("The name or email address that the first commit should carry cannot be used (it is empty, too long, or holds a < or > or a control character), so ForgeCommand did not set up Git. "
                               "Check the account's name and email, then try again.")
    return f"{name.strip()} <{email.strip()}>"


class _Made:
    """What this call has made, so a failure can remove exactly that."""

    def __init__(self) -> None:
        self.name: str | None = None
        self.held: int | None = None
        self.identity: tuple[int, int] | None = None
        self.moved = False


def new_temp_name() -> str:
    """A fresh random name for the temporary folder, so a caller can journal it before ``perform`` makes it (PX1h-3a-ii)."""
    return TEMP_PREFIX + secrets.token_hex(16)


def _make_temp(folder_fd: int, made: _Made, chosen: str | None = None) -> None:
    for _ in range(8 if chosen is None else 1):
        name = chosen or new_temp_name()
        try:
            os.mkdir(name, 0o700, dir_fd=folder_fd)
        except FileExistsError:
            continue
        except OSError as exc:
            raise ProjectInitError(f"ForgeCommand could not create its working folder inside this folder ({exc.strerror}), so it did not set up Git. Your files were not changed. "
                                   "Check that you may write in the folder and that the disk is not full, then try again.") from None
        made.name = name
        try:
            made.held = os.open(name, _DIRECTORY, dir_fd=folder_fd)
        except OSError:
            raise FolderReplaced("The working folder ForgeCommand had just made could not be opened, which means the folder changed while it was being set up. Nothing was registered.") from None
        details = os.fstat(made.held)
        made.identity = _identity(details)
        if _identity_of_name(folder_fd, name) != made.identity or not stat.S_ISDIR(details.st_mode):
            made.identity = None
            raise FolderReplaced("The working folder ForgeCommand had just made was replaced by something else, which means the folder changed while it was being set up. "
                                 "Nothing was registered, and what is there now was left alone.")
        return
    raise ProjectInitError("ForgeCommand could not find a free name for its working folder inside this folder, so it did not set up Git. Your files were not changed. Try again.")


_SKELETON_DIRECTORIES = (("objects", ("info", "pack")), ("refs", ("heads", "tags")))


def _write_skeleton(held: int) -> None:
    """The empty repository, written by descriptor inside the held folder (Git never runs ``init``, which would make these by path string through the person's folder): ``objects`` (``info``, ``pack``),
    ``refs`` (``heads``, ``tags``), ``HEAD`` and the controller's ``config`` (version 0, no extensions, so the object format is sha1).  No hooks and no description, which Git would normally template."""
    for top, children in _SKELETON_DIRECTORIES:
        os.mkdir(top, 0o700, dir_fd=held)
        parent = os.open(top, _DIRECTORY, dir_fd=held)
        try:
            for child in children:
                os.mkdir(child, 0o700, dir_fd=parent)
        finally:
            os.close(parent)
    _write_file(held, "HEAD", b"ref: refs/heads/main\n")
    _write_file(held, "config", _CONFIG_FILE.encode("utf-8"))


def _build(folder_fd: int, held: int, chosen: tuple[ScannedFile, ...], exclude: list[bytes], ident: bytes, cap_bytes: int) -> None:
    """Make the repository in the held folder and check it: skeleton, commit, index, exclude, configuration, tree, permissions, size."""
    if not os.path.isdir("/proc/self/fd"):
        raise ProjectInitError("This system does not provide /proc, which ForgeCommand needs to keep Git away from your folder while it sets up, so it did not set up Git. Set up Git yourself.")
    _write_skeleton(held)
    command = ["git", f"--git-dir=/proc/self/fd/{held}", *sum((["-c", item] for item in fi._CONFIG), []), "fast-import", "--quiet", "--done", "--date-format=raw"]
    fi.stream_commit(command, chosen, folder_fd, ref="refs/heads/main", committer=ident.encode("utf-8"), author=ident.encode("utf-8"), message=COMMIT_MESSAGE.encode("utf-8"),
                     pass_fds=(held,), cwd="/", nothing_words="nothing was set up")
    listing = fi.parse_tree_listing(_git(held, "ls-tree", "-r", "-z", "--full-tree", "refs/heads/main", what="check the first commit"))
    if listing != {item.path: (item.mode, item.oid) for item in chosen}:
        raise FolderChanged(fi.CHANGED_WORDS.format(why="the stored files are not the files that were read").replace("nothing was imported", "nothing was set up"))
    _git(held, "read-tree", "refs/heads/main", what="write the index")
    os.mkdir("info", 0o700, dir_fd=held)
    info = os.open("info", _DIRECTORY, dir_fd=held)
    try:
        _write_file(info, "exclude", _EXCLUDE_HEADER.encode("utf-8") + b"".join(line + b"\n" for line in exclude))
    finally:
        os.close(info)
    try:
        _files, size = _finish_tree(held)
    except _Surprise as stop:
        raise ProjectInitError(f"Something unexpected ({stop.why}) turned up inside the repository ForgeCommand was building, at {stop.relative}, so it stopped. Your files were not changed.") from None
    if size > cap_bytes:
        raise ProjectInitError(f"The Git data for this folder would take {size // MIB + 1} MiB, more than the {cap_bytes // MIB} MiB size limit for a project, so ForgeCommand did not set up Git. "
                               "Your files were not changed. Ask an administrator to raise the limit, or set up Git yourself.")


def perform(folder_fd: int, plan: InitPlan, *, include_secret: frozenset[str] = frozenset(), author_name: str, author_email: str, when: object,
            on_created: Callable[[int, int], None] | None = None, on_moved: Callable[[int, int], None] | None = None, temp_name: str | None = None) -> tuple[int, int]:
    """Set up Git in the folder held by ``folder_fd`` as ``plan`` said and return the (device, inode) of the ``.git`` that was made.  ``include_secret`` names the secret-looking files (from
    ``plan.secret_candidates``) the person chose to include.  ``on_created`` is called with the identity of the temporary folder as soon as it exists, ``on_moved`` with that of ``.git`` right after the move; both
    run before anything else can fail, so a caller can journal them.  On any failure only what this call made is removed."""
    candidates = {item.name for item in plan.secret_candidates}
    unknown = set(include_secret) - candidates
    if unknown:
        raise ProjectInitError("A file you chose to include was not in the list of secret-looking files that ForgeCommand showed you, so it did not set up Git. Nothing in the folder was changed. Check the folder again and choose from the new list.")
    ident = f"{_person(author_name, author_email)} {_epoch(when)} +0000"
    device = os.fstat(folder_fd).st_dev
    reserve = 2 * plan.content_bytes
    _admit(folder_fd, device, reserve)
    made = _Made()
    try:
        try:
            walker, found_device, found_inode = _scan(folder_fd, plan.cap_mib)
            fresh = _plan_digest(_by_path(walker.files), _by_path(item for item, _reason in walker.secret_files))
            if (found_device, found_inode) != (plan.device, plan.inode) or fresh != plan.digest:
                raise FolderChanged("The folder changed since the plan was made, so ForgeCommand did not set up Git. Nothing in the folder was changed. Check the folder again, read the new plan, and confirm again.")
            chosen = _by_path([*walker.files, *(item for item, _reason in walker.secret_files if item.path in include_secret)])
            kept_out = [name for name in walker.left_names] + [item.path for item, _reason in walker.secret_files if item.path not in include_secret]
            exclude = [_exclude_pattern(name) for name in sorted(set(kept_out), key=os.fsencode)]
            _make_temp(folder_fd, made, temp_name)
            assert made.held is not None and made.identity is not None and made.name is not None
            if on_created is not None:
                on_created(*made.identity)
            _hook("created")
            _build(folder_fd, made.held, chosen, exclude, ident, plan.cap_mib * MIB)
            _hook("built")
            _hook("before-check")
            _check_ours(folder_fd, made)
            _hook("before-rename")
            _move_in(folder_fd, made)
            _hook("moved")
            if on_moved is not None:
                on_moved(*made.identity)
            return made.identity
        except BaseException as exc:
            leftover = _clean_up(folder_fd, made)
            if made.name is not None and isinstance(exc, FolderImportError):
                exc.args = (f"{exc.args[0]} " + (leftover or "ForgeCommand removed the working folder it had made, so the folder is as it was."),) if exc.args else exc.args
            elif made.name is not None and isinstance(exc, (OSError, subprocess.SubprocessError)):
                raise ProjectInitError(f"ForgeCommand could not finish setting up Git ({getattr(exc, 'strerror', None) or type(exc).__name__}). Your files were not changed. "
                                       + (leftover or "ForgeCommand removed the working folder it had made, so the folder is as it was.")) from exc
            raise
        finally:
            if made.held is not None:
                os.close(made.held)
    finally:
        _release(device, reserve)


def _check_ours(folder_fd: int, made: _Made) -> None:
    if _identity_of_name(folder_fd, made.name or "") != made.identity:
        raise FolderReplaced("The folder changed while ForgeCommand was setting up Git: the working folder it had made is not the one it holds now. Nothing was registered, "
                             "and what is there now was left alone. Check the folder, then try again.")


def _move_in(folder_fd: int, made: _Made) -> None:
    assert made.name is not None
    try:
        _renameat2(folder_fd, made.name, DOT_GIT, fs._RENAME_NOREPLACE)
    except OSError as exc:
        if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
            raise GitAppeared("A .git appeared while ForgeCommand was setting it up, so it did not set up Git. Whatever is named .git was left alone, and ForgeCommand registered nothing. "
                              "Look at what is there; if it is a repository, add the folder as an existing Git repository.") from None
        if exc.errno in (errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise ProjectInitError("This file system cannot move a folder into place without replacing what might be there, which ForgeCommand needs to be sure it never replaces a .git, "
                                   "so it did not set up Git. Your files were not changed. Set up Git yourself.") from None
        raise
    made.moved = True                       # (provisional: rollback checks the identity of ``.git`` before it removes anything)
    if _identity_of_name(folder_fd, DOT_GIT) != made.identity:
        made.moved = False
        raise FolderReplaced("The folder changed while ForgeCommand was setting up Git: the .git there now is not the one it made. Nothing was registered, and the .git that is there was left alone. Check the folder, then try again.")
    made.moved = True


def _clean_up(folder_fd: int, made: _Made) -> str | None:
    """Remove only what this call made: the temporary folder, or ``.git`` once it was moved in.  ``None`` when nothing is left."""
    if made.name is None:
        return None
    if made.held is None or made.identity is None:
        return (f"A working folder named {made.name} may remain in the folder; it holds only Git's data, so it is safe to delete once you have looked at it.")
    return _rollback(folder_fd, DOT_GIT if made.moved else made.name, made.held, made.identity)


def remove_moved(folder_fd: int, identity: tuple[int, int]) -> str | None:
    """Remove the ``.git`` this call moved in, through the held folder descriptor and only when it is the one with ``identity`` (F6r4).  ``None`` when it is gone; otherwise plain words about what was left."""
    try:
        held = os.open(DOT_GIT, _DIRECTORY, dir_fd=folder_fd)
    except FileNotFoundError:
        return None
    except OSError:
        return f"ForgeCommand could not open the {DOT_GIT} it made and left it where it is."
    try:
        if _identity(os.fstat(held)) != identity:
            return f"Something else is now named {DOT_GIT} in the folder, so ForgeCommand left it alone and removed nothing."
        return _rollback(folder_fd, DOT_GIT, held, identity)
    finally:
        os.close(held)


# ====================================================================================================== the empty first commit: perform (RC-ADD-PROJECT-ONE-STEP-1b)
def make_folder(parent_fd: int, name: str) -> tuple[int, tuple[int, int]]:
    """Make the one new folder ``name`` in the held parent (with the parent's own permission bits, without write for others) and return it opened with no link followed, with its identity.
    The caller closes the descriptor.  A folder that exists, or that is not the one just made, is refused and left alone."""
    mode = stat.S_IMODE(os.fstat(parent_fd).st_mode) & 0o775
    try:
        os.mkdir(name, mode, dir_fd=parent_fd)
    except FileExistsError:
        raise ProjectInitError("A folder with that name appeared while ForgeCommand was about to make it, so it made nothing. Look at what is there, then try again.") from None
    except OSError as exc:
        raise ProjectInitError(f"ForgeCommand could not make the folder ({exc.strerror}), so nothing was changed. Check that you may write in the folder above it and that the disk is not full, then try again.") from None
    try:
        descriptor = os.open(name, _DIRECTORY, dir_fd=parent_fd)
    except OSError:
        raise FolderReplaced("The folder ForgeCommand had just made could not be opened, which means the folder above it changed. What is there now was left alone.") from None
    identity = _identity(os.fstat(descriptor))
    if _identity_of_name(parent_fd, name) != identity:
        os.close(descriptor)
        raise FolderReplaced("The folder ForgeCommand had just made was replaced by something else, so it left what is there alone and registered nothing.")
    return descriptor, identity


def remove_made_folder(parent_fd: int, name: str, identity: tuple[int, int]) -> str | None:
    """Remove the folder ``make_folder`` made, with ``rmdir`` (which refuses a folder that holds anything), only while the name still has ``identity``.  ``None`` when it is gone."""
    try:
        now = _identity_of_name(parent_fd, name)
        if now is None:
            return None
        if now != identity:
            return f"Something else is now named {name}, so ForgeCommand left it alone."
        os.rmdir(name, dir_fd=parent_fd)
    except OSError as exc:
        return f"ForgeCommand could not remove the folder it made ({exc.strerror}); it is named {name}. Delete it yourself if you do not need it."
    return None


def _empty_ident(when: object) -> bytes:
    return f"{EMPTY_AUTHOR} {_epoch(when)} +0000".encode("utf-8")


def _store_empty_commit(git_dir_fd: int, branch: str, ident: bytes) -> None:
    """One commit with no files on ``refs/heads/<branch>`` of the repository held by ``git_dir_fd`` (``git fast-import``), then the tree is listed and must hold nothing."""
    command = ["git", f"--git-dir=/proc/self/fd/{git_dir_fd}", *sum((["-c", item] for item in fi._CONFIG), []), "fast-import", "--quiet", "--done", "--date-format=raw"]
    fi.stream_commit(command, (), git_dir_fd, ref=f"refs/heads/{branch}", committer=ident, author=ident, message=COMMIT_MESSAGE.encode("utf-8"), pass_fds=(git_dir_fd,), cwd="/", nothing_words="nothing was set up")
    if _git(git_dir_fd, "ls-tree", "-r", "-z", "--full-tree", f"refs/heads/{branch}", what="check the first commit"):
        raise FolderChanged("The first commit holds files it should not, so ForgeCommand did not set up Git.")


def _build_empty(held: int, ident: bytes) -> None:
    if not os.path.isdir("/proc/self/fd"):
        raise ProjectInitError("This system does not provide /proc, which ForgeCommand needs to keep Git away from your folder while it sets up, so it did not set up Git. Set up Git yourself.")
    _write_skeleton(held)
    _store_empty_commit(held, "main", ident)
    _git(held, "read-tree", "refs/heads/main", what="write the index")
    os.mkdir("info", 0o700, dir_fd=held)
    info = os.open("info", _DIRECTORY, dir_fd=held)
    try:
        _write_file(info, "exclude", _EXCLUDE_HEADER.encode("utf-8"))
    finally:
        os.close(info)
    try:
        _finish_tree(held)
    except _Surprise as stop:
        raise ProjectInitError(f"Something unexpected ({stop.why}) turned up inside the repository ForgeCommand was building, at {stop.relative}, so it stopped. Your files were not changed.") from None


def _ref_identity(git_dir_fd: int, branch: str) -> tuple[int, int] | None:
    """The identity of the branch file ``refs/heads/<branch>``, looked up by descriptor with no link followed; ``None`` when it is not there."""
    names = ["refs", "heads", *branch.split("/")]
    current = os.dup(git_dir_fd)
    try:
        for name in names[:-1]:
            following = os.open(name, _DIRECTORY, dir_fd=current)
            os.close(current)
            current = following
        details = os.stat(names[-1], dir_fd=current, follow_symlinks=False)
        return _identity(details) if stat.S_ISREG(details.st_mode) else None
    except FileNotFoundError:
        return None
    finally:
        os.close(current)


def _perform_unborn(folder_fd: int, empty: EmptyPlan, ident: bytes, on_moved: Callable[[int, int], None] | None) -> tuple[int, int]:
    try:
        git_fd = os.open(DOT_GIT, _DIRECTORY, dir_fd=folder_fd)
    except OSError:
        raise ProjectInitError("The folder's .git is not a plain folder any more, so ForgeCommand did not make a first commit. Nothing was changed. Check the folder, then try again.") from None
    try:
        handle = os.open("HEAD", _FILE, dir_fd=git_fd)
        try:
            head = os.read(handle, 600)
        finally:
            os.close(handle)
        if head != f"ref: refs/heads/{empty.branch}\n".encode("utf-8"):
            raise FolderChanged("The repository's branch is not the one the plan named, so ForgeCommand made no commit. Nothing was changed. Read the plan again and confirm again.")
        try:
            _git(git_fd, "rev-parse", "--verify", "--quiet", "HEAD^{commit}", what="check that the repository has no commit")
        except ProjectInitError:
            pass
        else:
            raise FolderChanged("The repository has a commit now, so ForgeCommand made none. Nothing was changed. Read the plan again and confirm again.")
        if _ref_identity(git_fd, empty.branch) is not None:
            raise FolderChanged("The branch file already exists, so ForgeCommand made no commit. Nothing was changed. Look at the repository, then try again.")
        _store_empty_commit(git_fd, empty.branch, ident)
        made = _ref_identity(git_fd, empty.branch)
        if made is None:
            raise ProjectInitError("Git did not leave the branch the commit should be on, so ForgeCommand cannot say what it did. Look at the repository, then try again.")
        if on_moved is not None:
            on_moved(*made)
        _hook("moved")
        return made
    finally:
        os.close(git_fd)


def perform_empty(folder_fd: int, empty: EmptyPlan, *, when: object, on_created: Callable[[int, int], None] | None = None, on_moved: Callable[[int, int], None] | None = None,
                  temp_name: str | None = None) -> tuple[int, int]:
    """Make the empty first commit in the folder held by ``folder_fd`` as ``empty`` said, and return the (device, inode) of what it made: the ``.git`` it moved in (no Git before), or the branch file (a repository with no commit).
    A folder is made by ``make_folder`` before, never here.  No file of the folder is read, added or staged.  On a failure only what this call made is removed; for a repository that had none, the branch file is removed and the
    two objects Git stored (an empty tree and the commit, which nothing refers to) are left, which is harmless."""
    ident = _empty_ident(when)
    if empty.kind == KIND_NO_COMMIT:
        return _perform_unborn(folder_fd, empty, ident, on_moved)
    device = os.fstat(folder_fd).st_dev
    _admit(folder_fd, device, 0)
    made = _Made()
    try:
        try:
            if any(name.casefold() == DOT_GIT for name in os.listdir(folder_fd)):
                raise GitAppeared("This folder has a .git now (a Git repository, or a file or link with that name), so ForgeCommand did not set up Git. Nothing in the folder was changed. Read the plan again and confirm again.")
            _make_temp(folder_fd, made, temp_name)
            assert made.held is not None and made.identity is not None
            if on_created is not None:
                on_created(*made.identity)
            _hook("created")
            _build_empty(made.held, ident)
            _hook("built")
            _check_ours(folder_fd, made)
            _hook("before-rename")
            _move_in(folder_fd, made)
            _hook("moved")
            if on_moved is not None:
                on_moved(*made.identity)
            return made.identity
        except BaseException as exc:
            leftover = _clean_up(folder_fd, made)
            if made.name is not None and isinstance(exc, FolderImportError):
                exc.args = (f"{exc.args[0]} " + (leftover or "ForgeCommand removed the working folder it had made, so the folder is as it was."),) if exc.args else exc.args
            elif made.name is not None and isinstance(exc, (OSError, subprocess.SubprocessError)):
                raise ProjectInitError(f"ForgeCommand could not finish setting up Git ({getattr(exc, 'strerror', None) or type(exc).__name__}). Your files were not changed. "
                                       + (leftover or "ForgeCommand removed the working folder it had made, so the folder is as it was.")) from exc
            raise
        finally:
            if made.held is not None:
                os.close(made.held)
    finally:
        _release(device, 0)


def remove_commit(folder_fd: int, branch: str, identity: tuple[int, int]) -> str | None:
    """Undo ``perform_empty`` on a repository that had no commit: remove the branch file it made, only while it is the file with ``identity``.  ``None`` when it is gone; otherwise plain words."""
    try:
        git_fd = os.open(DOT_GIT, _DIRECTORY, dir_fd=folder_fd)
    except FileNotFoundError:
        return None
    except OSError:
        return "ForgeCommand could not open the .git it had made a commit in, so the commit was left where it is."
    try:
        now = _ref_identity(git_fd, branch)
        if now is None:
            return None
        if now != identity:
            return "Something else is now the branch file ForgeCommand wrote, so it left it alone and removed nothing."
        current = os.dup(git_fd)
        try:
            names = ["refs", "heads", *branch.split("/")]
            for name in names[:-1]:
                following = os.open(name, _DIRECTORY, dir_fd=current)
                os.close(current)
                current = following
            os.unlink(names[-1], dir_fd=current)
        finally:
            os.close(current)
    except OSError as exc:
        return f"ForgeCommand could not remove the commit it made ({exc.strerror or type(exc).__name__}); it is on the branch {branch}."
    finally:
        os.close(git_fd)
    return None
