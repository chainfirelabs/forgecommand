"""The sandboxed worker's read-only view of its work area (F-076).

An ACP worker runs in a sandbox whose ``/workspace`` is read-only.  It must never be given the candidate worktree itself,
because the worktree is the one authority that verification, candidate creation and recovery read.  Instead the controller
keeps one *view* directory per attempt, on disk (never in memory-backed storage), private to this user, and mounts that one
directory read-only as ``/workspace``.

* At launch the view is populated with copies of exactly the regular files the immutable scope selects (no ``.git``, no
  links), plus every file the task may write, so the worker can always read back its own changes.
* Every file write the controller mediates (one-time approval, scope check, atomic replace in the worktree) is then mirrored
  into the view with the same no-follow directory-descriptor discipline, so the worker's own read, list, glob, search and
  edit tools see the file it just wrote instead of the launch-time snapshot.
* Nothing is ever read back from the view by the controller.  Losing or damaging it can never lose a result.

The worker cannot write to the view at all; the only writer is the controller process that mediated the write.
"""
from __future__ import annotations

import os
import shutil
import stat
import uuid
from pathlib import Path
from typing import Iterable

from ..errors import PolicyBlocked
from ..scope import scope_matches

MAX_VIEW_FILES = 4096
MAX_VIEW_BYTES = 2 * 1024 * 1024 * 1024
VIEWS_DIRECTORY = "views"
_CHUNK = 1024 * 1024


def view_directory(runtime_dir: str | Path, name: str) -> Path:
    """The on-disk view directory of one attempt, next to the worktrees (``<runtime>/views/<name>``)."""
    if not name or "/" in name or name in {".", ".."} or "\x00" in name:
        raise PolicyBlocked("A workspace view name must be a single plain name")
    return Path(runtime_dir) / VIEWS_DIRECTORY / name


def select_view_files(worktree: Path, read_scope: Iterable[str], write_scope: Iterable[str] = ()) -> list[tuple[Path, str]]:
    """The regular files the worker's view holds: read-scope matches plus write-scope matches (pure; reads only the worktree).

    ``.git``, links, and anything that is not a regular file are never selected.
    """
    root = worktree.resolve()
    reads = tuple(read_scope)
    writes = tuple(write_scope)
    if not reads or not all(isinstance(item, str) and item and not Path(item).is_absolute() for item in reads):
        raise PolicyBlocked("ACP launch requires an explicit relative read scope")
    if not all(isinstance(item, str) and item and not Path(item).is_absolute() for item in writes):
        raise PolicyBlocked("ACP launch requires an explicit relative write scope")
    scopes = reads + writes
    files: list[tuple[Path, str]] = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        directory_path = Path(directory)
        dirs[:] = sorted(item for item in dirs if item != ".git" and not (directory_path / item).is_symlink())
        for name in sorted(names):
            candidate = directory_path / name
            try:
                details = candidate.stat(follow_symlinks=False)
            except OSError as exc:
                raise PolicyBlocked("ACP read scope contains an unreadable path") from exc
            if not stat.S_ISREG(details.st_mode) or candidate.is_symlink():
                continue
            relative = candidate.relative_to(root).as_posix()
            if any(scope_matches(relative, pattern) for pattern in scopes):
                files.append((candidate, relative))
    if len(files) > MAX_VIEW_FILES:
        raise PolicyBlocked("ACP read scope expands to too many files")
    return files


def _check_private_directory(path: Path) -> None:
    details = os.lstat(path)
    if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
        raise PolicyBlocked("The workspace view location is not a plain directory")
    if details.st_uid != os.getuid() or stat.S_IMODE(details.st_mode) != 0o700:
        raise PolicyBlocked("The workspace view directory must be owned by this user with mode 0700")


class WorkspaceView:
    """One attempt's read-only workspace copy; the controller is its only writer."""

    def __init__(self, root: Path):
        self.root = Path(root)

    @classmethod
    def create(cls, root: Path, *, worktree: Path, read_scope: Iterable[str], write_scope: Iterable[str] = ()) -> "WorkspaceView":
        """Make the private view directory and copy the selected files into it.  A failed copy leaves nothing behind."""
        root = Path(root)
        files = select_view_files(worktree, read_scope, write_scope)
        total = 0
        for source, _relative in files:
            try:
                total += source.stat(follow_symlinks=False).st_size
            except OSError as exc:
                raise PolicyBlocked("ACP read scope contains an unreadable path") from exc
        if total > MAX_VIEW_BYTES:
            raise PolicyBlocked("ACP read scope is too large to copy into the worker's view; narrow the read scope")
        base = root.parent
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(base, 0o700)
        os.mkdir(root, 0o700)
        os.chmod(root, 0o700)
        view = cls(root)
        try:
            for source, relative in files:
                view._copy_from(source, relative)
        except BaseException:
            view.remove()
            raise
        return view

    @classmethod
    def attach(cls, root: Path) -> "WorkspaceView":
        """Open an existing view for mirroring; refuses anything that is not this user's private directory."""
        root = Path(root)
        try:
            _check_private_directory(root)
        except OSError as exc:
            raise PolicyBlocked("The worker's view directory is unavailable") from exc
        return cls(root)

    # -- writing (controller only) ------------------------------------------------------------------------------------

    def write_bytes(self, relative: str, body: bytes, mode: int = 0o600) -> None:
        """Replace (or create) one file in the view atomically, creating parent directories as needed."""
        self._check_relative(relative)
        parent_fd, leaf = self._open_parent(relative)
        temporary = f".view-{uuid.uuid4().hex}.tmp"
        try:
            self._regular_or_missing(parent_fd, leaf)
            fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
            try:
                view = memoryview(body)
                while view:
                    view = view[os.write(fd, view):]
                os.fchmod(fd, (mode & 0o777) | 0o400)
            finally:
                os.close(fd)
            os.replace(temporary, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            os.close(parent_fd)

    def discard(self, relative: str) -> None:
        """Remove one file from the view (used when a mirror update cannot be completed, so a stale copy is never served)."""
        self._check_relative(relative)
        parent_fd, leaf = self._open_parent(relative, create=False)
        try:
            try:
                os.unlink(leaf, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        finally:
            os.close(parent_fd)

    def remove(self) -> bool:
        """Delete this view directory and nothing else.  Idempotent; never follows links; never touches a worktree."""
        return remove_view(self.root)

    # -- internals ----------------------------------------------------------------------------------------------------

    def _copy_from(self, source: Path, relative: str) -> None:
        source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            details = os.fstat(source_fd)
            if not stat.S_ISREG(details.st_mode):
                return
            parent_fd, leaf = self._open_parent(relative)
            try:
                fd = os.open(leaf, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
                try:
                    while True:
                        part = os.read(source_fd, _CHUNK)
                        if not part:
                            break
                        view = memoryview(part)
                        while view:
                            view = view[os.write(fd, view):]
                    os.fchmod(fd, (stat.S_IMODE(details.st_mode) & 0o755) | 0o400)
                finally:
                    os.close(fd)
            finally:
                os.close(parent_fd)
        finally:
            os.close(source_fd)

    @staticmethod
    def _check_relative(relative: str) -> None:
        parts = Path(relative).parts if isinstance(relative, str) else ()
        if (not parts or Path(relative).is_absolute() or any(part in {"", ".", ".."} for part in parts)
                or parts[0] == ".git"):
            raise PolicyBlocked("The workspace view accepts only plain relative paths outside .git")

    def _open_parent(self, relative: str, *, create: bool = True) -> tuple[int, str]:
        parts = Path(relative).parts
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts[:-1]:
                if create:
                    try:
                        os.mkdir(part, 0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = next_fd
            return fd, parts[-1]
        except Exception:
            os.close(fd)
            raise

    @staticmethod
    def _regular_or_missing(parent_fd: int, leaf: str) -> None:
        try:
            details = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if not stat.S_ISREG(details.st_mode):
            raise PolicyBlocked("The workspace view holds something that is not a regular file at this path")


def remove_view(path: str | Path) -> bool:
    """Remove one view directory (``<runtime>/views/<name>``).  Refuses any other location, any link, and any foreign owner."""
    target = Path(path)
    if target.parent.name != VIEWS_DIRECTORY:
        return False
    try:
        details = os.lstat(target)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode) or details.st_uid != os.getuid():
        return False
    shutil.rmtree(target, ignore_errors=True)
    return not target.exists()
