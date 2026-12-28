"""Carrying out a write to a person's own folder (FC-37.13d1c, D-140).

``carry_out`` takes the ``folder_write.WritePlan`` of a step a person approved (route FILES) and does it, file by file, in the person's folder.  There is no page and no migration here: the intents ``folder.write`` and
``folder.restore`` (``intents.py``) decide who may ask, and the page that shows a write is FC-37.13f.  ``folder_write`` writes nothing and stays that way; this module is the only place that changes the folder.

* **Recorded before and after, never during.**  One transaction refuses the write (nothing recorded) when the route is not FILES, when the step's approval no longer names the plan's attempt and commit, or
  when this repository already has a write with neither ``DONE`` nor ``FAILED``; otherwise it inserts the ``folder_writes`` row, the ``STARTED`` event and an audit row.  No transaction stays open while files
  are written.  ``DONE`` and ``FAILED`` each commit their event and an audit row.  Only ``Exception`` ends in ``FAILED``: a crash (a ``BaseException``, a killed process) leaves ``STARTED``, which a read of the
  record (``report_write``) shows as "may be partly written".
* **Order.**  Copies of every file to be replaced or deleted (into ``<copies root>/<write id>/``, folder 0700, each copy 0600 and named by its index, with a sidecar holding path, owner, group, mode, extended
  attributes and blob); new folders, one at a time; the files; a last look that the folder is still the one that was planned; ``DONE``.  The folder is never trusted from the plan: every path is walked again
  from the held folder one component at a time, ``O_NOFOLLOW``, on the same device, with no ``.git`` in any folder on the way.  The parent is made durable after every copy, swap, deletion and new folder.
* **A replacement is exchanged, then looked at.**  ``renameat2(RENAME_EXCHANGE)`` puts the new file in place and the old one under the temporary name; a regular file that holds the base goes, anything else is
  exchanged back and the write stops, the person's edit in place.  Where the exchange is not supported the file is compared to the base immediately before an ordinary rename (the one window the contract names).
  A deletion moves the file aside without replacing, compares, then removes or moves it back; a folder is never removed.  A new file is installed with ``link`` (never replacing), so a file that appeared is kept.
* **Metadata.**  The temporary file starts 0600.  A replacement gets the original owner and group where they differ, loses any attribute the original lacked (an ACL inherited from a default ACL), gets the saved
  values, and the original mode with the candidate's execute bits, set by ``fchmod`` (never through the umask) and read back before the swap.  A new file or folder keeps what it inherited and gets ``new_mode``.
* **A failure stops and says what is where.**  Nothing is rolled back; the report names the stage, each file's outcome, the folders made, the temporary names left, where the copies are and whether anything in the
  folder changed.  Failure cleanup removes only a temporary file proven to be the one this write created; never the displaced file unless it holds the base; never a copy.

* **A crash is read, not repaired (FC-37.13d1c2).**  ``report_write`` and ``unfinished_writes`` only read: a write whose newest event is ``STARTED`` is compared with the folder (each path ``base``, ``written``,
  ``different`` or ``unreadable``, by content), nothing is recorded or changed, and the text says "may be partly written".

* **A write is put back by a restore (FC-37.13d2a).**  ``restore_write`` takes a write by its id and, file by file, puts the folder back as it was before it: an added file is moved aside, compared and removed;
  a replaced file gets its saved copy (checked against its sidecar and the base, with the original owner, group, mode and attributes), exchanged in, and what came out is removed only if it is the new version;
  a deleted file gets its copy by ``link``, never replacing; new folders go last, deepest first, only if empty.  A file that is not as the write left it, a temporary name that holds something else and a copy that
  does not check are left alone and named; a repeat changes nothing already put back.  A kernel lock on ``<copies root>/.locks/`` tells a running write or restore from a crashed one.  ``folder.restore`` (``intents.py``) calls it.

* **A bundle is not carried out here (FC-37.13e, D-146).**  ``carry_out`` takes FILES only.  A folder whose root holds a ``.git`` is handed a Git bundle by ``folder_bundle``, which reuses ``_locked``, ``_unfit``, ``_start``, ``_record``
  and the system calls below; ``restore_write`` and ``report_write`` dispatch a BUNDLE write to it (a restore removes the bundle file it made, only when the file is as recorded, and needs no ``.git`` gone and no copies).

The system calls are small module functions (``_fsync_file``, ``_exchange``, ``_rmdir``, ...) so a test can replace one.  This module names no model, provider or product.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import stat
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Iterator

from . import __version__
from . import dependency_state
from . import directory_grants as dg
from . import folder_import as fi
from .database import utc_now
from .folder_write import FolderWriteRefused, WritePlan, _sha1_of

POLICY = "folder-write-1"
COPY_SCHEMA = "folder-copy-1"
FILES_SHOWN = 500                    # (files, folders and names kept in a report and its record; the rest are counted)
TEXT_LIMIT = 200_000                 # (the report text; the record holds at most 1 MiB)
_NAME_LIMIT = 300
_DETAIL_LIMIT = 1024 * 1024 - 4096
_ACL = "system.posix_acl_access"
_UNSUPPORTED = (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP)
_RENAME_NOREPLACE, _RENAME_EXCHANGE = 1, 2
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def _count(number: int, one: str, many: str) -> str:
    """``1 file`` or ``2 files``: the number and the word that is true for it."""
    return f"{number} {one if number == 1 else many}"


@dataclass(frozen=True)
class WriteResult:
    write_id: str
    state: str            # DONE or FAILED
    report: str           # plain words: what was done, or what stopped and where everything is


class _Stop(Exception):
    """The write must stop, for a reason a person can read (not a bug)."""


# ====================================================================================================== system calls (small, so a test can replace one)
def _fsync_file(descriptor: int) -> None:
    os.fsync(descriptor)


def _fsync_dir(descriptor: int) -> None:
    os.fsync(descriptor)


def _renameat2(directory: int, old: str, new: str, flags: int) -> None:
    try:
        function = ctypes.CDLL(None, use_errno=True).renameat2
    except (AttributeError, OSError):
        raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS)) from None
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    if function(directory, os.fsencode(old), directory, os.fsencode(new), flags) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _exchange(directory: int, first: str, second: str) -> None:
    """Swap two names in one folder in a single step."""
    _renameat2(directory, first, second, _RENAME_EXCHANGE)


def _move_aside(directory: int, name: str, aside: str) -> None:
    """Rename ``name`` to ``aside`` unless ``aside`` exists."""
    _renameat2(directory, name, aside, _RENAME_NOREPLACE)


def _rename_over(directory: int, source: str, target: str) -> None:
    os.rename(source, target, src_dir_fd=directory, dst_dir_fd=directory)


def _link_new(directory: int, source: str, target: str) -> None:
    os.link(source, target, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)


def _unlink(directory: int, name: str) -> None:
    os.unlink(name, dir_fd=directory)


def _rmdir(directory: int, name: str) -> None:
    """Remove an empty folder; a link at ``name`` is an error (``ENOTDIR``), never followed."""
    os.rmdir(name, dir_fd=directory)


def _git_blob(repo: Path, blob: str, consume: Callable[[bytes], None]) -> None:
    """The bytes of one blob of the managed repository, by a hardened Git read, handed to ``consume`` as they arrive."""
    command = ["git", "-C", str(repo), *sum((["-c", item] for item in fi._CONFIG), []), "cat-file", "blob", blob]
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, env=dict(fi._ENV))
    except OSError as exc:
        raise _Stop("Git could not be run to read the new version of a file") from exc
    timer = threading.Timer(fi._GIT_TIMEOUT, process.kill)
    timer.daemon = True
    timer.start()
    try:
        assert process.stdout is not None
        while True:
            chunk = os.read(process.stdout.fileno(), fi.CHUNK)
            if not chunk:
                break
            consume(chunk)
        if process.wait() != 0:
            raise _Stop("Git could not read the new version of a file from ForgeCommand's copy of the folder")
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
        process.wait()
        if process.stdout is not None:
            process.stdout.close()


# ====================================================================================================== the work
def _short(text: str) -> str:
    return fi._show(text)[:_NAME_LIMIT]


class _Run:
    """One write's file work.  Holds what a report needs; every stop raises, nothing is rolled back."""

    def __init__(self, plan: WritePlan, manifest: dict[str, Any], write_id: str, copies_root: Path, repo: Path) -> None:
        self.plan, self.write_id, self.copies_root, self.repo = plan, write_id, copies_root, repo
        self.path = plan.path
        self.files: list[dict[str, Any]] = manifest["files"]
        self.folders: list[dict[str, Any]] = manifest["new_folders"]
        self.device = plan.device
        self.stage = "opening the folder"
        self.current: str | None = None
        self.outcome: dict[str, str] = {item["path"]: "not reached" for item in self.files}
        self.created: list[str] = []
        self.left: list[str] = []
        self.touched: set[str] = set()
        self.copies_dir: Path | None = None
        self.copies_made = 0
        self.values: dict[str, dict[str, bytes]] = {}
        self.root = -1

    # ---- the whole job
    def execute(self) -> None:
        try:
            self.root = dg.open_directory(self.plan.path)
        except dg.DirectoryGrantError as exc:
            raise _Stop(f"the folder cannot be opened ({exc})") from None
        try:
            if dg.identity_of(self.root) != (self.plan.device, self.plan.inode):
                raise _Stop(f"{self.plan.path} is no longer the folder that was planned (it was replaced by another with the same path)")
            self.make_copies()
            self.make_folders()
            self.write_files()
            self.stage = "checking the folder at the end"
            self.current = None
            try:
                same = dg.inspect_directory(self.plan.path) == (self.plan.device, self.plan.inode)
            except dg.DirectoryGrantError:
                same = False
            if not same:
                raise _Stop(f"{self.plan.path} was replaced by another folder while it was being written")
        finally:
            os.close(self.root)

    # ---- walking
    @staticmethod
    def has_git(descriptor: int) -> bool:
        try:
            os.lstat(".git", dir_fd=descriptor)
        except FileNotFoundError:
            return False
        except OSError:
            return True              # (cannot be looked inside: treated as unsafe)
        return True

    @contextlib.contextmanager
    def parent_of(self, relative: str) -> Iterator[tuple[int, str]]:
        """The held folder that holds ``relative`` and its last name, walked from the root one component at a time."""
        *parents, name = relative.split("/")
        held: list[int] = []
        try:
            if self.has_git(self.root):
                raise _Stop(f"{self.path} holds a .git now, so it is changed with Git, not file by file")
            current = self.root
            walked = ""
            for part in parents:
                walked = f"{walked}/{part}" if walked else part
                try:
                    descriptor = os.open(part, _DIRECTORY, dir_fd=current)
                except OSError as exc:
                    raise _Stop(f"the folder {_short(walked)} cannot be opened as a folder now ({exc.strerror}); it may have become a link or a file") from None
                held.append(descriptor)
                if os.fstat(descriptor).st_dev != self.device:
                    raise _Stop(f"{_short(walked)} is on another device than the folder")
                if self.has_git(descriptor):
                    raise _Stop(f"{_short(walked)} holds a .git now, so it is changed with Git, not file by file")
                current = descriptor
            yield current, name
        finally:
            for descriptor in held:
                os.close(descriptor)

    def temp_name(self, index: int) -> str:
        return f".forgecommand-{self.write_id}-{index}"

    # ---- phase 1: copies
    def make_copies(self) -> None:
        self.stage = "copying the files that will be replaced or deleted"
        todo = [(index, item) for index, item in enumerate(self.files) if item["action"] in ("replace", "delete")]
        if not todo:
            return
        root = self.copies_root
        root.mkdir(parents=True, exist_ok=True, mode=0o700)       # (the lock may have made it already, so its own parent is always made durable)
        root_fd = os.open(root, _DIRECTORY)
        try:
            outer = os.open(root.parent, _DIRECTORY)
            try:
                _fsync_dir(outer)
            finally:
                os.close(outer)
            os.mkdir(self.write_id, 0o700, dir_fd=root_fd)
            self.copies_dir = root / self.write_id
            folder = os.open(self.write_id, _DIRECTORY, dir_fd=root_fd)
            try:
                os.fchmod(folder, 0o700)
                _fsync_dir(folder)
                _fsync_dir(root_fd)
                for index, item in todo:
                    self.current = item["path"]
                    self.copy_one(index, item, folder, root_fd)
            finally:
                os.close(folder)
        finally:
            os.close(root_fd)
        self.current = None

    def copy_one(self, index: int, item: dict[str, Any], folder: int, root_fd: int) -> None:
        path = item["path"]
        with self.parent_of(path) as (parent, name):
            try:
                source = os.open(name, _READ, dir_fd=parent)
            except OSError as exc:
                raise _Stop(f"{_short(path)} cannot be opened now ({exc.strerror}); it is gone, is now a link, or may not be read") from None
            try:
                info = os.fstat(source)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != self.device:
                    raise _Stop(f"{_short(path)} is no longer a plain file with one name on the folder's device")
                if (info.st_uid, info.st_gid, f"{stat.S_IMODE(info.st_mode):04o}") != (item["uid"], item["gid"], item["mode"]):
                    raise _Stop(f"the owner, group or mode of {_short(path)} changed since the plan was made")
                try:
                    names = sorted(os.listxattr(source))
                except OSError as exc:
                    if exc.errno not in (errno.ENOTSUP, errno.ENODATA):
                        raise
                    names = []
                if names != item["xattrs"]:
                    raise _Stop(f"the extended attributes of {_short(path)} changed since the plan was made")
                values = {attribute: os.getxattr(source, attribute) for attribute in names}
                self.save_copy(index, item, source, info.st_size, values, folder, root_fd)
                self.values[path] = values
            finally:
                os.close(source)

    def save_copy(self, index: int, item: dict[str, Any], source: int, size: int, values: dict[str, bytes], folder: int, root_fd: int) -> None:
        path = item["path"]
        digest = hashlib.sha1(b"blob %d\0" % size, usedforsecurity=False)
        copy_part, side_part = f".{index}.partial", f".{index}.json.partial"
        target = os.open(copy_part, _CREATE, 0o600, dir_fd=folder)
        try:
            os.fchmod(target, 0o600)
            count = 0
            while True:
                chunk = os.read(source, fi.CHUNK)
                if not chunk:
                    break
                count += len(chunk)
                digest.update(chunk)
                view = memoryview(chunk)
                while view:
                    view = view[os.write(target, view):]
            if count != size or digest.hexdigest() != item["base_blob"]:
                raise _Stop(f"{_short(path)} no longer holds what the folder was started from")
            _fsync_file(target)
        finally:
            os.close(target)
        sidecar = {"schema": COPY_SCHEMA, "write_id": self.write_id, "index": index, "path": path, "action": item["action"], "uid": item["uid"], "gid": item["gid"], "mode": item["mode"],
                   "xattrs": {key: base64.b64encode(value).decode("ascii") for key, value in values.items()}, "blob": item["base_blob"], "size": size}
        text = json.dumps(sidecar, sort_keys=True, ensure_ascii=True).encode("ascii")
        side = os.open(side_part, _CREATE, 0o600, dir_fd=folder)
        try:
            os.fchmod(side, 0o600)
            view = memoryview(text)
            while view:
                view = view[os.write(side, view):]
            _fsync_file(side)
        finally:
            os.close(side)
        os.rename(side_part, f"{index}.json", src_dir_fd=folder, dst_dir_fd=folder)       # (the sidecar first: a copy that exists always has its sidecar)
        os.rename(copy_part, str(index), src_dir_fd=folder, dst_dir_fd=folder)
        self.copies_made += 1
        _fsync_dir(folder)
        _fsync_dir(root_fd)

    def tidy_partial_copies(self) -> None:
        if self.copies_dir is None:
            return
        with contextlib.suppress(OSError):
            for name in os.listdir(self.copies_dir):
                if name.endswith(".partial"):
                    os.unlink(self.copies_dir / name)

    # ---- phase 2: new folders
    def make_folders(self) -> None:
        self.stage = "making the new folders"
        for item in self.folders:
            path, mode = item["path"], int(item["mode"], 8)
            self.current = path
            with self.parent_of(path) as (parent, name):
                try:
                    os.mkdir(name, 0o700, dir_fd=parent)
                except FileExistsError:
                    raise _Stop(f"{_short(path)} appeared in the folder after the plan was made; it was kept as it is") from None
                self.created.append(_short(path))
                made = os.open(name, _DIRECTORY, dir_fd=parent)
                try:
                    if os.fstat(made).st_dev != self.device:
                        raise _Stop(f"{_short(path)} is on another device than the folder")
                    os.fchmod(made, mode)
                    if stat.S_IMODE(os.fstat(made).st_mode) != mode:
                        raise _Stop(f"the mode of the new folder {_short(path)} could not be set")
                finally:
                    os.close(made)
                _fsync_dir(parent)
        self.current = None

    # ---- phase 3: files
    def write_files(self) -> None:
        for index, item in enumerate(self.files):
            path = item["path"]
            self.stage = f"writing {_short(path)}"
            self.current = path
            with self.parent_of(path) as (parent, name):
                temp = self.temp_name(index)
                try:
                    {"add": self.add, "replace": self.replace, "delete": self.delete}[item["action"]](index, item, parent, name, temp)
                except Exception:
                    self.sweep(parent, temp, path)
                    raise
                _fsync_dir(parent)
            if path in self.touched:
                self.outcome[path] = "written"
        self.current = None

    def sweep(self, parent: int, temp: str, path: str) -> None:
        """After a failure: any temporary name still in the folder is named in the report."""
        try:
            os.lstat(temp, dir_fd=parent)
        except OSError:
            return
        shown = _short(os.path.join(os.path.dirname(path), temp))
        if shown not in self.left:
            self.left.append(shown)

    def new_temp(self, parent: int, temp: str, path: str) -> tuple[int, int]:
        try:
            descriptor = os.open(temp, _CREATE, 0o600, dir_fd=parent)
        except OSError as exc:
            raise _Stop(f"a temporary file for {_short(path)} could not be made ({exc.strerror})") from None
        return descriptor, os.fstat(descriptor).st_ino

    def fill(self, descriptor: int, item: dict[str, Any]) -> None:
        size = int(item["candidate_size"])
        digest = hashlib.sha1(b"blob %d\0" % size, usedforsecurity=False)
        count = 0

        def consume(chunk: bytes) -> None:
            nonlocal count
            count += len(chunk)
            if count > size:
                raise _Stop(f"the new version of {_short(item['path'])} is longer than the plan said")
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                view = view[os.write(descriptor, view):]

        _git_blob(self.repo, item["candidate_blob"], consume)
        if count != size or os.fstat(descriptor).st_size != size or digest.hexdigest() != item["candidate_blob"]:
            raise _Stop(f"the new version of {_short(item['path'])} read from ForgeCommand's copy is not the approved one")

    def discard(self, parent: int, temp: str, ino: int) -> None:
        """Remove the temporary name only if it is still the very file this write made (so it holds nothing of the person's)."""
        try:
            seen = os.lstat(temp, dir_fd=parent)
            if seen.st_ino == ino and seen.st_dev == self.device and stat.S_ISREG(seen.st_mode):
                _unlink(parent, temp)
                with contextlib.suppress(OSError):
                    _fsync_dir(parent)
        except OSError:
            return

    # ---- add
    def add(self, index: int, item: dict[str, Any], parent: int, name: str, temp: str) -> None:
        path = item["path"]
        descriptor, ino = self.new_temp(parent, temp, path)
        try:
            try:
                self.fill(descriptor, item)
                mode = int(item["new_mode"], 8)
                os.fchmod(descriptor, mode)
                if stat.S_IMODE(os.fstat(descriptor).st_mode) != mode:
                    raise _Stop(f"the mode of the new file {_short(path)} could not be set")
                _fsync_file(descriptor)
            finally:
                os.close(descriptor)
            try:
                _link_new(parent, temp, name)
            except FileExistsError:
                raise _Stop(f"{_short(path)} appeared in the folder after the plan was made; it was kept as it is") from None
            self.touched.add(path)
            _unlink(parent, temp)
        except Exception:
            self.discard(parent, temp, ino)
            raise

    # ---- replace
    def replace(self, index: int, item: dict[str, Any], parent: int, name: str, temp: str) -> None:
        path = item["path"]
        descriptor, ino = self.new_temp(parent, temp, path)
        try:
            try:
                self.fill(descriptor, item)
                self.set_metadata(descriptor, item)
                _fsync_file(descriptor)
            finally:
                os.close(descriptor)
            self.swap_in(parent, name, temp, item)
        except Exception:
            self.discard(parent, temp, ino)
            raise

    def set_metadata(self, descriptor: int, item: dict[str, Any]) -> None:
        path, wanted = item["path"], item["xattrs"]
        saved = self.values[path]
        info = os.fstat(descriptor)
        if (info.st_uid, info.st_gid) != (item["uid"], item["gid"]):
            os.fchown(descriptor, item["uid"] if info.st_uid != item["uid"] else -1, item["gid"] if info.st_gid != item["gid"] else -1)
        for attribute in self.attributes(descriptor):
            if attribute not in wanted and (attribute.startswith("user.") or attribute == _ACL):
                os.removexattr(descriptor, attribute)
        for attribute in wanted:
            if not attribute.startswith("security."):
                os.setxattr(descriptor, attribute, saved[attribute])
        original = int(item["mode"], 8)
        if bool(original & 0o100) == bool(item["executable"]):
            mode = original
        else:
            mode = original | ((original & 0o444) >> 2) if item["executable"] else original & ~0o111
        os.fchmod(descriptor, mode)
        if stat.S_IMODE(os.fstat(descriptor).st_mode) != mode:
            raise _Stop(f"the mode of the new version of {_short(path)} could not be set")
        names = [attribute for attribute in self.attributes(descriptor) if not attribute.startswith("security.")]
        if names != [attribute for attribute in wanted if not attribute.startswith("security.")]:
            raise _Stop(f"the extended attributes of the new version of {_short(path)} could not be kept")
        for attribute in names:
            if (attribute != _ACL or mode == original) and os.getxattr(descriptor, attribute) != saved[attribute]:
                raise _Stop(f"the extended attribute {attribute} of the new version of {_short(path)} could not be kept")

    @staticmethod
    def attributes(descriptor: int) -> list[str]:
        try:
            return sorted(os.listxattr(descriptor))
        except OSError as exc:
            if exc.errno in (errno.ENOTSUP, errno.ENODATA):
                return []
            raise

    @staticmethod
    def holds(parent: int, name: str, blob: str) -> str:
        """``base`` when ``name`` is a plain file holding exactly ``blob``, ``gone`` when it does not exist, otherwise ``other``."""
        try:
            seen = os.lstat(name, dir_fd=parent)
        except FileNotFoundError:
            return "gone"
        if not stat.S_ISREG(seen.st_mode):
            return "other"
        try:
            descriptor = os.open(name, _READ, dir_fd=parent)
        except FileNotFoundError:
            return "gone"
        except OSError:
            return "other"
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size > fi.MAX_BYTES:
                return "other"
            return "base" if _sha1_of(descriptor, info.st_size) == blob else "other"
        finally:
            os.close(descriptor)

    def edited(self, item: dict[str, Any], what: str) -> _Stop:
        return _Stop(f"{_short(item['path'])} {what}; the version in the folder was left as it is")

    def swap_in(self, parent: int, name: str, temp: str, item: dict[str, Any]) -> None:
        path, base = item["path"], item["base_blob"]
        try:
            _exchange(parent, temp, name)
        except FileNotFoundError:
            raise _Stop(f"{_short(path)} was removed while it was being written; it was not put back") from None
        except OSError as exc:
            if exc.errno not in _UNSUPPORTED:
                raise
            state = self.holds(parent, name, base)                   # (no exchange here: compare, then rename at once; the window the contract names)
            if state == "gone":
                raise _Stop(f"{_short(path)} was removed while it was being written; it was not put back")
            if state != "base":
                raise self.edited(item, "was changed while it was being written")
            _rename_over(parent, temp, name)
            self.touched.add(path)
            return
        self.touched.add(path)
        state = self.holds(parent, temp, base)
        if state == "base":
            _unlink(parent, temp)
            return
        if state == "gone":
            raise _Stop(f"the file displaced from {_short(path)} was removed by something else during the write, so ForgeCommand cannot put it back; "
                        "the copy from before the write is kept, and the new version is in place")
        try:
            _exchange(parent, temp, name)                            # (what came out is not the base: put the person's file back)
        except OSError:
            self.left.append(_short(os.path.join(os.path.dirname(path), temp)))
            raise _Stop(f"{_short(path)} was changed while it was being written and the version in the folder could not be put back: it is kept under the name {_short(temp)} in the same folder, "
                        "and the new version is in place") from None
        self.touched.discard(path)
        with contextlib.suppress(OSError):
            _fsync_dir(parent)
        raise self.edited(item, "was changed while it was being written")

    # ---- delete
    def delete(self, index: int, item: dict[str, Any], parent: int, name: str, temp: str) -> None:
        path, base = item["path"], item["base_blob"]
        try:
            _move_aside(parent, name, temp)
        except FileNotFoundError:
            raise _Stop(f"{_short(path)} is already gone; nothing was deleted") from None
        except OSError as exc:
            if exc.errno not in _UNSUPPORTED:
                raise
            state = self.holds(parent, name, base)
            if state == "gone":
                raise _Stop(f"{_short(path)} is already gone; nothing was deleted") from None
            if state != "base":
                raise self.edited(item, "was changed after it was checked") from None
            _unlink(parent, name)
            self.touched.add(path)
            return
        self.touched.add(path)
        state = self.holds(parent, temp, base)
        if state == "base":
            _unlink(parent, temp)
            return
        if state == "gone":
            raise _Stop(f"the file displaced from {_short(path)} was removed by something else during the write, so ForgeCommand cannot put it back; "
                        "the copy from before the write is kept")
        try:
            _move_aside(parent, temp, name)
        except OSError:
            self.left.append(_short(os.path.join(os.path.dirname(path), temp)))
            raise _Stop(f"{_short(path)} was changed after it was checked and could not be put back under its name: the version in the folder is kept as {_short(temp)} in the same folder") from None
        self.touched.discard(path)
        with contextlib.suppress(OSError):
            _fsync_dir(parent)
        raise self.edited(item, "was changed after it was checked")

    # ---- reports
    def counts(self) -> dict[str, int]:
        found = {"written": 0, "not reached": 0, "kept": 0}
        for state in self.outcome.values():
            found[state] += 1
        return found

    def mark_failed_file(self) -> None:
        if self.current is not None and self.current in self.outcome and self.outcome[self.current] == "not reached":
            self.outcome[self.current] = "written" if self.current in self.touched else "kept"
        for path in self.touched:
            if path in self.outcome:
                self.outcome[path] = "written"

    def lines(self) -> dict[str, Any]:
        listing = [{"path": _short(path), "outcome": state} for path, state in list(self.outcome.items())[:FILES_SHOWN]]
        return {"files": listing, "files_more": max(0, len(self.outcome) - FILES_SHOWN), "counts": self.counts(),
                "folders_created": self.created[:FILES_SHOWN], "folders_created_more": max(0, len(self.created) - FILES_SHOWN),
                "temporary_names_left": self.left[:FILES_SHOWN], "temporary_names_left_more": max(0, len(self.left) - FILES_SHOWN),
                "copies": str(self.copies_dir) if self.copies_dir is not None else None, "copies_made": self.copies_made,
                "changed": bool(self.touched or self.created)}

    def failure(self, error: Exception) -> tuple[str, dict[str, Any]]:
        self.tidy_partial_copies()
        self.mark_failed_file()
        if isinstance(error, _Stop):
            why = str(error)
        elif isinstance(error, OSError):
            why = f"the file system reported: {error.strerror or error.__class__.__name__}" + (f" ({_short(str(error.filename))})" if error.filename else "")
        else:
            why = f"an unexpected {error.__class__.__name__} stopped it"
        detail = self.lines()
        counts = detail["counts"]
        parts = [f"The write to the folder stopped while {self.stage}: {why}.",
                 f"Of {len(self.outcome)} files, {counts['written']} were written, {counts['kept']} were kept as they are in the folder, and {counts['not reached']} were not reached."]
        if self.current in self.outcome:
            parts.append(f"The file it stopped at: {_short(str(self.current))}.")
        if self.created:
            parts.append("New folders made and left in place: " + "; ".join(self.created[:20]) + (f"; and {len(self.created) - 20} more." if len(self.created) > 20 else "."))
        if self.left:
            parts.append("Temporary names left in the folder (look before removing them; one may be someone's own): " + "; ".join(self.left[:20])
                         + (f"; and {len(self.left) - 20} more." if len(self.left) > 20 else "."))
        if self.copies_dir is not None:
            parts.append(f"Copies of the files as they were before are in {self.copies_dir}.")
        parts.append("Something in the folder has changed." if detail["changed"] else "Nothing in the folder was changed.")
        parts.append("ForgeCommand did not undo anything by itself; the rest is left for a restore.")
        text = " ".join(parts)[:TEXT_LIMIT]
        detail.update({"report": text, "stage": self.stage, "file": _short(str(self.current)) if self.current else None, "reason": why[:2000]})
        return text, detail

    def success(self) -> tuple[str, dict[str, Any]]:
        self.mark_failed_file()
        actions = {kind: sum(1 for item in self.files if item["action"] == kind) for kind in ("add", "replace", "delete")}
        text = (f"{len(self.files)} files were written to the folder ({actions['add']} added, {actions['replace']} replaced, {actions['delete']} deleted) and "
                f"{len(self.created)} new folders were made."
                + (f" Copies of the files as they were before are in {self.copies_dir}." if self.copies_dir is not None else ""))
        detail = self.lines()
        detail.update({"report": text})
        return text, detail


# ====================================================================================================== records
def _detail_json(detail: dict[str, Any]) -> str:
    text = json.dumps(detail, sort_keys=True, ensure_ascii=True)
    if len(text.encode("ascii")) > _DETAIL_LIMIT:
        text = json.dumps({"report": str(detail.get("report", ""))[:2000], "changed": detail.get("changed"), "copies": detail.get("copies"), "truncated": True}, ensure_ascii=True)
    return text


def _record(controller: Any, write: _Row, actor: str, event: str, detail: dict[str, Any], *, outcome: str) -> None:
    db = controller.db
    audit_details = {"write_id": write.write_id, "event": event, "route": write.route, "files": write.files, "changed": detail.get("changed"), "copies": detail.get("copies")}
    with db.transaction() as connection:
        connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES(?,?,?,?,?)", (write.write_id, event, actor, _detail_json(detail), utc_now()))
        db.audit(connection, actor=actor[:128] or "controller", event_type=f"FOLDER_WRITE_{event}", reason=f"a write to a person's folder: {event.lower()}", controller_version=__version__,
                 policy_version=POLICY, repository_id=write.repository_id, task_id=write.task_id, attempt_id=write.attempt_id, commit_sha=write.candidate_sha,
                 details=audit_details, correlation={"outcome_class": outcome})


@dataclass(frozen=True)
class _Row:
    """What an event and its audit row name about a write (a plan has it all; a restore has only the row)."""
    write_id: str
    repository_id: str
    task_id: str
    attempt_id: str
    candidate_sha: str
    route: str
    files: int


_LOCK_WAIT = 0.2          # (seconds in all that ``_locked`` waits for a held lock, so a read of whether a write is running, which holds it for a moment, cannot refuse a write)


def _lock_name(repository_id: str) -> str:
    return hashlib.sha256(repository_id.encode("utf-8")).hexdigest() + ".lock"


def write_running(copies_root: Path, repository_id: str) -> bool | None:
    """Is a write or a restore of this folder running now?  ``True``: its lock is held.  ``False``: the lock is free, or was never made (nothing has been written).  ``None``: it could not be told, never guessed.
    Opens the lock file read only without creating it or ``.locks``, takes a shared lock without waiting and lets it go at once."""
    try:
        top = os.open(Path(copies_root), _DIRECTORY)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    try:
        try:
            folder = os.open(".locks", _DIRECTORY, dir_fd=top)
        except FileNotFoundError:
            return False
        except OSError:
            return None
        try:
            try:
                descriptor = os.open(_lock_name(repository_id), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
            except FileNotFoundError:
                return False
            except OSError:
                return None
            try:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except OSError as exc:
                    return True if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN) else None
                with contextlib.suppress(OSError):
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                return False
            finally:
                os.close(descriptor)
        finally:
            os.close(folder)
    finally:
        os.close(top)


@contextlib.contextmanager
def _locked(copies_root: Path, repository_id: str) -> Iterator[None]:
    """Hold this folder's lock for the whole of a write or a restore: a kernel ``flock`` on ``<copies root>/.locks/<digest>.lock``, gone when the process is.  Refuses plainly when it is held, after waiting up to ``_LOCK_WAIT`` in all."""
    name = _lock_name(repository_id)
    try:
        Path(copies_root).mkdir(parents=True, exist_ok=True, mode=0o700)
        top = os.open(copies_root, _DIRECTORY)
        try:
            with contextlib.suppress(FileExistsError):
                os.mkdir(".locks", 0o700, dir_fd=top)
            folder = os.open(".locks", _DIRECTORY, dir_fd=top)
            try:
                os.fchmod(folder, 0o700)
                descriptor = os.open(name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
            finally:
                os.close(folder)
        finally:
            os.close(top)
    except OSError as exc:
        raise FolderWriteRefused(f"The place where ForgeCommand keeps its copies cannot be opened ({exc.strerror}), so a write to this folder cannot be told apart from one that is already running.",
                                 "Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need, and the record of this write is kept as it is.") from None
    try:
        waited = 0.0
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EWOULDBLOCK, errno.EAGAIN):
                    raise FolderWriteRefused("The lock could not be taken on the place where ForgeCommand keeps its copies, so a write to this folder cannot be told apart from one that is already running.",
                                             "Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need, and the record of this write is kept as it is.") from None
                if waited >= _LOCK_WAIT:
                    raise FolderWriteRefused("Another write to this folder, or a restore of one, is running now.", "Wait for it to finish, then try again.") from None
                time.sleep(0.02)
                waited += 0.02
        yield
    finally:
        os.close(descriptor)


def _unfit(plan: WritePlan, routes: tuple[str, ...] = ("FILES",)) -> None:
    """Refuse a plan whose route is not one of ``routes`` (``carry_out`` takes FILES only; ``folder_bundle`` passes BUNDLE) or whose manifest does not match its digest."""
    if plan.route not in routes:
        raise FolderWriteRefused("Only the file by file route can be carried out here." if routes == ("FILES",) else "This write is not of the route that is carried out here.", "Ask for the work to be handed over another way.")
    if hashlib.sha256(plan.manifest_json.encode("ascii")).hexdigest() != plan.manifest_digest:
        raise FolderWriteRefused("The list of what would be written does not match its recorded digest.", "Plan the write again.")


def _start(controller: Any, plan: WritePlan, write_id: str, actor: str, routes: tuple[str, ...] = ("FILES",)) -> Path:
    """Refuse (recording nothing) or commit the row and ``STARTED``; returns the managed repository's path.  The caller holds the folder's lock."""
    _unfit(plan, routes)
    db = controller.db
    with db.transaction() as connection:
        named = dependency_state.approval_binding(connection, plan.task_id)
        if named != {"attempt_id": plan.attempt_id, "candidate_sha": plan.candidate_sha}:
            raise FolderWriteRefused("The approval of this step no longer names the result that was planned: the result, the approval or the step's state has changed.",
                                     "Review and approve the result again, then plan the write again.")
        busy = connection.execute(f"SELECT w.write_id, {fi._NEWEST}, w.task_id, w.route FROM folder_writes w WHERE w.repository_id=? AND {fi._UNFINISHED} ORDER BY w.created_at DESC, w.write_id DESC LIMIT 1", (plan.repository_id,)).fetchone()
        if busy is not None:
            handed = busy[3] == "BUNDLE"
            if busy[1] == "RESTORE_STARTED":
                if handed:
                    raise FolderWriteRefused(f"A restore of the hand-over {busy[0]} was cut short, so the bundle file it handed over may be only partly removed, and a new write must not go over it. Nothing in the working files of the folder was touched by it.",
                                             f"Run the restore of {busy[0]} again: on the card of step {busy[2]} on its review page, press \"Put the folder back\" (or \"Remove the bundle\" for a hand-over). Then write again.")
                raise FolderWriteRefused(f"A restore of the write {busy[0]} was cut short, so the folder may be partly put back, and a new write must not go over it.",
                                         f"Run the restore of {busy[0]} again: on the card of step {busy[2]} on its review page, press \"Put the folder back\" (or \"Remove the bundle\" for a hand-over). Then write again.")
            if handed:
                raise FolderWriteRefused(f"The hand-over {busy[0]} was cut short, so the bundle file in the folder's .git may be only partly in place, and a new write must not go over it. Nothing in the working files of the folder was touched by it.",
                                         f"Remove it with a restore of {busy[0]}: on the card of step {busy[2]} on its review page, press \"Remove the bundle\". Then write again.")
            raise FolderWriteRefused(f"The write {busy[0]} was cut short, so the folder may be partly written, and a new write must not go over it.",
                                     f"Put it back with a restore of {busy[0]}: on the card of step {busy[2]} on its review page, press \"Put the folder back\". Then write again.")
        row = connection.execute("SELECT local_checkout FROM repositories WHERE repository_id=?", (plan.repository_id,)).fetchone()
        if row is None or not row[0]:
            raise FolderWriteRefused("ForgeCommand's copy of this folder is not registered, so the result cannot be read.", "Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need, and the record of this step is kept as it is.")
        now = utc_now()
        connection.execute("INSERT INTO folder_writes(write_id,repository_id,task_id,attempt_id,candidate_sha,base_sha,route,path,device,inode,actor,manifest_json,manifest_digest,created_at) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (write_id, plan.repository_id, plan.task_id, plan.attempt_id, plan.candidate_sha, plan.base_sha, plan.route, plan.path,
                                                                  str(plan.device), str(plan.inode), actor, plan.manifest_json, plan.manifest_digest, now))
        connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES(?,?,?,?,?)",
                           (write_id, "STARTED", actor, json.dumps({"files": len(plan.manifest["files"]), "new_folders": len(plan.manifest["new_folders"])}), now))
        db.audit(connection, actor=actor[:128] or "controller", event_type="FOLDER_WRITE_STARTED", reason="a write to a person's folder: started", controller_version=__version__,
                 policy_version=POLICY, repository_id=plan.repository_id, task_id=plan.task_id, attempt_id=plan.attempt_id, commit_sha=plan.candidate_sha,
                 details={"write_id": write_id, "route": plan.route, "files": len(plan.manifest["files"]), "new_folders": len(plan.manifest["new_folders"])}, correlation={"outcome_class": "PENDING"})
    return Path(str(row[0]))


def carry_out(controller: Any, plan: WritePlan, actor: str, copies_root: Path) -> WriteResult:
    """Write the planned result into the person's folder.  Refuses (``FolderWriteRefused``, nothing recorded) or returns ``DONE`` or ``FAILED``; a crash leaves ``STARTED``.
    The folder's lock is taken before anything is recorded and held to the end, so a restore never meets a write that is still running."""
    _unfit(plan)
    write_id = "write-" + uuid.uuid4().hex
    with _locked(Path(copies_root), plan.repository_id):
        repo = _start(controller, plan, write_id, actor)
        row = _Row(write_id, plan.repository_id, plan.task_id, plan.attempt_id, plan.candidate_sha, plan.route, len(plan.manifest["files"]))
        run = _Run(plan, json.loads(plan.manifest_json), write_id, Path(copies_root), repo)
        try:
            run.execute()
        except Exception as error:
            text, detail = run.failure(error)
            _record(controller, row, actor, "FAILED", detail, outcome="FAILED")
            return WriteResult(write_id, "FAILED", text)
        text, detail = run.success()
        _record(controller, row, actor, "DONE", detail, outcome="SUCCEEDED")
        return WriteResult(write_id, "DONE", text)


# ====================================================================================================== reading a write that was cut short (read only)
@dataclass(frozen=True)
class FileState:
    path: str
    action: str           # add, replace or delete
    state: str            # base, written, different or unreadable
    reason: str


@dataclass(frozen=True)
class FolderState:
    path: str
    state: str            # folder, other, absent or unreadable
    reason: str


@dataclass(frozen=True)
class TempState:
    index: int
    path: str             # (the temporary name's path, relative to the folder)
    state: str            # absent, old, new, other or unreadable
    reason: str
    restore: bool = False  # (a name a restore made; listed only when it is there)


@dataclass(frozen=True)
class CopyState:
    index: int
    path: str
    copy: bool            # (a regular file, found without following a link)
    sidecar: bool
    complete: bool        # (both; a sidecar alone is not a copy)


@dataclass(frozen=True)
class WriteReport:
    write_id: str
    repository_id: str
    path: str
    folder_same: bool     # (the folder is still the one that was planned)
    files: tuple[FileState, ...]
    new_folders: tuple[FolderState, ...]
    temporaries: tuple[TempState, ...]
    copies: tuple[CopyState, ...]
    text: str
    running: bool | None = None     # (is a write or a restore of this folder running now: ``None`` when that could not be told)


@dataclass(frozen=True)
class UnfinishedWrite:
    write_id: str
    repository_id: str
    newest_event: str
    created_at: str


def unfinished_writes(controller: Any, repository_id: str | None = None) -> list[UnfinishedWrite]:
    """Writes whose newest event is ``STARTED`` or ``RESTORE_STARTED``, oldest first, at most ``FILES_SHOWN``.  Reads the records only, no file."""
    sql = f"SELECT w.write_id, w.repository_id, w.created_at, {fi._NEWEST} FROM folder_writes w WHERE {fi._UNFINISHED}"
    parameters: tuple[Any, ...] = ()
    if repository_id is not None:
        sql += " AND w.repository_id=?"
        parameters = (repository_id,)
    rows = controller.db.query(sql + " ORDER BY w.created_at, w.write_id LIMIT ?", (*parameters, FILES_SHOWN))
    return [UnfinishedWrite(str(row[0]), str(row[1]), str(row[3] or ""), str(row[2])) for row in rows]


def _leaf(parent: int, name: str, device: int) -> tuple[str, str, bool]:
    """Look at one name in a held folder without following a link or opening anything but a plain file: (``absent``, ``""``), (``blob``, id, owner execute bit), (``different``, why) or (``unreadable``, why)."""
    try:
        seen = os.lstat(name, dir_fd=parent)
    except FileNotFoundError:
        return "absent", "", False
    except OSError as exc:
        return "unreadable", f"it could not be looked at ({exc.strerror})", False
    if stat.S_ISLNK(seen.st_mode):
        return "different", "it is a link", False
    if not stat.S_ISREG(seen.st_mode):
        return "different", "it is not a plain file", False
    if seen.st_dev != device:
        return "different", "it is on another device than the folder", False
    try:
        descriptor = os.open(name, _READ, dir_fd=parent)
    except FileNotFoundError:
        return "absent", "", False
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "different", "it is a link", False
        return "unreadable", f"it could not be opened ({exc.strerror})", False
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            return "different", "it is not a plain file", False
        if info.st_size > fi.MAX_BYTES:
            return "different", "it is larger than ForgeCommand reads", False
        try:
            blob = _sha1_of(descriptor, info.st_size)
        except OSError as exc:
            return "unreadable", f"it could not be read ({exc.strerror})", False
        return ("blob", blob, bool(info.st_mode & stat.S_IXUSR)) if blob else ("different", "it changed while it was read", False)
    finally:
        os.close(descriptor)


@contextlib.contextmanager
def _walk(root: int, relative: str, device: int) -> Iterator[tuple[int | None, str, str]]:
    """The held folder that holds ``relative`` (walked one component at a time, ``O_NOFOLLOW``; a ``.git`` does not stop it) and its last name; or ``None`` with ``absent``, ``different`` or
    ``unreadable`` and why."""
    *parents, name = relative.split("/")
    held: list[int] = []
    try:
        current, walked = root, ""
        for part in parents:
            walked = f"{walked}/{part}" if walked else part
            try:
                descriptor = os.open(part, _DIRECTORY, dir_fd=current)
            except FileNotFoundError:
                yield None, "absent", f"the folder {_short(walked)} is not there"
                return
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    yield None, "different", f"{_short(walked)} is a link or a file, not a folder"
                else:
                    yield None, "unreadable", f"the folder {_short(walked)} could not be opened ({exc.strerror})"
                return
            held.append(descriptor)
            if os.fstat(descriptor).st_dev != device:
                yield None, "different", f"{_short(walked)} is on another device than the folder"
                return
            current = descriptor
        yield current, name, ""
    finally:
        for descriptor in held:
            os.close(descriptor)


def _content_of(root: int, relative: str, device: int, *, strict: bool = False) -> tuple[str, str, bool]:
    """(kind, value, owner execute bit) as ``_leaf``, with ``absent``/``different``/``unreadable`` also for a missing, replaced or unreadable folder on the way.  ``strict``: a folder on the way
    that is a link or a file is ``unreadable`` (nothing was seen), not ``different``."""
    with _walk(root, relative, device) as (parent, name, why):
        if parent is None:
            return ("unreadable" if strict and name == "different" else name), why, False
        return _leaf(parent, name, device)


def _classify(kind: str, value: str, action: str, base: str | None, candidate: str | None, executable: bool = False, wanted: bool | None = None) -> tuple[str, str]:
    if kind == "unreadable":
        return "unreadable", value
    if kind == "absent":
        return {"add": ("base", "it is not there, as before"), "delete": ("written", "it is not there")}.get(action, ("different", "it is not there"))
    if kind == "blob":
        if candidate is not None and value == base == candidate and wanted is not None:          # (a mode only change: content cannot tell; the owner execute bit does)
            return ("written", "it has the new mode") if executable == wanted else ("base", "it has the old mode")
        if candidate is not None and value == candidate:
            return "written", "it holds the new version"
        if base is not None and value == base:
            return "base", "it holds the old version"
        return "different", "it holds something else"
    return "different", value


def _copy_state(copies_root: Path, write_id: str, index: int, path: str) -> CopyState:
    found = {"copy": False, "sidecar": False}
    try:
        top = os.open(str(copies_root), _DIRECTORY)
    except OSError:
        return CopyState(index, path, False, False, False)
    try:
        try:
            folder = os.open(write_id, _DIRECTORY, dir_fd=top)
        except OSError:
            return CopyState(index, path, False, False, False)
        try:
            for key, name in (("copy", str(index)), ("sidecar", f"{index}.json")):
                try:
                    found[key] = stat.S_ISREG(os.lstat(name, dir_fd=folder).st_mode)
                except OSError:
                    found[key] = False
        finally:
            os.close(folder)
    finally:
        os.close(top)
    return CopyState(index, path, found["copy"], found["sidecar"], found["copy"] and found["sidecar"])


def compare_write(write_id: str, repository_id: str, path: str, device: int, inode: int, manifest: dict[str, Any], copies_root: Path) -> WriteReport:
    """Compare a manifest with the folder, reading only, whatever the write's state.  A folder that is gone or replaced compares nothing: every path is ``unreadable``."""
    files: list[dict[str, Any]] = manifest["files"]
    folders: list[dict[str, Any]] = manifest["new_folders"]
    root = -1
    same = False
    try:
        root = dg.open_directory(path)
        same = dg.identity_of(root) == (device, inode)
    except dg.DirectoryGrantError:
        pass
    states: list[FileState] = []
    made: list[FolderState] = []
    temps: list[TempState] = []
    restore_temps: list[TempState] = []        # (a restore's own names, after the write's, and only where present)
    try:
        for index, item in enumerate(files):
            relative, action = item["path"], item["action"]
            base, candidate = item.get("base_blob"), item.get("candidate_blob")
            if not same:
                states.append(FileState(relative, action, "unreadable", "the folder is gone or is not the one that was planned, so nothing was compared"))
                continue
            kind, value, executable = _content_of(root, relative, device)
            wanted = item.get("executable")
            states.append(FileState(relative, action, *_classify(kind, value, action, base, candidate, executable, wanted if isinstance(wanted, bool) else None)))
            parent_path = relative.rsplit("/", 1)[0] + "/" if "/" in relative else ""
            temps.append(_temp_state(root, f"{parent_path}.forgecommand-{write_id}-{index}", device, index, item))
            again = _temp_state(root, f"{parent_path}.forgecommand-{write_id}-r{index}", device, index, item)
            if again.state in ("old", "new", "other"):
                restore_temps.append(replace(again, restore=True))
        for item in folders:
            relative = item["path"]
            if not same:
                made.append(FolderState(relative, "unreadable", "the folder is gone or is not the one that was planned, so nothing was compared"))
                continue
            made.append(_folder_state(root, relative, device))
    finally:
        if root >= 0:
            os.close(root)
    copies = tuple(_copy_state(Path(copies_root), write_id, index, item["path"]) for index, item in enumerate(files) if item["action"] in ("replace", "delete"))
    temps.extend(restore_temps)
    report = WriteReport(write_id, repository_id, path, same, tuple(states), tuple(made), tuple(temps), copies, "")
    return WriteReport(write_id, repository_id, path, same, report.files, report.new_folders, report.temporaries, report.copies, _report_text(report))


def _temp_state(root: int, temp: str, device: int, index: int, item: dict[str, Any]) -> TempState:
    base, candidate = item.get("base_blob"), item.get("candidate_blob")
    kind, value, executable = _content_of(root, temp, device, strict=True)
    if kind == "absent":
        return TempState(index, temp, "absent", "")
    if kind == "unreadable":
        return TempState(index, temp, "unreadable", value)
    if kind == "blob" and base is not None and value == base == candidate and isinstance(item.get("executable"), bool):
        return TempState(index, temp, "new" if executable == item["executable"] else "old", "it holds the same content, so its mode decides")
    if kind == "blob" and base is not None and value == base:
        return TempState(index, temp, "old", "it holds the old version")
    if kind == "blob" and candidate is not None and value == candidate:
        return TempState(index, temp, "new", "it holds the new version")
    return TempState(index, temp, "other", "it holds something else, which may be someone's own" if kind == "blob" else value)


def _folder_state(root: int, relative: str, device: int) -> FolderState:
    with _walk(root, relative, device) as (parent, name, why):
        if parent is None:
            return FolderState(relative, name, why)
        try:
            seen = os.lstat(name, dir_fd=parent)
        except FileNotFoundError:
            return FolderState(relative, "absent", "")
        except OSError as exc:
            return FolderState(relative, "unreadable", f"it could not be looked at ({exc.strerror})")
        if stat.S_ISDIR(seen.st_mode):
            return FolderState(relative, "folder", "it exists as a folder")
        return FolderState(relative, "other", "something that is not a folder is there")


def _report_text(report: WriteReport, restore: bool = False) -> str:
    what = "A restore of a write to" if restore else "A write to"
    if report.running is True:
        head = f"{what} {_short(report.path)} is running now, so it may be partly written and what follows is one moment of it. Nothing has been changed or retried, and nothing below is a finished result."
    elif report.running is False:
        head = f"{what} {_short(report.path)} was cut short, so it may be partly written. Nothing has been changed or retried, and nothing below is a finished result."
    else:
        head = (f"{what} {_short(report.path)} has not finished, and whether it is still running could not be told, so it may be partly written. "
                "Nothing has been changed or retried, and nothing below is a finished result.")
    lines = [head]
    if not report.folder_same:
        lines.append("The folder is gone or is not the one that was planned, so no file was compared.")
    meaning = {"base": "has the old version (or is not there, as before)", "written": "has the new version (or is gone, as a deletion would leave it)", "different": "is neither", "unreadable": "could not be read"}
    shown = report.files[:FILES_SHOWN]
    lines.append(f"Files ({len(report.files)}):")
    lines.extend(f"  {_short(item.path)}: {item.action}, {meaning[item.state]}" + (f" ({item.reason})" if item.state in ("different", "unreadable") and item.reason else "") for item in shown)
    if len(report.files) > len(shown):
        lines.append(f"  and {len(report.files) - len(shown)} more files")
    interesting = [item for item in report.temporaries if item.state not in ("absent",)]
    if interesting:
        lines.append(f"Temporary names that are there or could not be checked ({len(interesting)}); one that holds something else may be someone's own:")
        lines.extend(f"  {_short(item.path) or 'the folder'}: {item.state}" for item in interesting[:FILES_SHOWN])
        if len(interesting) > FILES_SHOWN:
            lines.append(f"  and {len(interesting) - FILES_SHOWN} more")
    present = [item for item in report.new_folders if item.state != "absent"]
    if report.new_folders:
        lines.append(f"New folders: {len(present)} of {len(report.new_folders)} found.")
        lines.extend(f"  {_short(item.path)}: {item.state}" for item in present[:FILES_SHOWN])
        if len(present) > FILES_SHOWN:
            lines.append(f"  and {len(present) - FILES_SHOWN} more")
    lines.append(f"Copies of the old versions: {sum(1 for item in report.copies if item.complete)} of {len(report.copies)} complete.")
    text = "\n".join(lines)
    if len(text) > TEXT_LIMIT:
        text = text[:TEXT_LIMIT] + "\n(the rest is not shown)"
    return text


def report_write(controller: Any, write_id: str, copies_root: Path) -> WriteReport:
    """Report a write whose newest event is ``STARTED`` or ``RESTORE_STARTED``.  Refuses (``FolderWriteRefused``) an unknown id, a write that ended, and a manifest that does not match its digest.  Records nothing."""
    db = controller.db
    row = db.query("SELECT repository_id, path, device, inode, manifest_json, manifest_digest FROM folder_writes WHERE write_id=?", (write_id,))
    if not row:
        raise FolderWriteRefused("No write with that name is recorded.", "Check the name of the write.")
    repository_id, path, device, inode, manifest_json, digest = (str(value) for value in row[0])
    newest = db.query("SELECT event FROM folder_write_events WHERE write_id=? ORDER BY event_id DESC LIMIT 1", (write_id,))
    if not newest or newest[0][0] not in ("STARTED", "RESTORE_STARTED"):
        raise FolderWriteRefused("This write is not one that was cut short.", "Only a write or a restore that started and never ended can be read this way.")
    if hashlib.sha256(manifest_json.encode("utf-8")).hexdigest() != digest:
        raise FolderWriteRefused("The recorded list of what would be written does not match its recorded digest, so it is not trusted.", "Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need, and the record of this write is kept as it is.")
    manifest = json.loads(manifest_json)
    restoring = newest[0][0] == "RESTORE_STARTED"
    if manifest.get("route") == "BUNDLE":
        from . import folder_bundle
        report = folder_bundle.compare_bundle(write_id, repository_id, path, int(device), int(inode), manifest)
        report = replace(report, running=write_running(Path(copies_root), repository_id))
        return replace(report, text=folder_bundle.report_text(report, manifest, restoring))
    report = compare_write(write_id, repository_id, path, int(device), int(inode), manifest, Path(copies_root))
    report = replace(report, running=write_running(Path(copies_root), repository_id))
    return replace(report, text=_report_text(report, restoring))


# ====================================================================================================== putting a write back (FC-37.13d2a, D-142)
_RESTORABLE = ("STARTED", "DONE", "FAILED", "RESTORE_STARTED", "RESTORE_DONE", "RESTORE_FAILED")
_SIDECAR_LIMIT = 8 * 1024 * 1024
_LISTED = 20


@dataclass(frozen=True)
class RestoreResult:
    write_id: str
    state: str                 # RESTORE_DONE or RESTORE_FAILED
    report: str                # plain words: what was put back, what was removed, what was left and why
    left: tuple[str, ...]      # (each thing left as it is, with why; paths and states only, at most ``FILES_SHOWN``)


class _Restore(_Run):
    """One restore's file work.  Every path is compared with the folder, and again just before it is changed, then put back, removed, or left and named; only an unexpected file system error stops it."""

    def __init__(self, write_id: str, copies_root: Path, repository_id: str, path: str, device: int, inode: int, manifest: dict[str, Any]) -> None:
        self.write_id, self.copies_root, self.repository_id, self.path, self.device, self.inode = write_id, copies_root, repository_id, path, device, inode
        self.files: list[dict[str, Any]] = manifest["files"]
        self.folders: list[dict[str, Any]] = manifest["new_folders"]
        self.found: tuple[FileState, ...] = ()
        self.found_temps: tuple[TempState, ...] = ()
        self.stage = "opening the folder"
        self.current: str | None = None
        self.outcome: dict[str, str] = {item["path"]: "not reached" for item in self.files}
        self.left: list[str] = []
        self.skipped: set[str] = set()
        self.temporaries_removed: list[str] = []
        self.folders_removed: list[str] = []
        self.changed = False
        self.changed_here = False
        self.root = -1

    # ---- the whole job
    def execute(self) -> None:
        try:
            self.root = dg.open_directory(self.path)
        except dg.DirectoryGrantError as exc:
            raise _Stop(f"the folder cannot be opened ({exc})") from None
        try:
            if dg.identity_of(self.root) != (self.device, self.inode):
                raise _Stop(f"{self.path} is no longer the folder that was written (it was replaced by another with the same path)")
            if self.has_git(self.root):
                raise _Stop(f"{self.path} holds a .git now, so it is not changed file by file")
            self.decide()
            self.put_back_files()
            self.remove_folders()
            self.stage = "checking the folder at the end"
            self.current = None
            try:
                same = dg.inspect_directory(self.path) == (self.device, self.inode)
            except dg.DirectoryGrantError:
                same = False
            if not same:
                raise _Stop(f"{self.path} was replaced by another folder while it was being put back")
        finally:
            os.close(self.root)

    def leave(self, path: str, why: str) -> None:
        self.outcome[path] = "left"
        self.skipped.add(path)
        self.left.append(f"{_short(path)}: {why}")

    @staticmethod
    def temp_path(path: str, temp: str) -> str:
        return _short(os.path.join(os.path.dirname(path), temp))

    # ---- deciding, before anything is changed
    def decide(self) -> None:
        self.stage = "looking at each file"
        report = compare_write(self.write_id, self.repository_id, self.path, self.device, self.inode, {"files": self.files, "new_folders": self.folders}, self.copies_root)
        self.found, self.found_temps = report.files, report.temporaries
        for index, item in enumerate(self.files):
            path, state = item["path"], self.found[index]
            self.current = path
            why: str | None = None
            odd = [each for each in self.found_temps if each.index == index and each.state in ("other", "unreadable")]
            if state.state == "different":
                why = f"{state.reason}; it is not as the write left it, so it was not touched"
            elif state.state == "unreadable":
                why = f"{state.reason}; it could not be read, so it was not touched"
            elif odd:
                why = f"the temporary name {_short(odd[0].path)} holds something else (it may be someone's own) or could not be looked at, so this file was not touched"
            elif item["action"] in ("replace", "delete") and state.state == "written":
                try:
                    self.read_copy(index, item, lambda chunk: None)              # (every copy that will be needed is checked before anything is put back)
                except _Stop as stop:
                    why = str(stop)
            if why is not None:
                self.leave(path, why)
        self.current = None

    # ---- the copy
    def read_copy(self, index: int, item: dict[str, Any], consume: Callable[[bytes], None]) -> tuple[dict[str, Any], dict[str, bytes]]:
        """Check the copy and its sidecar against the manifest and hand the copy's bytes, hashed as they are read, to ``consume``: (sidecar, attribute values)."""
        def bad(why: str) -> _Stop:
            return _Stop(f"the saved copy of the old version is not usable ({why}), so the file was not put back")

        try:
            top = os.open(self.copies_root, _DIRECTORY)
        except OSError as exc:
            raise bad(f"the place for copies cannot be opened: {exc.strerror}") from None
        try:
            try:
                folder = os.open(self.write_id, _DIRECTORY, dir_fd=top)
            except OSError as exc:
                raise bad(f"this write's copies cannot be opened: {exc.strerror}") from None
            try:
                sidecar, values = self.read_sidecar(folder, index, item, bad)
                self.stream_copy(folder, index, item, sidecar, consume, bad)
                return sidecar, values
            finally:
                os.close(folder)
        finally:
            os.close(top)

    @staticmethod
    def open_plain(folder: int, name: str, what: str, bad: Callable[[str], _Stop]) -> tuple[int, os.stat_result]:
        try:
            descriptor = os.open(name, _READ, dir_fd=folder)
        except OSError as exc:
            raise bad(f"{what} cannot be opened: {exc.strerror}") from None
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            os.close(descriptor)
            raise bad(f"{what} is not a plain file")
        return descriptor, info

    def read_sidecar(self, folder: int, index: int, item: dict[str, Any], bad: Callable[[str], _Stop]) -> tuple[dict[str, Any], dict[str, bytes]]:
        descriptor, info = self.open_plain(folder, f"{index}.json", "its description", bad)
        try:
            if info.st_size > _SIDECAR_LIMIT:
                raise bad("its description is too large")
            data = b""
            try:
                while len(data) <= info.st_size:
                    chunk = os.read(descriptor, 65536)
                    if not chunk:
                        break
                    data += chunk
            except OSError as exc:
                raise bad(f"its description cannot be read: {exc.strerror}") from None
        finally:
            os.close(descriptor)
        try:
            sidecar = json.loads(data)
        except ValueError:
            raise bad("its description is not readable") from None
        if not isinstance(sidecar, dict):
            raise bad("its description is not readable")
        expected = {"schema": COPY_SCHEMA, "write_id": self.write_id, "index": index, "path": item["path"], "action": item["action"], "uid": item["uid"], "gid": item["gid"], "mode": item["mode"],
                    "blob": item["base_blob"]}
        for key, value in expected.items():
            found = sidecar.get(key)
            if type(found) is not type(value) or found != value:
                raise bad(f"its description does not match what was planned for this file: {key}")
        attributes = sidecar.get("xattrs")
        if not isinstance(attributes, dict) or sorted(attributes) != item["xattrs"] or not all(isinstance(text, str) for text in attributes.values()):
            raise bad("its description does not name the planned extended attributes")
        try:
            return sidecar, {key: base64.b64decode(text, validate=True) for key, text in attributes.items()}
        except ValueError:
            raise bad("an extended attribute in its description is not readable") from None

    def stream_copy(self, folder: int, index: int, item: dict[str, Any], sidecar: dict[str, Any], consume: Callable[[bytes], None], bad: Callable[[str], _Stop]) -> None:
        descriptor, info = self.open_plain(folder, str(index), "the copy", bad)
        try:
            size = info.st_size
            if type(sidecar.get("size")) is not int or sidecar["size"] != size or size > fi.MAX_BYTES:
                raise bad("its size is not the one that was saved")
            digest = hashlib.sha1(b"blob %d\0" % size, usedforsecurity=False)
            count = 0
            while True:
                try:
                    chunk = os.read(descriptor, fi.CHUNK)
                except OSError as exc:
                    raise bad(f"the copy cannot be read: {exc.strerror}") from None
                if not chunk:
                    break
                count += len(chunk)
                if count > size:
                    break
                digest.update(chunk)
                consume(chunk)
            if count != size or digest.hexdigest() != item["base_blob"]:
                raise bad("it does not hold the old version")
        finally:
            os.close(descriptor)

    def set_exact(self, descriptor: int, sidecar: dict[str, Any], values: dict[str, bytes]) -> None:
        """The saved owner, group, mode and attributes exactly, on a 0600 temporary, read back before it is swapped in.  Any failure leaves this path as it is."""
        wanted = sorted(sidecar["xattrs"])
        try:
            info = os.fstat(descriptor)
            if (info.st_uid, info.st_gid) != (sidecar["uid"], sidecar["gid"]):
                os.fchown(descriptor, sidecar["uid"] if info.st_uid != sidecar["uid"] else -1, sidecar["gid"] if info.st_gid != sidecar["gid"] else -1)
            for attribute in self.attributes(descriptor):
                if attribute not in wanted and (attribute.startswith("user.") or attribute == _ACL):
                    os.removexattr(descriptor, attribute)
            for attribute in wanted:
                if not attribute.startswith("security."):
                    os.setxattr(descriptor, attribute, values[attribute])
            mode = int(sidecar["mode"], 8)
            os.fchmod(descriptor, mode)
            made = os.fstat(descriptor)
            held = {attribute: os.getxattr(descriptor, attribute) for attribute in self.attributes(descriptor) if not attribute.startswith("security.")}
        except OSError as exc:
            raise _Stop(f"the owner, mode or attributes of the old version could not be set ({exc.strerror}), so the file was not put back") from None
        if (stat.S_IMODE(made.st_mode), made.st_uid, made.st_gid) != (mode, sidecar["uid"], sidecar["gid"]) or held != {key: values[key] for key in wanted if not key.startswith("security.")}:
            raise _Stop("the owner, mode or attributes of the old version could not be kept, so the file was not put back")

    def copy_temp(self, index: int, item: dict[str, Any], parent: int, temp: str) -> int:
        """A 0600 temporary holding the verified copy, with its saved metadata, made durable; returns its inode (so a failure removes only this file)."""
        descriptor, ino = self.new_temp(parent, temp, item["path"])
        try:
            try:
                def sink(chunk: bytes) -> None:
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(descriptor, view):]

                sidecar, values = self.read_copy(index, item, sink)
                self.set_exact(descriptor, sidecar, values)
                _fsync_file(descriptor)
            finally:
                os.close(descriptor)
        except Exception:
            self.discard(parent, temp, ino)
            raise
        return ino

    # ---- the files
    def put_back_files(self) -> None:
        for index in reversed(range(len(self.files))):
            item = self.files[index]
            path = item["path"]
            if path in self.skipped:
                continue
            if self.found[index].state != "written" and not any(each.index == index and each.state in ("old", "new") for each in self.found_temps):
                self.outcome[path] = "already as before"           # (nothing to change and nothing to clear: the folder on the way may be gone, as a new folder is after a restore)
                continue
            self.stage = f"putting back {_short(path)}"
            self.current = path
            try:
                with self.parent_of(path) as (parent, name):
                    self.changed_here = False
                    self.outcome[path] = self.one(index, item, parent, name)
                    if self.changed_here:
                        _fsync_dir(parent)
            except _Stop as stop:
                self.leave(path, str(stop))
        self.current = None

    def one(self, index: int, item: dict[str, Any], parent: int, name: str) -> str:
        path, action = item["path"], item["action"]
        temp, aside = f".forgecommand-{self.write_id}-{index}", f".forgecommand-{self.write_id}-r{index}"
        self.clear(parent, aside, item, path, mine=True)
        outcome = "already as before"
        if self.found[index].state == "written":
            if action == "add":
                self.take_out(item, parent, name, aside)
            elif action == "replace":
                self.put_back(index, item, parent, name, aside)
            else:
                self.install(index, item, parent, name, aside)
            outcome = "removed" if action == "add" else "put back"
            self.changed_here = self.changed = True
        if any(each.index == index and not each.restore and each.state in ("old", "new") for each in self.found_temps):
            self.clear(parent, temp, item, path, mine=False)           # (the write's own temporary, only now that this path is as it was)
        return outcome

    def clear(self, parent: int, temp: str, item: dict[str, Any], path: str, *, mine: bool) -> None:
        """Remove a temporary name, compared again just before, only if it holds the old or the new version of this file; anything else is left and named."""
        seen = _leaf(parent, temp, self.device)
        if seen[0] == "absent":
            return
        if seen[0] == "blob" and seen[1] in (item.get("base_blob"), item.get("candidate_blob")):
            _unlink(parent, temp)
            self.temporaries_removed.append(self.temp_path(path, temp))
            self.changed_here = self.changed = True
            return
        if mine:
            raise _Stop(f"the temporary name {self.temp_path(path, temp)} holds something else (it may be someone's own), so this file was not touched")
        self.left.append(f"{self.temp_path(path, temp)}: it holds something else now (it may be someone's own), so it was not removed")

    @staticmethod
    def is_new(item: dict[str, Any], seen: tuple[str, str, bool]) -> bool:
        """Whether what was seen is the new version, by the test ``_classify`` makes (the owner execute bit decides when only the mode changed)."""
        wanted = item.get("executable")
        return seen[0] == "blob" and _classify(seen[0], seen[1], item["action"], item.get("base_blob"), item.get("candidate_blob"), seen[2], wanted if isinstance(wanted, bool) else None)[0] == "written"

    def now(self, parent: int, name: str, item: dict[str, Any]) -> str:
        kind, value, executable = _leaf(parent, name, self.device)
        wanted = item.get("executable")
        return _classify(kind, value, item["action"], item.get("base_blob"), item.get("candidate_blob"), executable, wanted if isinstance(wanted, bool) else None)[0]

    def take_out(self, item: dict[str, Any], parent: int, name: str, aside: str) -> None:
        """An added file: moved aside without replacing, compared, then removed or moved back."""
        path = item["path"]
        try:
            _move_aside(parent, name, aside)
        except FileNotFoundError:
            return
        except FileExistsError:
            raise _Stop(f"the temporary name {self.temp_path(path, aside)} appeared, so this file was not touched") from None
        except OSError as exc:
            if exc.errno not in _UNSUPPORTED:
                raise
            if not self.is_new(item, _leaf(parent, name, self.device)):                 # (no move aside here: compare, then remove at once)
                raise _Stop("it was changed while it was being put back, so it was left as it is") from None
            _unlink(parent, name)
            return
        seen = _leaf(parent, aside, self.device)
        if seen[0] == "absent":
            return
        if self.is_new(item, seen):
            _unlink(parent, aside)
            return
        try:
            _move_aside(parent, aside, name)
        except OSError:
            self.left.append(f"{self.temp_path(path, aside)}: it holds what was in {_short(path)}, which was changed while it was being put back and could not be moved back under its name")
            raise _Stop("it was changed while it was being put back; the version in the folder is kept under another name in the same folder") from None
        with contextlib.suppress(OSError):
            _fsync_dir(parent)
        raise _Stop("it was changed while it was being put back, so it was left as it is")

    def put_back(self, index: int, item: dict[str, Any], parent: int, name: str, aside: str) -> None:
        """A replaced file: the verified copy is exchanged in, and what came out is removed only if it is the new version."""
        path = item["path"]
        ino = self.copy_temp(index, item, parent, aside)
        try:
            if self.now(parent, name, item) != "written":
                raise _Stop("it was changed while it was being put back, so it was left as it is")
            try:
                _exchange(parent, aside, name)
            except FileNotFoundError:
                raise _Stop("it was removed while it was being put back, so it was not put back") from None
            except OSError as exc:
                if exc.errno not in _UNSUPPORTED:
                    raise
                if self.now(parent, name, item) != "written":                          # (no exchange here: compare, then rename at once)
                    raise _Stop("it was changed while it was being put back, so it was left as it is") from None
                _rename_over(parent, aside, name)
                return
            seen = _leaf(parent, aside, self.device)
            if seen[0] == "absent":
                return
            if self.is_new(item, seen):
                _unlink(parent, aside)
                return
            try:
                _exchange(parent, aside, name)                                         # (what came out is not the new version: the person's file goes back)
            except OSError:
                self.left.append(f"{self.temp_path(path, aside)}: it holds what was in {_short(path)}, which was changed while it was being put back and could not be moved back under its name")
                raise _Stop("it was changed while it was being put back; the version in the folder is kept under another name in the same folder, and the old version is in place") from None
            with contextlib.suppress(OSError):
                _fsync_dir(parent)
            raise _Stop("it was changed while it was being put back, so it was left as it is")
        except Exception:
            self.discard(parent, aside, ino)
            raise

    def install(self, index: int, item: dict[str, Any], parent: int, name: str, aside: str) -> None:
        """A deleted file: the verified copy is linked in, never replacing."""
        ino = self.copy_temp(index, item, parent, aside)
        try:
            try:
                _link_new(parent, aside, name)
            except FileExistsError:
                raise _Stop("a file appeared here while it was being put back, so it was kept as it is") from None
            _unlink(parent, aside)
        except Exception:
            self.discard(parent, aside, ino)
            raise

    # ---- the new folders
    def remove_folders(self) -> None:
        self.stage = "removing the folders the write made"
        for item in sorted(self.folders, key=lambda each: each["path"].count("/"), reverse=True):
            path = item["path"]
            self.current = path
            seen = _folder_state(self.root, path, self.device)
            if seen.state == "absent":
                continue
            if seen.state != "folder":
                self.left.append(f"{_short(path)}: {seen.reason or 'it could not be looked at'}, so it was not removed")
                continue
            try:
                with self.parent_of(path) as (parent, name):
                    try:
                        _rmdir(parent, name)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
                            self.left.append(f"{_short(path)}: it is not empty, so the folder was kept")
                            continue
                        if exc.errno == errno.ENOTDIR:
                            self.left.append(f"{_short(path)}: it is not a folder now, so it was not removed")
                            continue
                        raise
                    self.folders_removed.append(_short(path))
                    self.changed = True
                    _fsync_dir(parent)
            except _Stop as stop:
                self.left.append(f"{_short(path)}: {stop}")
        self.current = None

    # ---- words
    @staticmethod
    def listing(label: str, items: list[str]) -> str:
        if not items:
            return ""
        return f" {label}: " + "; ".join(items[:_LISTED]) + (f"; and {len(items) - _LISTED} more." if len(items) > _LISTED else ".")

    def named(self, state: str) -> list[str]:
        return [_short(path) for path, found in self.outcome.items() if found == state]

    def lines(self) -> dict[str, Any]:
        counts = {state: sum(1 for found in self.outcome.values() if found == state) for state in ("put back", "removed", "already as before", "left", "stopped here", "not reached")}
        return {"files": [{"path": _short(path), "outcome": state} for path, state in list(self.outcome.items())[:FILES_SHOWN]], "files_more": max(0, len(self.outcome) - FILES_SHOWN),
                "counts": counts, "left": self.left[:FILES_SHOWN], "left_more": max(0, len(self.left) - FILES_SHOWN),
                "temporaries_removed": self.temporaries_removed[:FILES_SHOWN], "temporaries_removed_more": max(0, len(self.temporaries_removed) - FILES_SHOWN),
                "folders_removed": self.folders_removed[:FILES_SHOWN], "folders_removed_more": max(0, len(self.folders_removed) - FILES_SHOWN),
                "copies": str(Path(self.copies_root) / self.write_id), "changed": self.changed}

    def said(self) -> str:
        return (self.listing("Put back from their saved copies", self.named("put back")) + self.listing("Added by the write and removed", self.named("removed"))
                + self.listing("Temporary names removed", self.temporaries_removed) + self.listing("New folders removed", self.folders_removed))

    def kept(self) -> str:
        return f" The copies of the old versions are kept in {Path(self.copies_root) / self.write_id}."

    def success(self) -> tuple[str, dict[str, Any]]:
        detail = self.lines()
        counts = detail["counts"]
        if not self.left:
            head = f"The folder was restored to what it was before the write: {_count(counts['put back'], 'file', 'files')} put back, {_count(counts['removed'], 'added file', 'added files')} removed, {counts['already as before']} already as before."
            tail = ""
        else:
            head = (f"The restore went as far as it could, and {len(self.left)} things were left exactly as they are, so the folder may not yet be as it was before the write. "
                    f"{_count(counts['put back'], 'file was', 'files were')} put back, {_count(counts['removed'], 'added file was', 'added files were')} removed and {counts['already as before']} {'was' if counts['already as before'] == 1 else 'were'} already as before.")
            tail = self.listing("Left as they are, and why", self.left) + " Look at them, then run the restore again: it changes nothing that is already put back."
        text = (head + self.said() + tail + self.kept())[:TEXT_LIMIT]
        detail["report"] = text
        return text, detail

    def failure(self, error: Exception) -> tuple[str, dict[str, Any]]:
        if self.current in self.outcome and self.outcome[self.current] == "not reached":
            self.outcome[self.current] = "stopped here"
        if isinstance(error, _Stop):
            why = str(error)
        elif isinstance(error, OSError):
            why = f"the file system reported: {error.strerror or error.__class__.__name__}" + (f" ({_short(str(error.filename))})" if error.filename else "")
        else:
            why = f"an unexpected {error.__class__.__name__} stopped it"
        detail = self.lines()
        counts = detail["counts"]
        text = (f"The restore stopped while {self.stage}: {why}. Of {_count(len(self.outcome), 'file', 'files')}, {_count(counts['put back'], 'was', 'were')} put back, {_count(counts['removed'], 'added file was', 'added files were')} removed, "
                f"{_count(counts['already as before'], 'was', 'were')} already as before, {_count(counts['left'], 'was', 'were')} left as they are and {_count(counts['not reached'], 'was', 'were')} not reached."
                + (f" The file it stopped at: {_short(str(self.current))}; look at it before running the restore again." if self.current in self.outcome else "")
                + self.said() + self.listing("Left as they are, and why", self.left)
                + " The folder may not yet be as it was before the write. Nothing was undone by itself; the restore can be run again, and it changes nothing that is already put back."
                + self.kept())[:TEXT_LIMIT]
        detail.update({"report": text, "stage": self.stage, "file": _short(str(self.current)) if self.current else None, "reason": why[:2000]})
        return text, detail


def _put_back_whole(db: Any, write_id: str) -> bool:
    """True only when the write's newest event is a ``RESTORE_DONE`` whose detail shows nothing left; a truncated, missing or unreadable detail counts as something left."""
    rows = db.query("SELECT event, detail_json FROM folder_write_events WHERE write_id=? ORDER BY event_id DESC LIMIT 1", (write_id,))
    if not rows or rows[0][0] != "RESTORE_DONE":
        return False
    try:
        detail = json.loads(rows[0][1])
    except (TypeError, ValueError):
        return False
    return isinstance(detail, dict) and detail.get("left") == [] and type(detail.get("left_more")) is int and detail["left_more"] == 0


def restore_write(controller: Any, write_id: str, actor: str, copies_root: Path) -> RestoreResult:
    """Put a write back: the folder as it was before it, as far as it can safely be.  Refuses (``FolderWriteRefused``, nothing recorded, nothing changed) an unknown id, a manifest that does not
    match its digest, a BUNDLE record without the bundle's facts, a write with a later one for its repository that is not put back in full, a folder that is gone or replaced (and, for FILES, one holding ``.git``), and a lock held by another write or restore.
    Otherwise records ``RESTORE_STARTED`` before the first change and ``RESTORE_DONE`` (even with paths left, which it names) or ``RESTORE_FAILED``; a crash leaves ``RESTORE_STARTED``."""
    db = controller.db
    rows = db.query("SELECT repository_id, task_id, attempt_id, candidate_sha, route, path, device, inode, manifest_json, manifest_digest FROM folder_writes WHERE write_id=?", (write_id,))
    if not rows:
        raise FolderWriteRefused("No write with that name is recorded.", "Check the name of the write.")
    repository_id, task_id, attempt_id, candidate_sha, route, path, device, inode, manifest_json, digest = (str(value) for value in rows[0])
    if hashlib.sha256(manifest_json.encode("utf-8")).hexdigest() != digest:
        raise FolderWriteRefused("The recorded list of what was written does not match its recorded digest, so it is not trusted.", "Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need, and the record of this write is kept as it is.")
    if route not in ("FILES", "BUNDLE"):
        raise FolderWriteRefused("Only a write made file by file, or one handed over as a bundle, can be put back here.", "Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need, and the record of this write is kept as it is.")
    manifest = json.loads(manifest_json)
    if route == "BUNDLE":
        from . import folder_bundle
        folder_bundle.bundle_facts(manifest)                 # (refuses a record that does not hold the bundle's facts, before anything is looked at)
    row = _Row(write_id, repository_id, task_id, attempt_id, candidate_sha, route, len(manifest["files"]))
    with _locked(Path(copies_root), repository_id):
        newest = db.query("SELECT event FROM folder_write_events WHERE write_id=? ORDER BY event_id DESC LIMIT 1", (write_id,))
        if not newest or newest[0][0] not in _RESTORABLE:
            raise FolderWriteRefused("This write is in a state that cannot be put back.", "Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need, and the record of this write is kept as it is.")
        if any(not _put_back_whole(db, later) for (later,) in db.query("SELECT write_id FROM folder_writes WHERE repository_id=? AND rowid > (SELECT rowid FROM folder_writes WHERE write_id=?)", (repository_id, write_id))):
            raise FolderWriteRefused("A later write was made to this folder and is not put back in full, so this one cannot be put back by itself: that would mix two results.",
                                     "Put the later write back first; if it was put back with something left, look at that, then run its restore again.")
        try:
            held = dg.open_directory(path)
        except dg.DirectoryGrantError:
            raise FolderWriteRefused("The folder is gone or cannot be opened, so nothing can be put back into it.", "Check that the folder is in place, then try again.") from None
        try:
            if dg.identity_of(held) != (int(device), int(inode)):
                raise FolderWriteRefused("The folder is not the one that was written (it was replaced by another with the same path), so nothing can be put back into it.", "Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need, and the record of this write is kept as it is.")
            if route == "FILES" and _Run.has_git(held):
                raise FolderWriteRefused("The folder holds a .git now, so it is changed with Git, not file by file.", "Use Git in the folder.")
        finally:
            os.close(held)
        _record(controller, row, actor, "RESTORE_STARTED", {"files": len(manifest["files"]), "new_folders": len(manifest["new_folders"])}, outcome="PENDING")
        run: Any
        if route == "BUNDLE":
            run = folder_bundle.BundleRestore(write_id, path, int(device), int(inode), manifest)       # (a bundle write needs no ``.git`` gone and no copies: it removes the file it made)
        else:
            run = _Restore(write_id, Path(copies_root), repository_id, path, int(device), int(inode), manifest)
        try:
            run.execute()
        except Exception as error:   # noqa: BLE001 - any failure ends in RESTORE_FAILED with plain words; only a crash (a BaseException) leaves RESTORE_STARTED
            text, detail = run.failure(error)
            _record(controller, row, actor, "RESTORE_FAILED", detail, outcome="FAILED")
            return RestoreResult(write_id, "RESTORE_FAILED", text, tuple(run.left[:FILES_SHOWN]))
        text, detail = run.success()
        _record(controller, row, actor, "RESTORE_DONE", detail, outcome="SUCCEEDED")
        return RestoreResult(write_id, "RESTORE_DONE", text, tuple(run.left[:FILES_SHOWN]))
