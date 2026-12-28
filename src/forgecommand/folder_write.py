"""The read-only plan of a write to a person's own folder (FC-37.13d1b, D-139).

Given a step a person approved, ``plan_write`` works out exactly what writing its result into the person's folder would change, and refuses, in plain words, whenever it cannot be done safely.  It **writes
nothing anywhere**: no database row, no temporary file in the folder, no Git reference.  The swap is ``folder_swap``, the intents are ``folder.write`` and ``folder.restore`` (``intents.py``), and the page is FC-37.13f.  What it returns is the manifest the later
write will record (``folder_writes.manifest_json`` and ``manifest_digest``, migration 080) and then follow.

* **What is written is what the person approved.**  The candidate is the attempt and commit of the step's current approval (``dependency_state.approval_binding``), never something a worker said.  The base is
  ``branches.base_sha`` of that attempt, the commit the agent started from.  The step's repository must be a folder's (``local/folder-*``) with a ``folder_bindings`` row.
* **The route is FILES, or BUNDLE for a folder whose root holds a ``.git`` directory (FC-37.13e, D-146).**  A ``.git`` that is a file or a link is refused.  A BUNDLE plan compares and opens no file of the working tree: it
  judges the same candidate tree and difference, the path (no control character) and the branch name ``forgecommand/<task id>`` (``git check-ref-format``, run in the managed repository), and carries no files or new
  folders.  ``folder_bundle`` builds the bundle under the folder's lock, adds the ``bundle`` facts to the manifest and carries the write out; this module still builds nothing.
* **Refusals, cheapest first**, each saying what failed, why it matters, what to do, that nothing was written, and (where it applies) naming the files, safely shown and capped: no current approval; no binding;
  rule 2 today (``writable_folders.check``); the root's path, device and inode (opened without following links, and compared again at the end); the whole candidate tree (links, submodules, ``.git`` and its
  look-alikes, ``.``, ``..``, names that are not valid UTF-8, the folders that are never imported, depth); the difference between base and candidate (empty, too many files or bytes, a file that becomes a
  folder or the reverse, which keeps restore simple); then, file by file, by descriptor and without following links, whether the folder still holds exactly the base (every difference is collected and named in
  one refusal) and whether the metadata of every file that would be replaced or deleted can be kept and restored; last, the size of the manifest.
* **Not checked here** (the intent of FC-37.13d2 does): the rollout mode being SHADOW, the review level, the emergency state and whether the steps this one depends on were written.

Nothing here runs a Git command with the person's folder as its repository: the only Git run is in the managed repository (and only ``check-ref-format`` for a BUNDLE plan).  This module names no model, provider or product.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from . import dependency_state
from . import directory_grants as dg
from . import folder_import as fi
from . import writable_folders as wf
from .errors import ConductorError

SCHEMA = "folder-write-1"
ROUTE = "FILES"                                  # (a folder whose root holds a .git directory is BUNDLE: FC-37.13e)
BUNDLE_ROUTE = "BUNDLE"
BRANCH_PREFIX = "forgecommand/"                  # (the branch a person's repository receives: ``forgecommand/<task id>``)
MANIFEST_LIMIT = 16 * 1024 * 1024               # (the CHECK of folder_writes.manifest_json in migration 080)
MAX_PROBLEMS = 500                              # (kept per refusal; the rest are counted)
NAMES_SHOWN = 20
_RECORD_LIMIT = fi._RECORD_LIMIT
_FILE_MODES = ("100644", "100755")
_ALLOWED_XATTR = ("system.posix_acl_access",)
_SELINUX = "security.selinux"
_SPECIAL_BITS = stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX
_OPEN_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_NOTHING = "Nothing was written to the folder and nothing was recorded."


class FolderWriteRefused(ConductorError):
    """The write was refused; the text says what failed, why it matters and what to do, and that nothing was written.  ``files`` holds the names shown in it."""

    def __init__(self, why: str, advice: str, names: Sequence[str] = (), more: int = 0) -> None:
        shown = tuple(fi._show(name) for name in names[:NAMES_SHOWN])
        extra = more + max(0, len(names) - NAMES_SHOWN)
        listed = ""
        if shown:
            listed = " Files: " + "; ".join(shown) + (f"; and {extra} more." if extra else ".")
        super().__init__(f"{why}{listed} {_NOTHING} {advice}")
        self.files = shown


class FolderWriteFailed(ConductorError):
    """A write or a restore that started and then stopped: it must never read as success.  ``detail_code`` is ``folder_write_failed`` or ``folder_restore_failed``; the text names the write and starts the report (the whole report is on the write's record)."""

    def __init__(self, restoring: bool, write_id: str, report: str, handed: bool = False) -> None:
        self.detail_code = "folder_restore_failed" if restoring else "folder_write_failed"
        if handed:        # (a BUNDLE write puts one file in the .git and moves nothing else, so it does not say the folder is partly written)
            head = (f"The restore of the hand-over {write_id} stopped before it finished, so its bundle file may still be in the folder's .git; its report says which. Look at what it says, then run the restore again: it changes nothing that is already removed."
                    if restoring else
                    f"The hand-over {write_id} of the result to the folder stopped before it finished, so its bundle file may be only partly in the folder's .git; its report says which. No working file was changed. Remove it by restoring this write, then ask for the write again.")
        else:
            head = (f"The restore of write {write_id} stopped before it finished, so the folder may hold only part of what was put back; its report says which. Look at what it says, then run the restore again: it changes nothing that is already put back."
                    if restoring else
                    f"The write {write_id} to the folder stopped before it finished, so the folder may hold part of the result; its report says which. Put it back by restoring this write, then ask for the write again.")
        room = max(0, 900 - len(head))
        super().__init__(f"{head} The start of its report: {' '.join(report.split())[:room]}")
        self.write_id = write_id


class _Problems:
    """What is wrong, collected so that one refusal names every file (capped)."""

    def __init__(self) -> None:
        self.items: list[str] = []
        self.more = 0

    def add(self, path: str, reason: str) -> None:
        if len(self.items) < MAX_PROBLEMS:
            self.items.append(f"{path} ({reason})")
        else:
            self.more += 1

    def __bool__(self) -> bool:
        return bool(self.items)

    def refuse(self, why: str, advice: str) -> FolderWriteRefused:
        return FolderWriteRefused(why, advice, self.items, self.more)


@dataclass(frozen=True)
class WritePlan:
    """The manifest of a write and its digest, fit for ``folder_writes`` (``manifest_json`` and ``manifest_digest``), plus the columns that name the work."""
    repository_id: str
    task_id: str
    attempt_id: str
    candidate_sha: str
    base_sha: str
    route: str
    path: str
    device: int
    inode: int
    manifest: dict[str, Any]
    manifest_json: str
    manifest_digest: str


@dataclass(frozen=True)
class _Change:
    action: str                  # add, replace or delete
    base_blob: str | None
    candidate_blob: str | None
    candidate_size: int | None
    executable: bool | None


# ====================================================================================================== Git, in the managed repository only
def _stream(repo: Path, args: Sequence[str], consume: Callable[[bytes], None], what: str) -> None:
    """Run one hardened Git read in the managed repository and hand its NUL-separated records to ``consume`` as they arrive (a record far too long, or Git not finishing in time, stops it)."""
    command = ["git", "-C", str(repo), *sum((["-c", item] for item in fi._CONFIG), []), *args]
    stopped = FolderWriteRefused(f"Git could not read {what} from ForgeCommand's copy of the folder.", "Try again, or ask an administrator.")
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=dict(fi._ENV))
    except OSError as exc:
        raise stopped from exc
    timer = threading.Timer(fi._GIT_TIMEOUT, process.kill)
    timer.daemon = True
    timer.start()
    try:
        assert process.stdout is not None
        descriptor = process.stdout.fileno()
        pending = b""
        while True:
            chunk = os.read(descriptor, fi.CHUNK)
            if not chunk:
                break
            *records, pending = (pending + chunk).split(b"\0")
            for record in records:
                if len(record) > _RECORD_LIMIT:
                    raise FolderWriteRefused(f"The result holds a path that is far too long to write ({what}).", "Ask for the work again with shorter names.")
                consume(record)
            if len(pending) > _RECORD_LIMIT:
                raise FolderWriteRefused(f"The result holds a path that is far too long to write ({what}).", "Ask for the work again with shorter names.")
        if process.wait() != 0 or pending:
            raise stopped
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
        process.wait()
        if process.stdout is not None:
            process.stdout.close()


def _name_problem(path: bytes) -> str | None:
    """Why a path may never be written into a person's folder, or ``None``."""
    try:
        relative = path.decode("utf-8")
    except UnicodeDecodeError:
        return "the name is not valid UTF-8"
    parts = relative.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            return "the path has an empty name, . or .."
        if fi.GIT_LOOKALIKE.fullmatch(part):
            return "a name that Git itself treats as its own folder"
        if fi.secret_reason(part, folder=True) is not None:
            return f"the folder or name {part!r} is one that is never imported, so an agent has no business there"
    if len(parts) - 1 > fi.MAX_DEPTH:
        return f"it nests folders more than {fi.MAX_DEPTH} deep"
    return None


def _candidate_tree(repo: Path, candidate: str) -> dict[str, tuple[str, str, int]]:
    """Every entry of the candidate commit, judged: ``{path: (mode, blob id, size)}`` for the files, or a refusal naming every link, submodule and forbidden path."""
    problems = _Problems()
    files: dict[str, tuple[str, str, int]] = {}
    seen = 0

    def take(record: bytes) -> None:
        nonlocal seen
        seen += 1
        if seen > fi.MAX_ENTRIES:
            raise FolderWriteRefused(f"The result holds more than {fi.MAX_ENTRIES:,} entries, more than ForgeCommand will write.", "Ask for a smaller piece of work.")
        meta, _, name = record.partition(b"\t")
        try:
            mode, _kind, oid, size = meta.decode("ascii").split()
            amount = 0 if mode == "160000" else int(size)
        except ValueError:
            raise FolderWriteRefused("Git gave a listing line of the result that could not be read.", "Try again, or ask an administrator.") from None
        shown = fi._show_bytes(name)
        if mode == "120000":
            problems.add(shown, "a symbolic link; links are never written")
        elif mode == "160000":
            problems.add(shown, "a submodule; submodules are never written")
        elif mode not in _FILE_MODES:
            problems.add(shown, "a kind of file that is never written")
        else:
            why = _name_problem(name)
            if why is not None:
                problems.add(shown, why)
            else:
                files[name.decode("utf-8")] = (mode, oid, amount)

    _stream(repo, ["ls-tree", "-r", "-l", "-z", "--full-tree", candidate], take, "the files of the result")
    if problems:
        raise problems.refuse("The result holds something that is never written into a person's folder.",
                              "Reject the result and ask for the work again without it.")
    return files


def _diff(repo: Path, base: str, candidate: str, tree: dict[str, tuple[str, str, int]]) -> dict[str, _Change]:
    """What the candidate changes against the base (``diff-tree -r -z --no-renames``), bounded, with the refusals of the difference itself."""
    problems = _Problems()
    changes: dict[str, _Change] = {}
    pending: list[bytes] = []
    total = 0

    def take(record: bytes) -> None:
        nonlocal total
        if not pending:
            pending.append(record)
            return
        meta = pending.pop().decode("ascii", "replace")
        fields = meta.lstrip(":").split()
        shown = fi._show_bytes(record)
        try:
            old_mode, new_mode, old_oid, new_oid, status = fields[0], fields[1], fields[2], fields[3], fields[4][:1]
        except IndexError:
            raise FolderWriteRefused("Git gave a difference line of the result that could not be read.", "Try again, or ask an administrator.") from None
        why = _name_problem(record)
        if why is not None:
            problems.add(shown, why)
            return
        path = record.decode("utf-8")
        if len(changes) >= fi.MAX_FILES:
            raise FolderWriteRefused(f"The result changes more than {fi.MAX_FILES:,} files, more than ForgeCommand will write at once.", "Ask for a smaller piece of work.")
        if status == "D":
            if old_mode not in _FILE_MODES:
                problems.add(shown, "the file it replaces is not a plain file")
            else:
                changes[path] = _Change("delete", old_oid, None, None, None)
        elif status in ("A", "M", "T"):
            if new_mode not in _FILE_MODES or (status != "A" and old_mode not in _FILE_MODES):
                problems.add(shown, "it is not a plain file in the result or in what it replaces")
                return
            entry = tree.get(path)
            if entry is None:
                raise FolderWriteRefused("The result and its difference do not agree about a file.", "Try again, or ask an administrator.")
            total += entry[2]
            changes[path] = _Change("add" if status == "A" else "replace", None if status == "A" else old_oid, new_oid, entry[2], new_mode == "100755")
        else:
            problems.add(shown, "a kind of change that is never written")

    _stream(repo, ["diff-tree", "-r", "-z", "--no-renames", "--no-commit-id", base, candidate], take, "what the result changes")
    if pending:
        raise FolderWriteRefused("Git gave a difference line of the result that could not be read.", "Try again, or ask an administrator.")
    if problems:
        raise problems.refuse("The result changes something that is never written into a person's folder.",
                              "Reject the result and ask for the work again.")
    if not changes:
        raise FolderWriteRefused("The approved result changes no file compared with what the folder was started from, so there is nothing to write.",
                                 "Nothing needs to be done for this step.")
    if total > fi.MAX_BYTES:
        raise FolderWriteRefused(f"The files the result writes add up to more than {fi.MAX_BYTES // (1024 * 1024)} MiB, more than ForgeCommand will write at once.", "Ask for a smaller piece of work.")
    for path in sorted(changes):                      # (a file that becomes a folder, or a folder that becomes a file: restoring that is not kept simple, so it is not written)
        parts = path.split("/")
        for depth in range(1, len(parts)):
            if "/".join(parts[:depth]) in changes:
                problems.add(path, f"{'/'.join(parts[:depth])} is a file on one side and a folder on the other")
    if problems:
        raise problems.refuse("The result turns a file into a folder, or a folder into a file, which is not written because it could not be put back simply.",
                              "Reject the result and ask for the work again.")
    return changes


# ====================================================================================================== the folder, by descriptor
class _Dir:
    """One folder on the way down to a changed file: open (``fd``), new (does not exist yet), or bad (``reason``)."""

    def __init__(self, relative: str, state: str, *, fd: int | None = None, mode: int = 0, writable: bool = False, reason: str = "") -> None:
        self.relative, self.state, self.fd, self.mode, self.writable, self.reason = relative, state, fd, mode, writable, reason


def _sha1_of(descriptor: int, size: int) -> str | None:
    """The Git blob id of what ``descriptor`` holds, read at most ``size`` + 1 bytes; ``None`` when it does not hold exactly ``size`` bytes."""
    digest = hashlib.sha1(b"blob %d\0" % size, usedforsecurity=False)
    count = 0
    while count <= size:
        chunk = os.read(descriptor, min(fi.CHUNK, size + 1 - count))
        if not chunk:
            break
        count += len(chunk)
        digest.update(chunk)
    return digest.hexdigest() if count == size else None


class _Walk:
    def __init__(self, root: int, details: os.stat_result) -> None:
        self.root, self.device = root, details.st_dev
        self.problems = _Problems()
        self.stack: list[tuple[str, _Dir]] = [("", _Dir("", "open", fd=root, mode=stat.S_IMODE(details.st_mode) & 0o777, writable=self.can_write(root)))]
        self.new_folders: dict[str, int] = {}
        self.total, self.too_big = 0, False
        self.euid, self.egid, self.groups = os.geteuid(), os.getegid(), set(os.getgroups())

    @staticmethod
    def can_write(descriptor: int) -> bool:
        return os.access(".", os.W_OK | os.X_OK, dir_fd=descriptor, effective_ids=True)

    def close(self) -> None:
        for _name, item in self.stack[1:]:
            if item.fd is not None:
                os.close(item.fd)
        self.stack = self.stack[:1]

    def go_to(self, parents: list[str]) -> _Dir:
        shared = 0
        while shared < len(parents) and shared + 1 < len(self.stack) and self.stack[shared + 1][0] == parents[shared]:
            shared += 1
        while len(self.stack) > shared + 1:
            _name, gone = self.stack.pop()
            if gone.fd is not None:
                os.close(gone.fd)
        for name in parents[shared:]:
            self.stack.append((name, self.descend(self.stack[-1][1], name)))
        return self.stack[-1][1]

    def descend(self, parent: _Dir, name: str) -> _Dir:
        relative = f"{parent.relative}/{name}" if parent.relative else name
        if parent.state == "bad":
            return _Dir(relative, "bad", reason=parent.reason)
        if parent.state == "new":
            self.new_folders[relative] = parent.mode
            return _Dir(relative, "new", mode=parent.mode, writable=parent.writable)
        assert parent.fd is not None
        try:
            details = os.lstat(name, dir_fd=parent.fd)
        except FileNotFoundError:
            self.new_folders[relative] = parent.mode
            return _Dir(relative, "new", mode=parent.mode, writable=parent.writable)
        except OSError:
            return _Dir(relative, "bad", reason=f"the folder {relative} cannot be looked at")
        if stat.S_ISLNK(details.st_mode):
            return _Dir(relative, "bad", reason=f"{relative} is now a link, which is never followed")
        if not stat.S_ISDIR(details.st_mode):
            return _Dir(relative, "bad", reason=f"{relative} is not a folder")
        try:
            descriptor = os.open(name, _OPEN_DIRECTORY, dir_fd=parent.fd)
        except OSError:
            return _Dir(relative, "bad", reason=f"the folder {relative} cannot be opened (it changed, or ForgeCommand may not look inside it)")
        try:
            opened = os.fstat(descriptor)
            if opened.st_dev != self.device:
                raise _BadFolder(f"{relative} is on another device than the folder")
            try:
                os.lstat(".git", dir_fd=descriptor)
            except FileNotFoundError:
                pass
            except OSError:
                raise _BadFolder(f"{relative} cannot be looked inside for a .git") from None
            else:
                raise _BadFolder(f"{relative} holds a .git today, so it is part of a repository that is written with Git, not file by file")
        except _BadFolder as bad:
            os.close(descriptor)
            return _Dir(relative, "bad", reason=str(bad))
        except BaseException:
            os.close(descriptor)
            raise
        return _Dir(relative, "open", fd=descriptor, mode=stat.S_IMODE(opened.st_mode) & 0o777, writable=self.can_write(descriptor))

    def check_new_file(self, parent: _Dir, name: str, path: str) -> None:
        if parent.state != "open":
            return
        assert parent.fd is not None
        try:
            os.lstat(name, dir_fd=parent.fd)
        except FileNotFoundError:
            return
        except OSError:
            self.problems.add(path, "ForgeCommand cannot look at this path")
            return
        self.problems.add(path, "something is already there that was not part of what was imported (a link, or a file that was left out)")

    def check_old_file(self, parent: _Dir, name: str, path: str, base_blob: str) -> dict[str, Any] | None:
        """Whether the file still equals the base and its metadata can be kept; the metadata to record, or ``None`` after problems were added."""
        if parent.state == "new":
            self.problems.add(path, "the folder it is in is gone since the import")
            return None
        assert parent.fd is not None
        try:
            seen = os.lstat(name, dir_fd=parent.fd)
        except FileNotFoundError:
            self.problems.add(path, "the file is gone since the import")
            return None
        except OSError:
            self.problems.add(path, "ForgeCommand cannot look at it")
            return None
        if stat.S_ISLNK(seen.st_mode):
            self.problems.add(path, "it is now a link, which is never followed")
            return None
        if not stat.S_ISREG(seen.st_mode):
            self.problems.add(path, "it is not a plain file now")
            return None
        self.total += seen.st_size
        if self.total > fi.MAX_BYTES and not self.too_big:
            self.too_big = True
            self.problems.add(path, f"the files to be replaced or deleted add up to more than {fi.MAX_BYTES // (1024 * 1024)} MiB, more than ForgeCommand can keep as copies before it writes; ask for a smaller piece of work")
        try:
            descriptor = os.open(name, _OPEN_FILE, dir_fd=parent.fd)
        except FileNotFoundError:
            self.problems.add(path, "the file is gone since the import")
            return None
        except OSError as exc:
            reason = {errno.ELOOP: "it is now a link, which is never followed", errno.EACCES: "ForgeCommand may not read it"}.get(exc.errno or 0, "it cannot be opened")
            self.problems.add(path, reason)
            return None
        try:
            return self.judge(descriptor, parent, path, base_blob)
        finally:
            os.close(descriptor)

    def judge(self, descriptor: int, parent: _Dir, path: str, base_blob: str) -> dict[str, Any] | None:
        details = os.fstat(descriptor)
        reasons: list[str] = []
        if not stat.S_ISREG(details.st_mode):
            self.problems.add(path, "it is not a plain file now")
            return None
        if details.st_nlink != 1:
            reasons.append("it has more than one name")
        elif len(base_blob) != 40:
            reasons.append("its content cannot be compared")
        elif details.st_size > fi.MAX_BYTES or _sha1_of(descriptor, details.st_size) != base_blob:
            reasons.append("it has changed since the folder was imported")
        if self.euid != 0 and details.st_uid != self.euid:
            reasons.append("it belongs to another user, so its owner could not be kept")
        if self.euid != 0 and details.st_gid != self.egid and details.st_gid not in self.groups:
            reasons.append("its group is one ForgeCommand cannot set")
        if details.st_mode & _SPECIAL_BITS:
            reasons.append("it has a setuid, setgid or sticky bit, which a result must not keep")
        try:
            names = sorted(os.listxattr(descriptor))
        except OSError as exc:
            names = []
            if exc.errno not in (errno.ENOTSUP, errno.ENODATA):
                reasons.append("its extended attributes cannot be read")
        for name in names:
            if name.startswith("user.") or name in _ALLOWED_XATTR:
                continue
            if name == _SELINUX and self.same_label(descriptor, parent):
                continue
            reasons.append(f"it has an extended attribute ({name}) that could not be restored")
        if reasons:
            self.problems.add(path, "; ".join(reasons))
            return None
        return {"uid": details.st_uid, "gid": details.st_gid, "mode": f"{stat.S_IMODE(details.st_mode):04o}", "xattrs": names}

    @staticmethod
    def same_label(descriptor: int, parent: _Dir) -> bool:
        try:
            assert parent.fd is not None
            return os.getxattr(descriptor, _SELINUX) == os.getxattr(parent.fd, _SELINUX)
        except OSError:
            return False


class _BadFolder(Exception):
    pass


def _walk_changes(root: int, changes: dict[str, _Change]) -> tuple[dict[str, dict[str, Any]], dict[str, int]]:
    """Look at every changed path in the folder, one component at a time without following any link; returns the metadata of the files to be replaced or deleted and the new folders with their mode."""
    details = os.fstat(root)
    walk = _Walk(root, details)
    metadata: dict[str, dict[str, Any]] = {}
    new_modes: dict[str, int] = {}
    try:
        for path in sorted(changes):
            change = changes[path]
            *parents, name = path.split("/")
            parent = walk.go_to(parents)
            if parent.state == "bad":
                walk.problems.add(path, parent.reason)
                continue
            if not parent.writable:
                walk.problems.add(path, f"ForgeCommand may not write in {parent.relative or 'the folder'}" if parent.state == "open" else "the nearest existing folder above it cannot be written by ForgeCommand")
                continue
            if change.action == "add":
                walk.check_new_file(parent, name, path)
                grant = parent.mode & 0o666
                if change.executable:
                    grant |= (parent.mode & 0o444) >> 2           # (execute only for those the parent lets read)
                new_modes[path] = grant
            else:
                assert change.base_blob is not None
                found = walk.check_old_file(parent, name, path, change.base_blob)
                if found is not None:
                    metadata[path] = found
        if walk.problems:
            raise walk.problems.refuse("The folder is not as it was when the work started, or ForgeCommand cannot write in it safely, so the result was not written.",
                                       "Put the named files back as they were (or ask an administrator about them), or describe the work again so that the folder is read again.")
        return {path: {**metadata.get(path, {}), **({"new_mode": f"{new_modes[path]:04o}"} if path in new_modes else {})} for path in changes}, walk.new_folders
    finally:
        walk.close()


# ====================================================================================================== the plan
def _facts(connection: Any, task_id: str) -> dict[str, Any]:
    """Everything the plan needs from the database, in one read; refuses when the step cannot be written."""
    named = dependency_state.approval_binding(connection, task_id)
    if named is None:
        raise FolderWriteRefused("This step has no current approval of its newest result: it was not approved, or the result, the approval or the step's state has changed since.", "Review and approve the result again.")
    branches = connection.execute("SELECT repository_id,base_sha FROM branches WHERE attempt_id=?", (named["attempt_id"],)).fetchall()
    task = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    if len(branches) != 1 or task is None or str(branches[0][0]) != str(task[0]) or not branches[0][1]:
        raise FolderWriteRefused("ForgeCommand cannot tell which commit the approved result was started from.", "Ask an administrator to look at this step.")
    repository_id, base = str(branches[0][0]), str(branches[0][1])
    if not fi.is_folder_repository(repository_id):
        raise FolderWriteRefused("This step belongs to a project that is not a person's own folder, so there is no folder to write to.", "Take the change from the project's own repository.")
    row = connection.execute("SELECT path,device,inode,account FROM folder_bindings WHERE repository_id=?", (repository_id,)).fetchone()
    if row is None:
        raise FolderWriteRefused("This step was never connected to a folder, so it is not known which folder to write to.", "Ask an administrator to look at this step.")
    checkout = connection.execute("SELECT local_checkout FROM repositories WHERE repository_id=?", (repository_id,)).fetchone()
    if checkout is None or not checkout[0]:
        raise FolderWriteRefused("ForgeCommand's copy of this folder is not registered, so the result cannot be read.", "Ask an administrator to look at this step.")
    return {**named, "repository_id": repository_id, "base_sha": base, "path": str(row[0]), "device": int(row[1]), "inode": int(row[2]), "account": row[3], "checkout": Path(str(checkout[0]))}


def check_folder(path: str, account: Any, identity: tuple[int, int], folders: Sequence[wf.WritableFolder], viewer: Any) -> None:
    """Rule 2 today for a folder that was bound earlier: ``viewer`` may use ``path`` now, its entry names the account the folder was first imported for, and it is still the folder of that identity.  ``FolderWriteRefused`` otherwise.  Writes nothing."""
    try:
        entry, checked = wf.check(path, folders, viewer)
    except wf.WritableFolderError as exc:
        raise FolderWriteRefused(f"You cannot receive work in this folder now: {exc}", "Ask an administrator if you need it.") from None
    if entry.account != account:
        raise FolderWriteRefused("This folder now belongs to a different person than the one it was first imported for.", "Ask an administrator to look at it.")
    if (checked.dev, checked.ino) != identity:
        raise FolderWriteRefused(f"{path} is not the folder that was first imported under this name: it was replaced by another folder with the same path.", "Ask an administrator to look at it; nothing was changed.")


def check_bound_folder(controller: Any, repository_id: str, folders: Sequence[wf.WritableFolder], viewer: Any) -> None:
    """``check_folder`` for the folder bound to ``repository_id`` (the account, path and identity recorded when it was first imported); a repository with no folder bound refuses."""
    rows = controller.db.query("SELECT path,device,inode,account FROM folder_bindings WHERE repository_id=?", (repository_id,))
    if not rows:
        raise FolderWriteRefused("This step was never connected to a folder, so it is not known which folder to write to.", "Ask an administrator to look at this step.")
    check_folder(str(rows[0][0]), rows[0][3], (int(rows[0][1]), int(rows[0][2])), folders, viewer)


class _Differs(Exception):
    """(inside ``unwritten_dependencies``: Git listed a first difference, so the trees are not equal)"""


def _same_tree(repo: Path, base: str, candidate: str) -> bool:
    """True when the two commits hold exactly the same tree (names, modes and contents).  Read only, in the managed repository, and it stops at the first difference."""
    def first(_record: bytes) -> None:
        raise _Differs

    try:
        _stream(repo, ["diff-tree", "-r", "-z", "--no-renames", "--no-commit-id", base, candidate], first, "the difference of an earlier step")
    except _Differs:
        return False
    return True


def refuse_dropped_history(checkout: Path, task_id: str, candidate: str) -> None:
    """Refuse a result built on commits that an accepted move of the folder's history dropped (FC-37.13e2).  For each commit the managed copy keeps (``refs/forgecommand/before-history/*``), every best common
    ancestor of it and the candidate must be an ancestor of the current ``main``; a candidate built on the new history, or on history the move did not touch, passes, and so does a copy that kept nothing.  No time or
    count is compared.  Read only; an answer Git cannot give refuses."""
    unread = FolderWriteRefused("Git could not read ForgeCommand's copy of the folder to tell whether its history was moved.", "Try again, or ask an administrator.")

    def run(*args: str) -> "subprocess.CompletedProcess[bytes]":
        try:
            return fi._HARDENED(checkout, *args, check=False, timeout=fi._GIT_TIMEOUT)
        except (OSError, subprocess.SubprocessError):
            raise unread from None

    listed = run("for-each-ref", "--format=%(objectname)", fi.KEPT_PREFIX)
    if listed.returncode != 0:
        raise unread
    kept = sorted(set(listed.stdout.decode("ascii", errors="replace").split()))
    if not kept:
        return
    main = run("rev-parse", "--verify", "-q", "refs/heads/main^{commit}")
    if main.returncode != 0:
        raise unread
    head = main.stdout.decode("ascii", errors="replace").strip()
    for old in kept:
        common = run("merge-base", "--all", old, candidate)
        if common.returncode not in (0, 1) or (common.returncode == 1 and common.stdout.strip()):
            raise unread
        for base in common.stdout.decode("ascii", errors="replace").split():
            inside = run("merge-base", "--is-ancestor", base, head)
            if inside.returncode == 0:
                continue
            if inside.returncode != 1:
                raise unread
            raise FolderWriteRefused(f"The step {task_id} was built on history that the folder's history left behind when an administrator accepted it again (the commit {base[:12]}, which the managed copy keeps and the folder does not have), "
                                     "so its result cannot be joined to the folder's repository.", "Cancel this step and describe the work again, so it is built on the folder's current history.")


def unwritten_dependencies(source: Any, task_id: str) -> list[tuple[str, str]]:
    """The steps ``task_id`` depends on that are not written to the person's folder, each with the plain reason, in the order the dependencies are recorded; empty when every one is.  ``source`` is a controller or a database connection.
    A dependency counts as written only when it has a current approval, it is in this step's repository, and its newest write names that approved result and ended ``DONE``.  A write that failed, did not finish or was put back
    (even completely) is not written, and another repository's step fails closed.  One exception: a dependency with a current approval whose result holds the same tree as its base counts as written, since no write can exist for it, but only when every step it depends on counts too (by the same rule, a cycle failing closed).
    Reads only; Git runs in the managed repository after the database read has ended."""
    database = getattr(source, "db", None)
    graph: dict[str, tuple[list[tuple[str, str]], list[tuple[str, str, str, str]]]] = {}

    def collect(connection: Any) -> None:
        queue = [task_id]
        while queue:
            current = queue.pop()
            if current in graph:
                continue
            graph[current] = _unwritten(connection, current)
            queue.extend(dependency for dependency, _checkout, _base, _candidate in graph[current][1])

    if database is not None:
        with database.transaction(immediate=False) as connection:
            collect(connection)
    else:
        collect(source)
    empty: dict[str, bool] = {}      # (Git runs here, after the database read has ended)
    for _found, pending in graph.values():
        for dependency, checkout, base, candidate in pending:
            if dependency not in empty:
                empty[dependency] = _same_tree(Path(checkout), base, candidate)

    def unwritten_of(current: str, visiting: frozenset[str]) -> list[tuple[str, str]]:
        found, _pending = graph[current]
        result: list[tuple[str, str]] = []
        for name, why in found:
            if empty.get(name) and name in graph and name not in visiting:      # an empty change counts only when what it builds on counts, by the same rule; a repeat ends here and fails closed
                deeper = unwritten_of(name, visiting | {current})
                if not deeper:
                    continue
                why = f"it changes nothing itself, but it builds on {deeper[0][0]}, which is not written"
            result.append((name, why))
        return result

    return unwritten_of(task_id, frozenset())


def _unwritten(connection: Any, task_id: str) -> tuple[list[tuple[str, str]], list[tuple[str, str, str, str]]]:
    """(each dependency not written with its reason, those among them that could still be an empty change: dependency, checkout, base, candidate)"""
    own = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    pending: list[tuple[str, str, str, str]] = []
    found: list[tuple[str, str]] = []
    for (dependency,) in connection.execute("SELECT depends_on_task_id FROM dependencies WHERE task_id=? ORDER BY rowid", (task_id,)).fetchall():
        dependency = str(dependency)
        named = dependency_state.approval_binding(connection, dependency)
        repository = connection.execute("SELECT repository_id FROM tasks WHERE task_id=?", (dependency,)).fetchone()
        if named is None:
            found.append((dependency, "it has no current approval of its newest result"))
            continue
        if own is None or repository is None or str(repository[0]) != str(own[0]):
            found.append((dependency, "it belongs to another project, whose folder this step cannot see"))
            continue
        write = connection.execute("SELECT write_id,attempt_id,candidate_sha FROM folder_writes WHERE task_id=? ORDER BY rowid DESC LIMIT 1", (dependency,)).fetchone()
        why = "it was never written to the folder"
        if write is not None:
            event = connection.execute("SELECT event FROM folder_write_events WHERE write_id=? ORDER BY event_id DESC LIMIT 1", (str(write[0]),)).fetchone()
            newest = str(event[0]) if event is not None else ""
            if (str(write[1]), str(write[2])) != (named["attempt_id"], named["candidate_sha"]):
                why = "it was approved again after it was written"
            elif newest == "DONE":
                continue
            else:
                why = {"STARTED": "its write did not finish", "FAILED": "its write failed"}.get(newest, "its write was put back")
        branch = connection.execute("SELECT base_sha FROM branches WHERE attempt_id=?", (named["attempt_id"],)).fetchall()
        checkout = connection.execute("SELECT local_checkout FROM repositories WHERE repository_id=?", (str(repository[0]),)).fetchone()
        if len(branch) == 1 and branch[0][0] and checkout is not None and checkout[0]:
            pending.append((dependency, str(checkout[0]), str(branch[0][0]), named["candidate_sha"]))
        found.append((dependency, why))
    return found, pending


def encode_manifest(manifest: dict[str, Any]) -> tuple[str, str]:
    """The manifest's canonical text and its SHA-256 (``manifest_json`` and ``manifest_digest``), or a refusal when it is larger than can be recorded."""
    text = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(text.encode("ascii")) > MANIFEST_LIMIT:
        raise FolderWriteRefused(f"The list of what this write would change is larger than the {MANIFEST_LIMIT // (1024 * 1024)} MiB that can be recorded.", "Ask for a smaller piece of work.")
    return text, hashlib.sha256(text.encode("ascii")).hexdigest()


def _bundle_names(checkout: Path, task_id: str, path: str) -> None:
    """The BUNDLE route puts the folder's path into commands and the task's name into a branch: refuse a path with a control character and a branch name Git itself refuses, before anything else."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise FolderWriteRefused("The folder's path holds a control character (a new line, a tab or the like), which could not be shown safely in commands for you to run, so the result cannot be handed over as a Git bundle.",
                                 "Rename the folder without it.")
    branch = "refs/heads/" + BRANCH_PREFIX + task_id
    try:
        done = fi._HARDENED(checkout, "check-ref-format", branch, check=False, timeout=fi._GIT_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        raise FolderWriteRefused("Git could not run to check the branch name for this result.", "Try again, or ask an administrator.") from None
    if done.returncode != 0:
        raise FolderWriteRefused(f"The step's name {fi._show(task_id)} cannot be used as the name of a Git branch ({BRANCH_PREFIX}{fi._show(task_id)}), so the result cannot be handed over to the folder's repository.",
                                 "Ask an administrator to look at this step.")


def plan_write(controller: Any, task_id: str, folders: Sequence[wf.WritableFolder], viewer: Any) -> WritePlan:
    """The plan of writing the approved result of ``task_id`` into the person's folder, or ``FolderWriteRefused``.  ``controller`` is a controller (its ``db`` is read) or a database connection.  Writes nothing."""
    database = getattr(controller, "db", None)
    if database is not None:
        with database.transaction(immediate=False) as connection:
            facts = _facts(connection, task_id)
    else:
        facts = _facts(controller, task_id)
    path = facts["path"]
    identity = (facts["device"], facts["inode"])
    check_folder(path, facts["account"], identity, folders, viewer)
    refuse_dropped_history(facts["checkout"], task_id, facts["candidate_sha"])      # (both routes: a result built on commits an accepted move of the folder's history dropped)
    try:
        root = dg.open_directory(path)
    except dg.DirectoryGrantError as exc:
        raise FolderWriteRefused(f"The folder cannot be opened now ({exc}).", "Ask an administrator to look at it.") from None
    try:
        if dg.identity_of(root) != identity:
            raise FolderWriteRefused(f"{path} changed while it was being looked at.", "Ask an administrator to look at it.")
        route = ROUTE
        try:
            held = os.lstat(".git", dir_fd=root)
        except FileNotFoundError:
            pass
        except OSError:
            raise FolderWriteRefused(f"{path} cannot be looked inside for a .git.", "Check the folder's permissions.") from None
        else:
            if not stat.S_ISDIR(held.st_mode):
                raise FolderWriteRefused(f"{path} holds a .git file, which means it is a linked working copy or a submodule whose history lives somewhere else, so a result cannot be handed over to it.",
                                         "Give the main folder of the repository instead, or a folder that is not a Git working copy.")
            route = BUNDLE_ROUTE
            _bundle_names(facts["checkout"], task_id, path)
        tree = _candidate_tree(facts["checkout"], facts["candidate_sha"])
        changes = _diff(facts["checkout"], facts["base_sha"], facts["candidate_sha"], tree)
        details: dict[str, dict[str, Any]] = {}
        new_folders: dict[str, int] = {}
        if route == ROUTE:                                 # (the BUNDLE route compares and opens no file of the working tree)
            details, new_folders = _walk_changes(root, changes)
        files = [] if route == BUNDLE_ROUTE else [{"path": name, "action": change.action, "base_blob": change.base_blob, "candidate_blob": change.candidate_blob, "candidate_size": change.candidate_size,
                  "executable": change.executable, "uid": details[name].get("uid"), "gid": details[name].get("gid"), "mode": details[name].get("mode"),
                  "xattrs": details[name].get("xattrs"), "new_mode": details[name].get("new_mode")} for name, change in sorted(changes.items())]
        manifest: dict[str, Any] = {
            "schema": SCHEMA, "task": task_id, "attempt": facts["attempt_id"], "candidate": facts["candidate_sha"], "base": facts["base_sha"], "route": route,
            "path": path, "device": facts["device"], "inode": facts["inode"],
            "new_folders": [{"path": name, "mode": f"{mode:04o}"} for name, mode in sorted(new_folders.items(), key=lambda item: item[0].split("/"))],
            "files": files}
        text, digest = encode_manifest(manifest)
        try:
            if dg.inspect_directory(path) != identity:
                raise FolderWriteRefused(f"{path} changed while it was being looked at.", "Ask an administrator to look at it.")
        except dg.DirectoryGrantError:
            raise FolderWriteRefused(f"{path} changed while it was being looked at.", "Ask an administrator to look at it.") from None
    finally:
        os.close(root)
    return WritePlan(facts["repository_id"], task_id, facts["attempt_id"], facts["candidate_sha"], facts["base_sha"], route, path, facts["device"], facts["inode"],
                     manifest, text, digest)
