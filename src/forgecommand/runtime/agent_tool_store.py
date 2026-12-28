"""ForgeCommand's own content-addressed copy of the agent tool (FC-48b, decision D3).

Layout: ``<controller root>/agent-tools/<sha256>/<program name>`` plus ``COMPLETE.json`` beside it.  The configured
program path is only a *source*: it is copied here once (never downloaded), the copy is hashed from the very bytes that were
copied, and qualification cases launch the copy.  A copy is usable only with a valid ``COMPLETE.json`` and bytes that still hash
to the directory name; anything else is reported and left exactly as found (never repaired silently, never deleted).
A copy is also unusable when the store, its directory, its record or the program is not owned by the service user or can be
written by group or others (FC-48b2): such a copy could be swapped between the check and the launch.  A run whose source
bytes already sit in the store as an intact copy writes nothing (FC-48b2): the source is hashed first and copied only when new.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import secrets
import stat
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from ..errors import ConductorError

STORE_DIRECTORY = "agent-tools"
RECORD_NAME = "COMPLETE.json"
RECORD_SCHEMA = "forgecommand-agent-tool/1"
LOCK_NAME = ".store.lock"
LOCK_WAIT_SECONDS = 240
_BLOCK = 1 << 20
_NOFOLLOW = os.O_NOFOLLOW | os.O_CLOEXEC


class AgentToolStoreError(ConductorError):
    """A plain, already-worded refusal with a stable code (AGENT_TOOL_*)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _refuse(code: str, what: str, why: str, nxt: str) -> AgentToolStoreError:
    return AgentToolStoreError(code, f"{what} {why} Next: {nxt}")


@dataclass(frozen=True)
class StoredTool:
    sha256: str
    program: Path          # the stored copy that cases launch
    directory: Path
    adapter_id: str
    version: str


def hash_fd(fd: int) -> str:
    digest = hashlib.sha256()
    while block := os.read(fd, _BLOCK):
        digest.update(block)
    return digest.hexdigest()


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class _UnsafeEntry(OSError):
    """A store entry that someone other than the service user could change (owner, or a group/other write bit)."""


def _check_private(info: os.stat_result, what: str) -> None:
    if info.st_uid != os.geteuid():
        raise _UnsafeEntry(f"{what} is not owned by the service user")
    if info.st_mode & 0o022:
        raise _UnsafeEntry(f"{what} can be written by group or others (mode {stat.S_IMODE(info.st_mode):o})")


def _hash_regular_file(path: Path, *, private: bool = False) -> str:
    """SHA-256 of a regular file opened without following a final symlink; anything else raises OSError (``_UnsafeEntry`` when ``private`` and not)."""
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        if private:
            _check_private(info, "the stored program")
        return hash_fd(fd)
    finally:
        os.close(fd)


def _write_new_file(directory: Path, name: str, payload: bytes, mode: int) -> None:
    """Temp file (O_EXCL), fsync, chmod, rename into place, fsync the directory."""
    temp = directory / f".{name}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        try:
            view = memoryview(payload)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(temp, mode)
        os.rename(temp, directory / name)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    _fsync_directory(directory)


class AgentToolStore:
    """The per-controller (or per-worker) store of agent tool copies."""

    def __init__(self, state_root: Path, *, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 lock_wait: float = LOCK_WAIT_SECONDS, after_resolve: Callable[[Path], None] | None = None) -> None:
        self.root = Path(state_root) / STORE_DIRECTORY
        self._clock = clock
        self._sleep = sleep
        self._lock_wait = lock_wait
        self._after_resolve = after_resolve   # test seam: runs between resolving the source and walking it

    # ------------------------------------------------------------------------------------------------ lookup
    def lookup(self, sha256: str) -> StoredTool:
        """The usable copy named ``sha256``; raises AGENT_TOOL_COPY_MISSING / AGENT_TOOL_COPY_INCOMPLETE / AGENT_TOOL_COPY_CHANGED, changing nothing."""
        directory = self.root / sha256
        try:
            root_info = os.lstat(self.root)
            if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
                raise _UnsafeEntry("the store is not a plain directory")
            _check_private(root_info, "the store")
        except FileNotFoundError:
            pass                                    # no store at all: the copy is reported missing below
        except _UnsafeEntry as exc:
            raise self._unsafe(directory, str(exc)) from None
        except OSError as exc:
            raise self._incomplete(directory, f"the store cannot be read ({exc.strerror})") from exc
        try:
            info = os.lstat(directory)
        except FileNotFoundError:
            raise _refuse("AGENT_TOOL_COPY_MISSING", f"ForgeCommand holds no copy of the agent tool {sha256[:12]}.",
                          "Only a stored, intact copy is ever run, and nothing is downloaded.",
                          "run `forgecommand qualification run` again so the configured agent tool is copied and qualified.") from None
        except OSError as exc:
            raise self._incomplete(directory, f"its directory cannot be read ({exc.strerror})") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise self._changed(directory, "its directory is not a plain directory owned by the service user")
        try:
            _check_private(info, "its directory")
            raw = self._read_small(directory / RECORD_NAME)
        except _UnsafeEntry as exc:
            raise self._unsafe(directory, str(exc)) from None
        except OSError:
            raise self._incomplete(directory, f"{RECORD_NAME} is missing or invalid") from None
        try:
            record = json.loads(raw)
            program_name = record["program"]
            valid = (record["schema"] == RECORD_SCHEMA and record["sha256"] == sha256 and isinstance(program_name, str) and program_name
                     and "/" not in program_name and not program_name.startswith(".") and program_name != RECORD_NAME)
        except (OSError, ValueError, KeyError, TypeError):
            raise self._incomplete(directory, f"{RECORD_NAME} is missing or invalid") from None
        if not valid:
            raise self._incomplete(directory, f"{RECORD_NAME} does not describe this copy")
        program = directory / program_name
        try:
            actual = _hash_regular_file(program, private=True)
        except _UnsafeEntry as exc:
            raise self._unsafe(directory, str(exc)) from None
        except OSError:
            raise self._changed(directory, "the stored program is missing or is not a regular file") from None
        if actual != sha256:
            raise self._changed(directory, f"the stored program now hashes to {actual[:12]}")
        return StoredTool(sha256, program, directory, str(record.get("adapter_id", "")), str(record.get("version", "")))

    @staticmethod
    def _read_small(path: Path) -> bytes:
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError("not a regular file")
            _check_private(info, f"its {RECORD_NAME}")
            return os.read(fd, 65536)
        finally:
            os.close(fd)

    @staticmethod
    def _incomplete(directory: Path, detail: str) -> AgentToolStoreError:
        return _refuse("AGENT_TOOL_COPY_INCOMPLETE", f"The stored agent tool copy at {directory} is incomplete: {detail}.",
                       "It is not used, and ForgeCommand does not repair or delete it on its own.",
                       "move that directory aside (or delete it yourself), then run again so a fresh copy is made from the configured agent tool.")

    @staticmethod
    def _changed(directory: Path, detail: str) -> AgentToolStoreError:
        return _refuse("AGENT_TOOL_COPY_CHANGED", f"The stored agent tool copy at {directory} no longer matches its name: {detail}.",
                       "A changed copy is never run, and ForgeCommand does not repair or delete it on its own.",
                       "find out who changed the store, move that directory aside, then run again so a fresh copy is made from the configured agent tool.")

    @staticmethod
    def _unsafe(directory: Path, detail: str) -> AgentToolStoreError:
        return _refuse("AGENT_TOOL_COPY_CHANGED", f"The stored agent tool copy at {directory} could be changed by someone other than the service user: {detail}.",
                       "Such a copy could be swapped between the check and the launch, so it is never run, and ForgeCommand does not repair or delete it on its own.",
                       "find out who changed the ownership or permissions, move that directory aside (or make the store private to the service user again), then run again.")

    # -------------------------------------------------------------------------------------------------- copy
    def store(self, source: Path, *, adapter_id: str, version: str) -> StoredTool:
        """Copy the configured source into the store (or reuse an intact copy of the same bytes) and return the stored copy."""
        real = Path(os.path.realpath(source))
        if self._after_resolve is not None:
            self._after_resolve(real)
        self._ensure_store()
        lock_fd = os.open(self.root / LOCK_NAME, os.O_CREAT | os.O_RDWR | _NOFOLLOW, 0o600)
        try:
            deadline = self._clock() + self._lock_wait
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if self._clock() >= deadline:
                        raise _refuse("AGENT_TOOL_STORE_BUSY", "Another ForgeCommand process kept the agent tool store busy.",
                                      "Two copies must not be written at once.", "wait for the other run to finish, then run again.") from None
                    self._sleep(0.1)
            return self._copy_locked(real, adapter_id, version)
        finally:
            os.close(lock_fd)

    def _ensure_store(self) -> None:
        try:
            self.root.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.mkdir(self.root, 0o700)
            except FileExistsError:
                pass
            info = os.lstat(self.root)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise OSError("the store is not a plain directory owned by the service user")
            os.chmod(self.root, 0o700)
        except OSError as exc:
            raise _refuse("AGENT_TOOL_STORE_UNUSABLE", f"The agent tool store {self.root} cannot be used ({exc}).",
                          "ForgeCommand keeps its own copy of the agent tool there, and nothing was run.",
                          "make that directory a normal private folder owned by the service user, then run again.") from exc

    def _open_source(self, real: Path) -> int:
        """Walk the real path from '/' one component at a time without following any symlink; returns an fd on the regular file."""
        parts = [part for part in real.parts[1:]]
        if not parts:
            raise _refuse("AGENT_TOOL_SOURCE_NOT_FILE", f"The agent tool source {real} is not a file.", "Only a regular file can be copied.", "point config/controller.json at the agent tool program.")
        current = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for index, part in enumerate(parts):
                last = index == len(parts) - 1
                flags = os.O_RDONLY | _NOFOLLOW | (os.O_NONBLOCK if last else os.O_DIRECTORY)   # never block on a FIFO or device
                try:
                    nxt = os.open(part, flags, dir_fd=current)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise _refuse("AGENT_TOOL_SOURCE_CHANGED", f"The agent tool source {real} changed while it was being copied ('{part}' is now a link or not what it was).",
                                      "Copying through a path that moves could copy the wrong program, so nothing was copied.",
                                      "check who changed the agent tool install, then run again.") from exc
                    raise _refuse("AGENT_TOOL_UNREADABLE", f"The agent tool file ({real}) could not be read ({exc.strerror}).",
                                  "ForgeCommand copies it to keep its own copy, and nothing was run.",
                                  "check that the agent tool file named in config/controller.json can be read by you, then run again.") from exc
                os.close(current)
                current = nxt
            if not stat.S_ISREG(os.fstat(current).st_mode):
                raise _refuse("AGENT_TOOL_SOURCE_NOT_FILE", f"The agent tool source {real} is not a regular file.", "Only a regular file can be copied and run.",
                              "point config/controller.json at the agent tool program itself.")
            result, current = current, -1
            return result
        finally:
            if current >= 0:
                os.close(current)

    def _copy_locked(self, real: Path, adapter_id: str, version: str) -> StoredTool:
        source_fd = self._open_source(real)
        temp = self.root / f".copy-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            digest = hashlib.sha256()
            try:
                # FC-48b2: hash the source first; bytes already held as a copy are not written again.  The copy found is judged
                # by its own bytes (lookup rehashes it), so a source changed after this read cannot slip into the record.
                known = hash_fd(source_fd)
                if os.path.lexists(self.root / known):
                    return self.lookup(known)   # an intact copy is reused; a damaged one raises and stays as found
                os.lseek(source_fd, 0, os.SEEK_SET)
                out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
                try:
                    while block := os.read(source_fd, _BLOCK):
                        digest.update(block)
                        view = memoryview(block)
                        while view:
                            view = view[os.write(out, view):]
                    os.fsync(out)
                finally:
                    os.close(out)
                sha = digest.hexdigest()
                if _hash_regular_file(temp) != sha:
                    raise _refuse("AGENT_TOOL_COPY_CHANGED", "The agent tool copy did not read back the same as it was written.", "The disk may be failing, so the copy is not used.",
                                  "check the disk holding the controller root, then run again.")
                os.chmod(temp, 0o500)
                directory = self.root / sha
                if os.path.lexists(directory):
                    return self.lookup(sha)   # an intact copy is reused; a damaged one raises and stays as found
                os.mkdir(directory, 0o700)
                name = real.name
                os.rename(temp, directory / name)
                _fsync_directory(directory)
                record = {"schema": RECORD_SCHEMA, "adapter_id": adapter_id, "version": version, "sha256": sha, "program": name,
                          "source_path": str(real), "stored_at": datetime.now(UTC).isoformat(timespec="seconds")}
                _write_new_file(directory, RECORD_NAME, json.dumps(record, indent=2, sort_keys=True).encode("utf-8"), 0o400)
                _fsync_directory(self.root)
            except OSError as exc:
                raise _refuse("AGENT_TOOL_STORE_UNUSABLE", f"The agent tool could not be copied into {self.root} ({exc.strerror or exc}).",
                              "ForgeCommand runs only its own copy, and nothing was run.", "check free space and permissions of the controller root, then run again.") from exc
        finally:
            os.close(source_fd)
            temp.unlink(missing_ok=True)
        return self.lookup(sha)
