"""Single-controller lock for one ForgeCommand state directory.

Exactly one process may own a controller state directory at a time: the
``serve`` loop, and (slice 12C) the explicit upgrade apply.  The lock is a
``flock(2)`` on ``<state dir>/controller.lock`` and is released by the kernel
when the owner exits or crashes, so a stale file never blocks a restart.

The file also carries a small JSON owner record (pid, purpose, host, start
time) written after the lock is won.  It is diagnostic only: the lock itself is
the authority, and an unreadable or stale record never grants or denies access.

Limits: ``flock`` is advisory, and it is unreliable on network filesystems
(NFS may emulate it per client, some FUSE and SMB mounts do not honor it
across hosts).  Keep the state directory on a local filesystem or a
ReadWriteOnce volume.  The record's pid is meaningful only inside the owner's
own pid namespace (for example, inside its container).
"""
from __future__ import annotations

import fcntl
import json
import os
import socket
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .errors import ConductorError

LOCK_FILE_NAME = "controller.lock"
_OWNER_READ_LIMIT = 4096

# flock(2) locks belong to an open file description, so a second descriptor opened by the *same*
# process conflicts with the first.  The controller lock is held by serve (or by a command that took
# it) while the Controller it owns opens and migrates its own database, so code that must take the
# lock "when nobody holds it" first asks whether this process is already the holder.
_HELD_HERE: dict[str, int] = {}
_HELD_HERE_GUARD = threading.Lock()


def _registry_key(state_dir: str | Path) -> str:
    return str(Path(state_dir).expanduser().resolve() / LOCK_FILE_NAME)


def held_by_this_process(state_dir: str | Path) -> bool:
    """True when this very process currently owns the controller lock for ``state_dir``."""
    with _HELD_HERE_GUARD:
        return _HELD_HERE.get(_registry_key(state_dir), 0) > 0


class ControllerLockHeld(ConductorError):
    """Another process already owns this controller state directory."""

    def __init__(self, message: str, owner: dict[str, Any] | None):
        super().__init__(message)
        self.owner = owner


def lock_path_for(state_dir: str | Path) -> Path:
    return Path(state_dir) / LOCK_FILE_NAME


def read_lock_owner(state_dir: str | Path) -> dict[str, Any] | None:
    """Best-effort owner record for diagnostics; never raises, never takes the lock."""
    try:
        fd = os.open(lock_path_for(state_dir), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        raw = os.read(fd, _OWNER_READ_LIMIT)
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    return {key: value[key] for key in ("pid", "purpose", "hostname", "started_at") if key in value}


class ControllerLock:
    """A held controller lock.  Use as a context manager or call :meth:`release`."""

    def __init__(self, fd: int, path: Path):
        self._fd: int | None = fd
        self.path = path
        self._key = _registry_key(path.parent)
        with _HELD_HERE_GUARD:
            _HELD_HERE[self._key] = _HELD_HERE.get(self._key, 0) + 1

    @property
    def held(self) -> bool:
        return self._fd is not None

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            with _HELD_HERE_GUARD:
                remaining = _HELD_HERE.get(self._key, 1) - 1
                if remaining > 0:
                    _HELD_HERE[self._key] = remaining
                else:
                    _HELD_HERE.pop(self._key, None)
            # Closing the descriptor drops the flock.  The file is left in
            # place on purpose: unlinking it would let a racing process lock a
            # different inode while this one is still shutting down.
            os.close(fd)

    def __enter__(self) -> "ControllerLock":
        return self

    def __exit__(self, *_: object) -> None:
        self.release()


def acquire_controller_lock(state_dir: str | Path, *, purpose: str = "serve") -> ControllerLock:
    """Take the exclusive, non-blocking controller lock or raise :class:`ControllerLockHeld`.

    ``state_dir`` is created (0700) when missing.  The returned lock must stay
    referenced for as long as the caller acts as the controller.
    """
    directory = Path(state_dir)
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    path = lock_path_for(directory)
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise ConductorError(
            f"The controller lock file {path} cannot be opened ({exc.strerror}). The controller refuses to run without its lock; "
            "check that the state directory is writable by this user."
        ) from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        owner = read_lock_owner(directory)
        holder = "another ForgeCommand process"
        if owner and isinstance(owner.get("pid"), int):
            holder = f"process {owner['pid']}" + (f" ({owner['purpose']})" if isinstance(owner.get("purpose"), str) else "")
        raise ControllerLockHeld(
            f"Another controller already owns this state directory: {holder} holds {path}. Two controllers would corrupt scheduling "
            "state, so this one did not start. Stop the other controller (or use its dashboard) and try again.",
            owner,
        ) from exc
    except OSError as exc:
        os.close(fd)
        raise ConductorError(f"The controller lock on {path} could not be taken ({exc.strerror}); refusing to run without it.") from exc
    try:
        record = {"pid": os.getpid(), "purpose": purpose, "hostname": socket.gethostname(),
                  "started_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}
        os.ftruncate(fd, 0)
        os.pwrite(fd, (json.dumps(record, sort_keys=True) + "\n").encode("utf-8"), 0)
    except OSError:
        pass  # The owner record is diagnostic only; the lock is already held.
    return ControllerLock(fd, path)


def lock_is_held(state_dir: str | Path) -> bool | None:
    """Whether some process currently holds a flock on the lock file, without touching the lock.

    Reads ``/proc/locks`` (Linux) and matches the lock file's device and inode, so a stale owner
    record left by a dead process never reads as held.  When the device numbers /proc/locks prints
    differ from the stat device (btrfs subvolumes, some overlay mounts), the lock is tied to the
    file through the owner's descriptors instead: a descriptor of the recorded owner that is the same
    file (same stat device and inode) and has a FLOCK ``lock:`` line in its fdinfo means held.

    Returns None when the answer cannot be determined, and the caller must then fail closed or fall
    back to weaker evidence: no /proc/locks, the lock file is absent, the owner process is alive but
    its descriptors cannot be read (another user), or a FLOCK line with the file's inode but another
    device exists and the owner's descriptors do not show it.  False means no process holds it.
    """
    try:
        info = os.stat(lock_path_for(state_dir))
    except OSError:
        return None
    major, minor = os.major(info.st_dev), os.minor(info.st_dev)
    owner = read_lock_owner(state_dir)
    owner_pid = owner.get("pid") if isinstance(owner, dict) and isinstance(owner.get("pid"), int) and not isinstance(owner.get("pid"), bool) else None

    def shows_lock(text: str) -> bool:
        for line in text.splitlines():
            fields = line.split()
            if "FLOCK" not in fields:
                continue
            try:
                device_major, device_minor, inode = fields[fields.index("FLOCK") + 4].split(":")
                if (int(device_major, 16), int(device_minor, 16), int(inode)) == (major, minor, info.st_ino):
                    return True
            except (ValueError, IndexError):
                continue
        return False
    # /proc/locks is produced in pieces while other processes take and drop locks, so one reading can skip a line that is there.  Reading "held" is the safe side (it only makes a caller
    # wait), so the lock counts as held when any reading shows it: up to five readings a few milliseconds apart, and, for the owner the lock record names, that process's own
    # descriptors (/proc/<pid>/fdinfo, which lists the locks that process holds) as a second source before "not held" is answered.
    for attempt in range(5):
        try:
            if shows_lock(Path("/proc/locks").read_text()):
                return True
        except OSError:
            return None
        if owner_pid is not None and _owner_fdinfo_shows_lock(owner_pid, shows_lock):
            return True
        if owner_pid is not None and not os.path.exists(f"/proc/{owner_pid}"):
            return False           # the recorded owner is gone: a stale record never reads as held, and waiting longer would not change that
        if attempt < 4:
            time.sleep(0.01)
    # The device:inode match failed.  Tie the lock to the file without device numbers (both stats come from this namespace), then look for a same-inode lock under another device.
    descriptors = _owner_descriptors_hold_file(owner_pid, info) if owner_pid is not None else False
    if descriptors is True:
        return True
    try:
        other_device = _flock_with_other_device(Path("/proc/locks").read_text(), (major, minor), info.st_ino)
    except OSError:
        return None
    if other_device or descriptors is None:
        return None
    return False


def _flock_with_other_device(text: str, device: tuple[int, int], inode: int) -> bool:
    """Is there a FLOCK line for ``inode`` printed under a device other than ``device``?  That is a lock that may be ours on a filesystem whose stat device differs."""
    for line in text.splitlines():
        fields = line.split()
        if "FLOCK" not in fields:
            continue
        try:
            device_major, device_minor, line_inode = fields[fields.index("FLOCK") + 4].split(":")
            if int(line_inode) == inode and (int(device_major, 16), int(device_minor, 16)) != device:
                return True
        except (ValueError, IndexError):
            continue
    return False


def _owner_descriptors_hold_file(pid: int, info: os.stat_result) -> bool | None:
    """True when a descriptor of ``pid`` is the lock file and carries a FLOCK lock; False when the table was read and none does; None when the table cannot be read."""
    try:
        names = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return None if os.path.exists(f"/proc/{pid}") else False
    unreadable = False
    for name in names:
        try:
            seen = os.stat(f"/proc/{pid}/fd/{name}")
        except PermissionError:
            unreadable = True
            continue
        except OSError:
            continue
        if (seen.st_dev, seen.st_ino) != (info.st_dev, info.st_ino):
            continue
        try:
            lines = Path(f"/proc/{pid}/fdinfo/{name}").read_text().splitlines()
        except PermissionError:
            unreadable = True
            continue
        except OSError:
            continue
        if any(line.startswith("lock:") and "FLOCK" in line.split() for line in lines):
            return True
    return None if unreadable else False


def _owner_fdinfo_shows_lock(pid: int, shows_lock: Any) -> bool:
    """Does any open descriptor of ``pid`` carry a ``lock:`` line for the lock file?  An unreadable table says no (the caller has other evidence)."""
    try:
        names = os.listdir(f"/proc/{pid}/fdinfo")
    except OSError:
        return False
    for name in names:
        try:
            for line in Path(f"/proc/{pid}/fdinfo/{name}").read_text().splitlines():
                if line.startswith("lock:") and shows_lock(line.split(":", 1)[1].strip()):
                    return True
        except OSError:
            continue
    return False
