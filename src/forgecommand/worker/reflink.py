"""Reflink workspaces for the project cache (FC-PX-11 section 4a, S6; decision D11).

Two things live here: the **probe** that decides whether this worker's ``cache/`` and ``jobs/`` folders can share file extents (``"reflink"``) or not (``"full"``), and the **link-safe copy**
that clones a verified snapshot tree into a job's working copy.  The copy never follows a link: it walks with directory descriptors, opens every file with ``O_NOFOLLOW``, clones each
regular file with the ``FICLONE`` ioctl into a file created with ``O_CREAT | O_EXCL | O_NOFOLLOW``, and recreates a symlink from the bytes ``readlinkat`` returns without ever opening or
resolving it.  Anything else (a FIFO, a socket, a device, or an entry whose type changed between the ``lstat`` and the open) stops the copy with ``SnapshotCopyError``; the caller deletes what
was made and falls back to a full checkout.
"""
from __future__ import annotations

import fcntl
import json
import os
import resource
import secrets
import select
import signal
import stat
import struct
import threading
import time
from pathlib import Path
from typing import Any, Callable

FICLONE = 0x40049409      # _IOW(0x94, 9, int): clone the whole of one file into another
MAX_LINK_BYTES = 4096
REFLINK = "reflink"
FULL = "full"
_PROBE_BYTES = 16384

Ioctl = Callable[[int, int], Any]      # (destination descriptor, source descriptor); raises OSError on failure
FiemapIoctl = Callable[[int, bytearray], Any]      # (open descriptor, the fiemap request/answer buffer, filled in place); raises OSError on failure
CopyHook = Callable[[str, str], None]      # (kind, relative path): called between the lstat and the open of each entry (a test swaps the entry here)


class SnapshotCopyError(Exception):
    """The snapshot cannot be copied safely: a clone error, an entry of another type, a link that is too long, or an entry that changed while it was copied."""


def ficlone(destination: int, source: int) -> None:
    """The real clone: raises OSError when the filesystem cannot do it (EOPNOTSUPP, EXDEV, EINVAL...)."""
    fcntl.ioctl(destination, FICLONE, source)


def probe(cache_directory: Path, jobs_directory: Path, *, ioctl: Ioctl | None = None) -> str:
    """Try one clone of a probe file from ``cache_directory`` into ``jobs_directory``.  ``"reflink"`` only when both are on one filesystem and the clone succeeds; any error, an odd result, or
    two filesystems gives ``"full"``.  The probe files are removed again."""
    clone = ioctl or ficlone
    source = destination = None
    token = secrets.token_hex(8)
    try:
        for directory in (cache_directory, jobs_directory):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.stat(cache_directory).st_dev != os.stat(jobs_directory).st_dev:
            return FULL
        source = cache_directory / f".probe-{token}"
        destination = jobs_directory / f".probe-{token}"
        descriptor = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.write(descriptor, os.urandom(_PROBE_BYTES))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        reading = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            writing = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                result = clone(writing, reading)
            finally:
                os.close(writing)
        finally:
            os.close(reading)
        if result not in (None, 0):
            return FULL      # (an unknown result is not a success)
        if destination.stat().st_size != _PROBE_BYTES:
            return FULL
        return REFLINK
    except Exception:  # noqa: BLE001 - any error means no reflink
        return FULL
    finally:
        for leftover in (source, destination):
            if leftover is not None:
                try:
                    leftover.unlink()
                except OSError:
                    pass


def workspace_mode(holder: Any, root: Path, jobs_directory: Path, *, ioctl: Ioctl | None = None) -> str:
    """The mode for ``root``, probed again whenever the root is not the one probed last.  The answer is kept on ``holder`` (the runner) as ``workspace_mode`` and ``workspace_root``."""
    known = getattr(holder, "workspace_mode", None)
    if known in (REFLINK, FULL) and getattr(holder, "workspace_root", None) == root:
        return str(known)
    found = probe(root / "cache", jobs_directory, ioctl=ioctl if ioctl is not None else getattr(holder, "reflink_ioctl", None))
    try:
        holder.workspace_mode, holder.workspace_root = found, root
    except AttributeError:
        pass
    return found


_OPEN_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC      # (O_NONBLOCK: a FIFO swapped in cannot make the open wait)


def copy_tree(snapshot: Path, target: Path, *, ioctl: Ioctl | None = None, hook: CopyHook | None = None) -> int:
    """Clone every regular file and symlink of ``snapshot`` into the existing directory ``target`` (S6).  Returns the number of entries made.  Raises ``SnapshotCopyError`` on anything the
    contract forbids; the caller removes ``target``'s contents."""
    clone = ioctl or ficlone
    try:
        source_fd = os.open(snapshot, _OPEN_DIRECTORY)
    except OSError as exc:
        raise SnapshotCopyError(f"the snapshot cannot be opened ({exc.strerror})") from None
    try:
        target_fd = os.open(target, _OPEN_DIRECTORY)
    except OSError as exc:
        os.close(source_fd)
        raise SnapshotCopyError(f"the working copy cannot be opened ({exc.strerror})") from None
    try:
        return _copy_directory(source_fd, target_fd, "", clone, hook)
    except OSError as exc:
        raise SnapshotCopyError(f"the snapshot could not be copied ({exc.strerror or exc})") from None
    finally:
        os.close(source_fd)
        os.close(target_fd)


def _copy_directory(source_fd: int, target_fd: int, prefix: str, clone: Ioctl, hook: CopyHook | None) -> int:
    made = 0
    with os.scandir(source_fd) as listing:
        names = sorted(entry.name for entry in listing)
    for name in names:
        relative = prefix + name
        details = os.lstat(name, dir_fd=source_fd)
        if hook is not None:
            hook("entry", relative)      # (between the lstat and the open)
        if stat.S_ISDIR(details.st_mode):
            os.mkdir(name, 0o700, dir_fd=target_fd)
            child_source = os.open(name, _OPEN_DIRECTORY, dir_fd=source_fd)
            try:
                if not _same(os.fstat(child_source), details):
                    raise SnapshotCopyError(f"{relative} changed while it was copied")
                child_target = os.open(name, _OPEN_DIRECTORY, dir_fd=target_fd)
                try:
                    made += _copy_directory(child_source, child_target, relative + "/", clone, hook)
                    os.fchmod(child_target, stat.S_IMODE(details.st_mode))      # (modes are fixed once the files are in place)
                finally:
                    os.close(child_target)
            finally:
                os.close(child_source)
            made += 1
        elif stat.S_ISREG(details.st_mode):
            try:
                reading = os.open(name, _OPEN_FILE, dir_fd=source_fd)
            except OSError as exc:
                raise SnapshotCopyError(f"{relative} changed type while it was copied ({exc.strerror})") from None
            try:
                opened = os.fstat(reading)
                if not stat.S_ISREG(opened.st_mode) or not _same(opened, details):
                    raise SnapshotCopyError(f"{relative} changed while it was copied")
                writing = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=target_fd)
                try:
                    result = clone(writing, reading)
                    if result not in (None, 0):
                        raise SnapshotCopyError(f"{relative} could not be cloned")
                    os.fchmod(writing, stat.S_IMODE(details.st_mode) & 0o777)      # (the executable bit comes from the snapshot)
                finally:
                    os.close(writing)
            finally:
                os.close(reading)
            made += 1
        elif stat.S_ISLNK(details.st_mode):
            text = os.readlink(os.fsencode(name), dir_fd=source_fd)      # (bytes: the link is read, never opened or resolved)
            if len(text) > MAX_LINK_BYTES:
                raise SnapshotCopyError(f"{relative} is a link of more than {MAX_LINK_BYTES} bytes")
            os.symlink(text, os.fsencode(name), dir_fd=target_fd)
            made += 1
        else:
            raise SnapshotCopyError(f"{relative} is neither a file, a directory nor a link")
    return made


def _same(left: os.stat_result, right: os.stat_result) -> bool:
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino) and stat.S_IFMT(left.st_mode) == stat.S_IFMT(right.st_mode)


# ---- physical accounting (FC-PX-11 4a): evidence only, nothing reads it as authority
FS_IOC_FIEMAP = 0xC020660B      # _IOWR('f', 11, struct fiemap)
FIEMAP_FLAG_SYNC = 0x1      # write out delayed-allocation data first, so every extent has a real size
FIEMAP_EXTENT_LAST = 0x1
FIEMAP_EXTENT_SHARED = 0x2000      # the extent is shared with another file (a reflink sibling)
_FIEMAP_HEADER = struct.Struct("=QQIIII")      # start, length, flags, mapped_extents, extent_count, reserved
_FIEMAP_EXTENT = struct.Struct("=QQQQQIIII")      # logical, physical, length, 2 reserved, flags, 3 reserved
_FIEMAP_BATCH = 256      # extents asked for per call; more are fetched by paging
_FIEMAP_MAX_CALLS = 100_000      # a file cannot page for ever (an odd filesystem answering without an end)
_FIEMAP_MAX_OFFSET = 0xFFFFFFFFFFFFFFFF


class FiemapError(Exception):
    """The extents of a file could not be read (an ioctl error, or an answer that does not end)."""


def fiemap_call(descriptor: int, buffer: bytearray) -> None:
    """The real FS_IOC_FIEMAP: fills ``buffer`` in place; raises OSError when the filesystem cannot answer."""
    fcntl.ioctl(descriptor, FS_IOC_FIEMAP, buffer, True)


def exclusive_bytes_of(descriptor: int, size: int, *, ioctl: FiemapIoctl | None = None) -> int:
    """Bytes of one open regular file that sit in extents NOT marked ``FIEMAP_EXTENT_SHARED``.  Pages through the extents (``FIEMAP_EXTENT_LAST`` ends the list) and asks the filesystem to sync
    delayed allocation first.  Raises ``FiemapError`` on any ioctl error."""
    call = ioctl or fiemap_call
    if size <= 0:
        return 0
    exclusive, start = 0, 0
    for _ in range(_FIEMAP_MAX_CALLS):
        buffer = bytearray(_FIEMAP_HEADER.size + _FIEMAP_BATCH * _FIEMAP_EXTENT.size)
        _FIEMAP_HEADER.pack_into(buffer, 0, start, _FIEMAP_MAX_OFFSET - start, FIEMAP_FLAG_SYNC, 0, _FIEMAP_BATCH, 0)
        try:
            call(descriptor, buffer)
            mapped = _FIEMAP_HEADER.unpack_from(buffer, 0)[3]
            if mapped > _FIEMAP_BATCH:
                raise FiemapError("the filesystem returned more extents than were asked for")
            last = False
            end = start
            for index in range(mapped):
                logical, _physical, length, _r1, _r2, flags, _r3, _r4, _r5 = _FIEMAP_EXTENT.unpack_from(buffer, _FIEMAP_HEADER.size + index * _FIEMAP_EXTENT.size)
                if not flags & FIEMAP_EXTENT_SHARED:
                    exclusive += length
                end = max(end, logical + length)
                last = last or bool(flags & FIEMAP_EXTENT_LAST)
        except (OSError, struct.error, ValueError) as exc:
            raise FiemapError(f"FIEMAP failed ({exc})") from None
        if last or mapped == 0 or end <= start:
            return exclusive
        start = end
    raise FiemapError("the extent list does not end")


MEASURE_MAX_ENTRIES = 50_000
MEASURE_MAX_SECONDS = 5.0      # (the HARD bound of ``measure_workspace_bounded``: the caller never waits longer for the helper, plus the kill and a short reap)
MEASURE_CHILD_MARGIN_SECONDS = 0.5      # (the helper's own soft budget ends this much earlier, so a walk that is merely long still returns its partial numbers before the kill)
MEASURE_REAP_SECONDS = 0.2      # (how long the caller waits for a killed helper to be reaped before a reaper thread takes it over)
_RESULT_MAX_BYTES = 4096
MEASURE_BATCH_ENTRIES = 1024      # (names read from one directory before they are measured: the walk never holds a whole listing; each batch is sorted, so a directory this size or smaller is walked in name order)
MEASURE_CLOCK_STRIDE = 256      # (while names are read, the soft deadline is checked every this many names; while entries are measured, at every entry)
MEASURE_HELPER_MEMORY_HEADROOM_BYTES = 1 << 30      # (the helper's RLIMIT_AS: the address space it inherits at the fork plus this much; a runaway walk fails inside the helper, never in the worker's cgroup)
_INCOMPLETE_ANSWER = b"[null, null, true]"


class _BudgetSpent(Exception):
    """The walk used up its entry or time budget (internal; ``measure_workspace`` turns it into the incomplete marker)."""


def measure_workspace(root: Path, *, ioctl: FiemapIoctl | None = None, max_entries: int = MEASURE_MAX_ENTRIES, max_seconds: float = MEASURE_MAX_SECONDS,
                      clock: Callable[[], float] = time.monotonic, status: dict[str, Any] | None = None) -> tuple[int | None, int | None]:
    """``(logical_bytes, exclusive_bytes)`` of every regular file under ``root`` (a job's ``work/``), for the evidence fields.  The walk uses directory descriptors and ``O_NOFOLLOW`` and never follows a
    link; symlinks are skipped, every regular file (the ``.git`` pointer file included) is counted.  Logical is the sum of ``st_size``; exclusive is the FIEMAP sum of the extents that are not shared.
    A walk that fails gives ``(None, None)``; a FIEMAP error gives ``(logical, None)``.  This never raises: it is evidence, and evidence must not fail a job.
    The walk is bounded (``max_entries`` entries, ``max_seconds`` on ``clock``): past either it stops and returns ``(logical_so_far, None)`` and sets ``status["incomplete"] = True``."""
    try:
        top = os.open(root, _OPEN_DIRECTORY)
    except OSError:
        return None, None
    totals = {"logical": 0, "exclusive": 0, "fiemap_ok": True, "entries": 0, "max_entries": max_entries, "deadline": clock() + max_seconds, "clock": clock,
              "held": 0, "read": 0}
    try:
        _measure_directory(top, ioctl, totals)
    except _BudgetSpent:
        if status is not None:
            status["incomplete"] = True
        return totals["logical"], None
    except MemoryError:
        # (the helper's RLIMIT_AS, MEASURE_HELPER_MEMORY_HEADROOM_BYTES: a walk that outgrows it is partial evidence, not a failure of the job)
        if status is not None:
            status["incomplete"] = True
        return None, None
    except (OSError, FiemapError, RecursionError):
        # a failure in the walk itself is told apart from a FIEMAP failure: _measure_directory turns FIEMAP failures into fiemap_ok=False and keeps walking
        return None, None
    finally:
        os.close(top)
    return totals["logical"], (totals["exclusive"] if totals["fiemap_ok"] else None)


def _measure_directory(directory_fd: int, ioctl: FiemapIoctl | None, totals: dict[str, Any]) -> None:
    """Measure one directory, reading its listing INCREMENTALLY (PX-R3 S3): at most ``MEASURE_BATCH_ENTRIES`` names, and never more than the entry budget has room for, are held at a time;
    each batch is sorted and measured before the next is read.  A directory that fits one batch is read whole and closed before it is measured, in name order, as before.  A larger one is measured
    in name order within each batch; a complete walk's totals are sums, so the order does not change them, and a walk cut short is marked incomplete (its exclusive number is null)."""
    listing = os.scandir(directory_fd)
    try:
        while True:
            names, more = _read_batch(listing, totals)
            if not more:
                listing.close()
            for name in sorted(names):
                totals["held"] -= 1
                _measure_entry(directory_fd, name, ioctl, totals)
            if not more:
                return
    finally:
        listing.close()


def _read_batch(listing: Any, totals: dict[str, Any]) -> tuple[list[str], bool]:
    """The next names of ``listing`` and whether more may follow.  Room is what the entry budget can still measure (entries measured plus names held, against ``max_entries`` + 1, the one that
    overflows it) and at least one name, so every name read is either measured or ends the walk: a listing of any size gives up no more than the budget plus one name per open directory."""
    room = max(1, min(MEASURE_BATCH_ENTRIES, totals["max_entries"] + 1 - totals["entries"] - totals["held"]))
    names: list[str] = []
    for entry in listing:
        names.append(entry.name)
        totals["held"] += 1
        totals["read"] += 1
        if totals["read"] % MEASURE_CLOCK_STRIDE == 0 and totals["clock"]() > totals["deadline"]:
            raise _BudgetSpent
        if len(names) >= room:
            return names, True
    return names, False


def _measure_entry(directory_fd: int, name: str, ioctl: FiemapIoctl | None, totals: dict[str, Any]) -> None:
    totals["entries"] += 1
    if totals["entries"] > totals["max_entries"] or totals["clock"]() > totals["deadline"]:
        raise _BudgetSpent
    details = os.lstat(name, dir_fd=directory_fd)
    if stat.S_ISDIR(details.st_mode):
        child = os.open(name, _OPEN_DIRECTORY, dir_fd=directory_fd)
        try:
            _measure_directory(child, ioctl, totals)
        finally:
            os.close(child)
    elif stat.S_ISREG(details.st_mode):
        descriptor = os.open(name, _OPEN_FILE, dir_fd=directory_fd)
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode):
                return
            totals["logical"] += opened.st_size
            if totals["fiemap_ok"]:
                try:
                    totals["exclusive"] += exclusive_bytes_of(descriptor, opened.st_size, ioctl=ioctl)
                except FiemapError:
                    totals["fiemap_ok"] = False
        finally:
            os.close(descriptor)


def limit_helper_memory() -> int:
    """Cap this process's address space (RLIMIT_AS, soft and hard) at what it maps now plus ``MEASURE_HELPER_MEMORY_HEADROOM_BYTES``, never above a cap already set; returns the cap.  Called only in
    the forked helper.  Raises OSError or ValueError when the cap cannot be set (the helper then answers incomplete without walking)."""
    with open("/proc/self/statm", "rb") as handle:
        mapped = int(handle.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
    cap = mapped + MEASURE_HELPER_MEMORY_HEADROOM_BYTES
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    for current in (soft, hard):
        if current != resource.RLIM_INFINITY:
            cap = min(cap, current)
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
    return cap


def measure_workspace_bounded(root: Path, *, ioctl: FiemapIoctl | None = None, max_entries: int = MEASURE_MAX_ENTRIES, max_seconds: float = MEASURE_MAX_SECONDS,
                              status: dict[str, Any] | None = None) -> tuple[int | None, int | None]:
    """``measure_workspace`` in a KILLABLE HELPER PROCESS with a hard time bound (FC-PX-11 PX-R2 R-S3).  The per-entry checks of ``measure_workspace`` cannot interrupt one directory
    enumeration of a huge flat directory or one FIEMAP call a stalled filesystem holds, so the walk runs in a forked child and the caller waits at most ``max_seconds`` for its answer.  Past that the
    child is killed (SIGKILL) and reaped, the answer is ``(None, None)`` and ``status["incomplete"]`` is set: the job proceeds with ``workspace_evidence_incomplete: true``.

    The child gets the parent's memory (``ioctl``, a test's blocking FIEMAP included, works unchanged), closes every inherited descriptor except its result pipe, caps its own address space (``limit_helper_memory``: RLIMIT_AS, PX-R3 S3; a walk that outgrows it answers incomplete), walks with a soft budget
    ``MEASURE_CHILD_MARGIN_SECONDS`` shorter than the hard one, writes one small JSON answer and leaves with ``os._exit`` (no atexit, no flushing of the parent's buffers).  A child stuck in an
    uninterruptible kernel wait cannot be killed by anyone until that wait ends; the caller then waits only ``MEASURE_REAP_SECONDS`` and hands the reaping to a daemon thread, so it never waits past
    the bound and no zombie is left once the child does end.  ``status["helper_pid"]`` names the child (tests).  This never raises."""
    deadline = time.monotonic() + max_seconds
    soft = max_seconds - MEASURE_CHILD_MARGIN_SECONDS if max_seconds > 2 * MEASURE_CHILD_MARGIN_SECONDS else max_seconds / 2
    try:
        reading, writing = os.pipe()
    except OSError:
        return None, None
    try:
        pid = os.fork()
    except OSError:
        os.close(reading)
        os.close(writing)
        return None, None
    if pid == 0:      # the helper: nothing here may return into the parent's code
        code = 1
        try:
            os.close(reading)
            os.closerange(3, writing)
            os.closerange(writing + 1, max(writing + 2, os.sysconf("SC_OPEN_MAX")))
            try:
                limit_helper_memory()
            except (OSError, ValueError):
                os.write(writing, _INCOMPLETE_ANSWER)      # (no memory cap, no walk: an uncapped walk could grow in the worker's cgroup)
                os._exit(0)
            found: dict[str, Any] = {}
            logical, exclusive = measure_workspace(root, ioctl=ioctl, max_entries=max_entries, max_seconds=soft, status=found)
            os.write(writing, json.dumps([logical, exclusive, bool(found.get("incomplete"))]).encode("ascii"))
            code = 0
        except MemoryError:
            try:
                os.write(writing, _INCOMPLETE_ANSWER)      # (the memory cap was hit outside the walk: still partial evidence)
                code = 0
            except BaseException:  # noqa: BLE001
                pass
        except BaseException:  # noqa: BLE001 - the helper's failure is the parent's (None, None)
            pass
        finally:
            os._exit(code)
    os.close(writing)
    if status is not None:
        status["helper_pid"] = pid
    answer, finished = b"", False
    poller = select.poll()      # (poll, not select: the pipe's descriptor may be above FD_SETSIZE in a busy worker)
    poller.register(reading, select.POLLIN)
    try:
        while len(answer) <= _RESULT_MAX_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if not poller.poll(max(1, int(remaining * 1000))):
                break
            chunk = os.read(reading, _RESULT_MAX_BYTES + 1)
            if not chunk:
                finished = True
                break
            answer += chunk
    except OSError:
        pass
    finally:
        os.close(reading)
    if not finished:
        _kill_and_reap(pid)
        if status is not None:
            status["incomplete"] = True
            status["helper_killed"] = True
        return None, None
    _reap(pid, wait=True)
    try:
        logical, exclusive, incomplete = json.loads(answer.decode("ascii"))
    except (ValueError, UnicodeDecodeError, TypeError):
        return None, None
    if incomplete and status is not None:
        status["incomplete"] = True
    return (logical if isinstance(logical, int) else None), (exclusive if isinstance(exclusive, int) else None)


def _reap(pid: int, *, wait: bool) -> bool:
    """True once ``pid`` is reaped (or was reaped by someone else)."""
    try:
        done, _status = os.waitpid(pid, 0 if wait else os.WNOHANG)
    except ChildProcessError:
        return True
    except OSError:
        return False
    return done == pid


def _kill_and_reap(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    end = time.monotonic() + MEASURE_REAP_SECONDS
    while True:
        if _reap(pid, wait=False):
            return
        if time.monotonic() >= end:
            break
        time.sleep(0.005)
    threading.Thread(target=_reap, args=(pid,), kwargs={"wait": True}, name=f"fiemap-reaper-{pid}", daemon=True).start()      # (a child in an uninterruptible wait dies when the wait ends)
