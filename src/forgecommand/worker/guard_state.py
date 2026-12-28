"""FC-PX-11 PX11-R6 (ECO-D-143 S1): the space guard's recovery state on disk, and the signal-bound qualification of this worker's allocation.

THE RECORD.  One PREALLOCATED file of fixed size (``FILE_BYTES``: a header block and two record slots), written in place with ``pwrite`` and ``fdatasync``: no write after its creation
allocates space, so a full filesystem cannot refuse it (on a copy-on-write filesystem it still can: that failure is handled like every other one, below).  Every record carries a magic,
a GENERATION and a SHA-256 over the magic, the generation, the length and the body, so a torn or short write is always detected.  A write of generation G:

1. writes the header ``{"pending": G, "fault": F}`` and syncs it: the durable statement that generation G is being written;
2. writes the record of generation G into slot ``G % 2`` (the other slot still holds G-1, intact) and syncs it.

Reading takes the newest valid slot and then checks the header: a header whose ``pending`` is newer than that slot (an interrupted or failed write), a torn header, a header naming a
write fault, a slot newer than the header, or a file of the wrong size: each is a ``StateError``, and the guard FAILS CLOSED (no admission, no deletion).  So an older record is never taken
as current: either the newest generation is complete, or the header says a newer one was attempted.

A write or sync that fails (``ENOSPC``, ``EIO``, a short write, a writer that does not answer) makes the store FAULTED for good: the fault is written into the header (best effort),
so a restart fails closed too, and in this process nothing more is written.  Only the audited ``space-guard-reset`` command (``worker/space_guard_reset.py``) clears a fault.  If the
storage accepts no byte at all, the last complete record stays on disk: a stop taken meanwhile is not in it (ECO-D-145: the stop happens anyway), so a restart never trusts that
record alone: a job folder it does not name, a ledger row of a guard stop it does not name, or a live job group fails closed (``SpaceGuard._identity_check``).

THE KILLABLE WRITER (PX-R7, ECO-D-145).  In production every write runs in a HELPER PROCESS (Run as ``python -P -m forgecommand.worker.guard_state --helper``, started once and kept): the
guard hands it the header and slot bytes and waits at most ``WRITE_DEADLINE_SECONDS`` (1.0 s, counted inside the 10.5 s stop bound) for its answer.  A thread or a direct ``fdatasync``
is not bounded against stalled storage; a process is, because it can be killed and the guard need not wait for it.  A helper that answers an error, or does not answer in time, FAULTS
the store; a helper that did not answer is sent SIGKILL and, until it is CONFIRMED GONE (reaped), the store is BLOCKED: no other write and no folder move or delete (``blocked()``).
Only once it is reaped is the fault written into the header, again through a bounded helper.  The ``pwrite``/``sync`` seams keep the in-process writer (tests only).

A MISSING record is a first start only while the jobs folder holds no job folder; otherwise it fails closed (the file was removed: removing it never recovers, ECO-D-143 S3).
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import select
import signal
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

STATE_NAME = "space-guard-state.bin"
LEGACY_STATE_NAME = "space-guard-state.json"      # (P4's atomic-rename JSON file: imported once when the preallocated record does not exist yet)
STATE_VERSION = 2
HEADER_BYTES = 4096
SLOT_BYTES = 128 * 1024
FILE_BYTES = HEADER_BYTES + 2 * SLOT_BYTES
_MAGIC_HEADER = b"FCSGHDR2"
_MAGIC_SLOT = b"FCSGREC2"
_PREFIX = struct.Struct(">8sQI")      # (magic, generation, body length)
_DIGEST = 32
_JOB_ID = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}")
MAX_ENTRIES = 256      # (degraded, kept and releasing jobs a record can hold: far beyond any concurrency; past it the write fails, fail closed)
MAX_PIDS = 64
WRITE_DEADLINE_SECONDS = 1.0      # (ECO-D-145: the stop-intent write, inside the 10.5 s bound)
HELPER_START_SECONDS = 10.0       # (the helper is started before it is needed, outside any stop)
_FRAME = struct.Struct(">QQQ")      # (header length, slot offset, slot length)


class StateError(Exception):
    """The record exists but is torn, stale, faulted, missing while job folders exist, or not this shape: FAIL CLOSED."""


class StateWriteFailed(OSError):
    """A write or sync of the record failed: the store is faulted (admission closed, across a restart too)."""


def valid_job_id(job_id: Any) -> bool:
    return isinstance(job_id, str) and bool(_JOB_ID.fullmatch(job_id))


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _pids(value: Any) -> bool:
    return isinstance(value, dict) and len(value) <= MAX_PIDS and all(isinstance(pid, str) and pid.isdigit() and isinstance(start, str) for pid, start in value.items())


def _identity(value: Any) -> bool:
    return isinstance(value, list) and len(value) == 2 and all(isinstance(item, int) and not isinstance(item, bool) for item in value)


KEPT_PHASES = ("stopping", "stopped", "retained")      # (PX-R8 S5: ``retained``: a folder the audited reset could not explain; never pressure-released, only by an audited per-folder release)
_RETENTION_ID = re.compile(r"[0-9a-f]{32}")
RELEASE_OUTCOMES_KEPT = 1024      # (PX-R9 S2: the durable outcomes of release-retained-folder commands, newest last; fewer only when the record's slot would not hold them)
OUTCOME_SLOT_MARGIN = 1024      # (bytes left free in a slot when the outcomes are fitted: the encoding's prefix and digest, and slack)


def valid_retention_id(value: Any) -> bool:
    """PX-R9 S5: a ``retention_id`` is 32 lowercase hex characters."""
    return isinstance(value, str) and bool(_RETENTION_ID.fullmatch(value))


def new_retention_id() -> str:
    """PX-R9 S5: a fresh ``retention_id`` (``os.urandom(16)``, lowercase hex)."""
    return os.urandom(16).hex()


def retained_identity(jobs_dir: Path, job_id: str) -> list[int] | None:
    """PX-R9 S5: ``[st_dev, st_ino]`` of ``<jobs>/<job_id>`` by ``lstat``, only when it is a directory and not a link (None otherwise or when it is gone)."""
    try:
        info = os.lstat(Path(jobs_dir) / job_id)
    except OSError:
        return None
    return [info.st_dev, info.st_ino] if stat.S_ISDIR(info.st_mode) else None


def assign_retention_ids(body: dict[str, Any], jobs_dir: Path) -> list[str]:
    """PX-R9 S5: every RETAINED entry without a ``retention_id`` (a PX-R8 record) gets one now, with the folder's identity as it is now (changed in place).  The job ids changed:
    the caller persists the body before any of them is reported."""
    changed = []
    for job_id, entry in sorted(body.get("kept", {}).items()):
        if entry.get("phase") == "retained" and not valid_retention_id(entry.get("retention_id")):
            entry["retention_id"] = new_retention_id()
            entry["folder"] = retained_identity(jobs_dir, job_id)
            changed.append(job_id)
    return changed


def fit_outcomes(body: dict[str, Any], outcomes: list[dict[str, Any]]) -> dict[str, Any]:
    """PX-R9 S2: ``body`` with ``release_outcomes``: the newest ``RELEASE_OUTCOMES_KEPT``, and fewer (the oldest dropped first) when the record would not fit its slot."""
    kept = list(outcomes)[-RELEASE_OUTCOMES_KEPT:]
    room = SLOT_BYTES - OUTCOME_SLOT_MARGIN - len(json.dumps(dict(body, release_outcomes=[]), sort_keys=True).encode())
    sizes = [len(json.dumps(item, sort_keys=True).encode()) + 2 for item in kept]
    while kept and sum(sizes) > room:
        kept.pop(0)
        sizes.pop(0)
    return dict(body, release_outcomes=kept)


def _outcome_ok(item: Any) -> bool:
    """One stored outcome, compact so 1024 fit the slot: ``c`` command, ``id`` command_id, ``o`` outcome, ``j`` job_id, ``t`` released_at (released only), ``d`` detail (left
    out when it is the standard words of a release)."""
    return (isinstance(item, dict) and isinstance(item.get("c"), str) and isinstance(item.get("id"), int) and not isinstance(item.get("id"), bool)
            and item.get("o") in ("released", "refused", "failed") and isinstance(item.get("d", ""), str) and isinstance(item.get("j"), str)
            and (item.get("t") is None or (isinstance(item.get("t"), int) and not isinstance(item.get("t"), bool))))


def empty_body() -> dict[str, Any]:
    return {"version": STATE_VERSION, "boot_id": None, "pressure_since": None, "degraded": {}, "kept": {}, "releasing": {}, "released": [], "released_ids": []}


def validate_body(body: Any, *, legacy: bool = False) -> dict[str, Any]:
    """The record's body, exactly this shape (version 2; ``legacy``: P4's version 1, which has no ``releasing``), else ``StateError``."""
    if not isinstance(body, dict) or body.get("version") != (1 if legacy else STATE_VERSION):
        raise StateError("not version 1" if legacy else f"not version {STATE_VERSION}")
    if not (body.get("boot_id") is None or isinstance(body.get("boot_id"), str)) or not (body.get("pressure_since") is None or _number(body.get("pressure_since"))):
        raise StateError("bad boot_id or pressure_since")
    degraded, kept, released, ids = body.get("degraded"), body.get("kept"), body.get("released"), body.get("released_ids")
    releasing = {} if legacy else body.get("releasing")
    if not all(isinstance(item, dict) for item in (degraded, kept, releasing)) or not isinstance(released, list) or not isinstance(ids, list):
        raise StateError("missing degraded, kept, releasing, released or released_ids")
    if max(len(degraded), len(kept), len(releasing)) > MAX_ENTRIES:
        raise StateError("too many entries")
    for job_id, survivors in degraded.items():
        if not valid_job_id(job_id) or not _pids(survivors):
            raise StateError("a bad degraded entry")
    for job_id, entry in kept.items():
        if not valid_job_id(job_id) or not isinstance(entry, dict) or not _number(entry.get("stopped_at")):
            raise StateError("a bad kept entry")
        if not legacy and (entry.get("phase") not in KEPT_PHASES or not _pids(entry.get("roots", {}))):
            raise StateError("a bad kept entry")
        if entry.get("phase") == "retained" and (not isinstance(entry.get("retained_at"), int) or isinstance(entry.get("retained_at"), bool)
                                                 or not isinstance(entry.get("reason", ""), str)):
            raise StateError("a bad retained entry")
        if not isinstance(entry.get("proof", ""), str) or not isinstance(entry.get("reported", False), bool):
            raise StateError("a bad kept entry")
        if ("retention_id" in entry and not valid_retention_id(entry["retention_id"])) or (entry.get("folder") is not None and not _identity(entry.get("folder"))):
            raise StateError("a bad retained entry")      # (PX-R9 S5: both optional: a PX-R8 record has neither and gets them at its first load)
    for job_id, entry in releasing.items():
        if not valid_job_id(job_id) or not isinstance(entry, dict) or not _identity(entry.get("folder")) or not _identity(entry.get("jobs")):
            raise StateError("a bad releasing entry")
        if not isinstance(entry.get("by", ""), str):
            raise StateError("a bad releasing entry")
        if ("retention_id" in entry and not valid_retention_id(entry["retention_id"])) or ("quarantine" in entry and not valid_job_id(entry["quarantine"])) \
                or not isinstance(entry.get("reason", ""), str) or not all(isinstance(entry.get(name, 0), int) and not isinstance(entry.get(name), bool)
                                                                        for name in ("command_id", "retained_at")) or not isinstance(entry.get("moved", False), bool):
            raise StateError("a bad releasing entry")      # (PX-R9 S2: the audited release's identity, its quarantine name and what its audit line needs at a restart)
    if not isinstance(body.get("release_outcomes", []), list) or not all(_outcome_ok(item) for item in body.get("release_outcomes", [])):
        raise StateError("a bad release outcome")
    if not all(isinstance(item, dict) and valid_job_id(item.get("job_id")) and isinstance(item.get("released_at"), int) for item in released) or not all(valid_job_id(item) for item in ids):
        raise StateError("a bad released entry")
    if legacy:
        body = dict(body, version=STATE_VERSION, releasing={}, kept={job_id: {"stopped_at": entry["stopped_at"], "phase": "stopped", "roots": {}} for job_id, entry in kept.items()})
    return body


def _encode(magic: bytes, generation: int, payload: bytes, capacity: int) -> bytes:
    prefix = _PREFIX.pack(magic, generation, len(payload))
    record = prefix + hashlib.sha256(prefix + payload).digest() + payload
    if len(record) > capacity:
        raise StateWriteFailed(errno.EFBIG, "the recovery record is larger than its slot")
    return record + b"\0" * (capacity - len(record))


def _decode(magic: bytes, raw: bytes) -> tuple[str, int, bytes]:
    """("empty" | "torn" | "ok", generation, payload)."""
    if not raw.strip(b"\0"):
        return "empty", 0, b""
    if len(raw) < _PREFIX.size + _DIGEST:
        return "torn", 0, b""
    found, generation, length = _PREFIX.unpack_from(raw)
    end = _PREFIX.size + _DIGEST + length
    if found != magic or end > len(raw):
        return "torn", 0, b""
    payload = raw[_PREFIX.size + _DIGEST:end]
    if hashlib.sha256(raw[:_PREFIX.size] + payload).digest() != raw[_PREFIX.size:_PREFIX.size + _DIGEST]:
        return "torn", 0, b""
    return "ok", generation, payload


def job_folders(jobs_dir: Path) -> list[str]:
    try:
        return sorted(entry.name for entry in os.scandir(jobs_dir) if valid_job_id(entry.name) and entry.is_dir(follow_symlinks=False))
    except FileNotFoundError:
        return []


class StateStore:
    """The preallocated dual-slot record (see the module).  ``pwrite``/``sync`` are seams for in-process fault injection; ``helper_fault`` (``stall``, ``eio``, ``enospc``) is the
    helper's own; ``kill`` is the seam that ends a helper that did not answer."""

    def __init__(self, path: Path, *, pwrite: Callable[[int, bytes, int], int] = os.pwrite, sync: Callable[[int], None] = os.fdatasync, helper: bool | None = None,
                 helper_fault: str | None = None, deadline: float = WRITE_DEADLINE_SECONDS, kill: Callable[[int, int], None] = os.kill) -> None:
        self.path = Path(path)
        self.pwrite = pwrite
        self.sync = sync
        self._helper_choice = helper
        self.helper_fault = helper_fault
        self.deadline = deadline
        self.kill = kill
        self.generation = 0
        self.fault: str | None = None
        self._fd: int | None = None
        self._helper: subprocess.Popen | None = None
        self._stalled: subprocess.Popen | None = None      # (a helper sent SIGKILL and not yet reaped: the store is BLOCKED)
        self._fault_recorded = False

    # ---- reading
    def read(self, jobs_dir: Path | None = None) -> dict[str, Any] | None:
        """The current body: None for a first start (no record, no legacy file and no job folder); ``StateError`` for every other doubt."""
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return self._missing(jobs_dir)
        except OSError as exc:
            raise StateError(f"unreadable ({type(exc).__name__})") from exc
        try:
            size = os.fstat(fd).st_size
            if size != FILE_BYTES:
                raise StateError(f"the wrong size ({size} bytes, not {FILE_BYTES})")
            raw = os.pread(fd, FILE_BYTES, 0)
        except OSError as exc:
            raise StateError(f"unreadable ({type(exc).__name__})") from exc
        finally:
            os.close(fd)
        if len(raw) != FILE_BYTES:
            raise StateError("a short read")
        kind, header_gen, header_payload = _decode(_MAGIC_HEADER, raw[:HEADER_BYTES])
        if kind != "ok":
            raise StateError("its header is torn")
        try:
            header = json.loads(header_payload)
        except ValueError as exc:
            raise StateError("its header is not JSON") from exc
        if not isinstance(header, dict) or header.get("pending") != header_gen:
            raise StateError("its header is not this shape")
        slots = [_decode(_MAGIC_SLOT, raw[HEADER_BYTES + index * SLOT_BYTES:HEADER_BYTES + (index + 1) * SLOT_BYTES]) for index in range(2)]
        valid = [(generation, payload) for kind, generation, payload in slots if kind == "ok"]
        if not valid:
            raise StateError("no complete record")
        generation, payload = max(valid)
        if isinstance(header.get("fault"), str):
            raise StateError(f"a write failed earlier ({header['fault'][:80]}); only the audited space-guard-reset clears it")
        if header_gen > generation:
            raise StateError(f"the write of generation {header_gen} did not complete (the newest complete record, {generation}, may be stale)")
        if header_gen < generation:
            raise StateError(f"a record ({generation}) newer than its header ({header_gen})")
        try:
            body = validate_body(json.loads(payload))
        except ValueError as exc:
            raise StateError("its record is not JSON") from exc
        self.generation = generation
        return body

    def _missing(self, jobs_dir: Path | None) -> dict[str, Any] | None:
        legacy = self.path.with_name(LEGACY_STATE_NAME)
        try:
            text = legacy.read_text(encoding="utf-8")
        except FileNotFoundError:
            text = None
        except (OSError, UnicodeDecodeError) as exc:
            raise StateError(f"the earlier recovery state ({LEGACY_STATE_NAME}) is unreadable ({type(exc).__name__})") from exc
        if text is not None:
            try:
                return validate_body(json.loads(text), legacy=True)
            except ValueError as exc:
                raise StateError(f"the earlier recovery state ({LEGACY_STATE_NAME}) is not JSON") from exc
        folders = job_folders(jobs_dir) if jobs_dir is not None else []
        if folders:
            raise StateError(f"missing while {len(folders)} job folder(s) exist (removing it never recovers; run `forgecommand-worker space-guard-reset`)")
        return None

    # ---- writing
    def prepare(self, jobs_dir: Path, *, boot: str | None) -> bool:
        """A FIRST START only (no record, no earlier JSON record, no job folder): create the empty record now, so a job folder made later never looks like a removed record."""
        if os.path.lexists(self.path) or os.path.lexists(self.path.with_name(LEGACY_STATE_NAME)) or job_folders(jobs_dir):
            return False
        if not self.path.parent.is_dir():
            return False
        self.create(dict(empty_body(), boot_id=boot))
        return True

    def create(self, body: dict[str, Any]) -> None:
        """A new preallocated record holding ``body`` as generation 1 (temp file, allocate, write, sync, rename, sync the folder).  Used at a first start and by the audited reset."""
        temp = self.path.with_name(self.path.name + ".new")
        try:
            os.unlink(temp)      # (a creation a crash interrupted never became the record)
        except FileNotFoundError:
            pass
        fd = os.open(temp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.posix_fallocate(fd, 0, FILE_BYTES)
            self._write_all(fd, _encode(_MAGIC_HEADER, 1, json.dumps({"pending": 1, "fault": None}).encode(), HEADER_BYTES), 0)
            self._write_all(fd, _encode(_MAGIC_SLOT, 1, json.dumps(body, sort_keys=True).encode(), SLOT_BYTES), HEADER_BYTES + SLOT_BYTES)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, self.path)
        directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        self.close()
        self.generation = 1
        self.fault = None

    def _write_all(self, fd: int, data: bytes, offset: int) -> None:
        written = self.pwrite(fd, data, offset)
        if written != len(data):
            raise StateWriteFailed(errno.EIO, f"a short write ({written} of {len(data)} bytes)")

    def _open(self) -> int:
        if self._fd is None:
            fd = os.open(self.path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            if os.fstat(fd).st_size != FILE_BYTES:
                os.close(fd)
                raise StateWriteFailed(errno.EIO, "the record is not its preallocated size")
            self._fd = fd
        return self._fd

    def write(self, body: dict[str, Any]) -> None:
        """Generation+1 (header first, then the slot, each synced).  Any failure FAULTS the store (``StateWriteFailed``); a faulted store writes nothing more (the fault goes into
        the header once, best effort; with the helper only after a stalled one is reaped)."""
        if self.fault is not None:
            self._record_fault()
            raise StateWriteFailed(errno.EIO, f"the recovery state is faulted ({self.fault}); nothing more is written until the audited space-guard-reset")
        generation = self.generation + 1
        try:
            record = _encode(_MAGIC_SLOT, generation, json.dumps(body, sort_keys=True).encode(), SLOT_BYTES)
            header = _encode(_MAGIC_HEADER, generation, json.dumps({"pending": generation, "fault": None}).encode(), HEADER_BYTES)
            offset = HEADER_BYTES + (generation % 2) * SLOT_BYTES
            if self.use_helper:
                self._helper_write(header, offset, record)
            else:
                fd = self._open()
                self._write_all(fd, header, 0)
                self.sync(fd)
                self._write_all(fd, record, offset)
                self.sync(fd)
        except OSError as exc:
            reason = f"{type(exc).__name__}: {errno.errorcode.get(exc.errno or 0, exc.strerror or 'error')}"[:80]
            if isinstance(exc, HelperStalled):
                reason = "the writer did not answer within the deadline"
            self.fault = reason
            self.generation = generation      # (the header may already say so; never write that generation number again)
            self._record_fault()
            raise StateWriteFailed(exc.errno or errno.EIO, f"the recovery state could not be recorded ({reason})") from exc
        self.generation = generation

    def _record_fault(self) -> None:
        """The fault into the header, once and best effort, never while a stalled helper may still write (bounded too: through a helper)."""
        if self._fault_recorded or self.fault is None or self.blocked():
            return
        self._fault_recorded = True
        header = _encode(_MAGIC_HEADER, self.generation, json.dumps({"pending": self.generation, "fault": self.fault}).encode(), HEADER_BYTES)
        try:
            if self.use_helper:
                if self._helper is None:
                    self.start_helper(injected=False)
                self._helper_write(header, 0, b"")
            else:
                fd = self._open()
                self._write_all(fd, header, 0)
                self.sync(fd)
        except OSError:
            pass

    # ---- the killable writer
    @property
    def use_helper(self) -> bool:
        """The helper process unless the in-process seams were replaced (tests) or ``helper`` said otherwise."""
        return (self.pwrite is os.pwrite and self.sync is os.fdatasync) if self._helper_choice is None else self._helper_choice

    def blocked(self) -> bool:
        """True while a helper that did not answer is not yet CONFIRMED GONE (reaped): no state write and no folder move or delete meanwhile."""
        if self._stalled is None:
            return False
        if self._stalled.poll() is None:
            try:
                self.kill(self._stalled.pid, signal.SIGKILL)
            except OSError:
                pass
            return self._stalled.poll() is None
        self._stalled = None      # (CONFIRMED GONE: now the fault can be written into the header, through a new bounded helper)
        self._record_fault()
        return self._stalled is not None

    def start_helper(self, *, injected: bool = True) -> None:
        """Start the writer before it is needed (its start is not inside any stop's deadline).  ``injected`` False: without the test's injected fault (the fault record itself)."""
        if not self.use_helper or self._helper is not None:
            return
        fault = self.helper_fault if injected else None
        command = [sys.executable, "-P", "-m", "forgecommand.worker.guard_state", "--helper", str(self.path), *(["--fault", fault] if fault else [])]
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
                                   env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(Path(__file__).resolve().parents[2]), "PYTHONDONTWRITEBYTECODE": "1"})
        if self._answer(process, time.monotonic() + HELPER_START_SECONDS) != b"R":
            self._end(process)
            raise StateWriteFailed(errno.EIO, "the recovery state's writer could not start")
        assert process.stdin is not None
        os.set_blocking(process.stdin.fileno(), False)
        self._helper = process

    def helper_pid(self) -> int | None:
        return None if self._helper is None else self._helper.pid

    @staticmethod
    def _answer(process: subprocess.Popen, deadline: float) -> bytes | None:
        assert process.stdout is not None
        descriptor = process.stdout.fileno()
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            ready, _, _ = select.select([descriptor], [], [], left)
            if ready:
                data = os.read(descriptor, 5)
                return data or b"X"

    def _end(self, process: subprocess.Popen) -> None:
        try:
            self.kill(process.pid, signal.SIGKILL)
        except OSError:
            pass
        if process.poll() is None:
            self._stalled = process      # (BLOCKED until it is reaped: ``blocked()`` looks again)
        for stream in (process.stdin, process.stdout):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass

    def _helper_write(self, header: bytes, offset: int, record: bytes) -> None:
        deadline = time.monotonic() + self.deadline
        if self._helper is None:
            self.start_helper()
        process = self._helper
        assert process is not None and process.stdin is not None
        data = memoryview(_FRAME.pack(len(header), offset, len(record)) + header + record)
        try:
            while data:      # (non-blocking, under the same deadline: a helper that stopped reading cannot hold the guard either)
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([], [process.stdin.fileno()], [], left)[1]:
                    self._helper = None
                    self._end(process)
                    raise HelperStalled(errno.ETIMEDOUT, "the recovery state's writer did not take the record within the deadline")
                try:
                    data = data[os.write(process.stdin.fileno(), data):]
                except BlockingIOError:
                    continue
        except HelperStalled:
            raise
        except OSError as exc:
            self._helper = None
            self._end(process)
            raise StateWriteFailed(errno.EIO, "the recovery state's writer is gone") from exc
        answer = self._answer(process, deadline)
        if answer is None or answer == b"X":
            self._helper = None
            self._end(process)
            raise HelperStalled(errno.ETIMEDOUT, "the recovery state's writer did not answer within the deadline" if answer is None else "the writer ended")
        if answer[:1] != b"K":
            code = int.from_bytes(answer[1:5].ljust(4, b"\0"), "big") or errno.EIO
            raise StateWriteFailed(code, os.strerror(code))

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if self._helper is not None:
            process, self._helper = self._helper, None
            try:
                if process.stdin is not None:
                    process.stdin.close()
                process.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                self._end(process)
            if process.stdout is not None:
                process.stdout.close()


class HelperStalled(StateWriteFailed):
    """The writer did not answer within its deadline (it is sent SIGKILL; the store is BLOCKED until it is reaped)."""


def _read_exact(descriptor: int, count: int) -> bytes | None:
    data = b""
    while len(data) < count:
        chunk = os.read(descriptor, count - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def helper_main(path: str, fault: str | None) -> int:
    """The writer process: open the record, answer ``R``; then for each frame write the header and sync, write the slot (when any) and sync, answer ``K`` or ``E`` + errno."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return 1
    os.write(1, b"R")
    name, _, first = (fault or "").partition("@")
    from_frame = int(first or 1)
    frames = 0
    while True:
        frame = _read_exact(0, _FRAME.size)
        if frame is None:
            return 0
        header_length, offset, record_length = _FRAME.unpack(frame)
        header = _read_exact(0, header_length)
        record = _read_exact(0, record_length) if record_length else b""
        if header is None or record is None:
            return 0
        frames += 1
        injected = name if name and frames >= from_frame else None      # (tests: ``stall``, ``eio``, ``enospc``, from frame ``@N`` on)
        try:
            if injected == "stall":
                os.kill(os.getpid(), signal.SIGSTOP)      # (a writer stuck in its sync: it never answers)
            if injected in ("eio", "enospc"):
                raise OSError(errno.EIO if injected == "eio" else errno.ENOSPC, "injected")
            for data, place in ((header, 0), (record, offset)):
                if data:
                    if os.pwrite(fd, data, place) != len(data):
                        raise OSError(errno.EIO, "a short write")
                    os.fdatasync(fd)
        except OSError as exc:
            os.write(1, b"E" + (exc.errno or errno.EIO).to_bytes(4, "big"))
            continue
        os.write(1, b"K")


# ---- the signal bound's qualification (ECO-D-143: 2 effective vCPUs and 4 GiB, read from the cgroup/container limits, not the host totals)
MIN_CPUS = 2.0
MIN_MEMORY_BYTES = 4 << 30
CGROUP_ROOT = Path("/sys/fs/cgroup")


def _cgroup_dirs(proc_cgroup: Path, root: Path) -> list[Path]:
    """This process's cgroup v2 folder and its ancestors up to the root (innermost first); [] when there is no cgroup v2 entry."""
    for line in proc_cgroup.read_text(encoding="ascii").splitlines():
        if line.startswith("0::"):
            relative = line[3:].strip().lstrip("/")
            chain = [root / relative] if relative else [root]
            while chain[-1] != root:
                chain.append(chain[-1].parent)
            return chain
    return []


def _cpuset_count(text: str) -> int:
    count = 0
    for part in text.strip().split(","):
        if not part:
            continue
        low, _, high = part.partition("-")
        count += (int(high) - int(low) + 1) if high else 1
    return count


# The values of ``signal_bound.reason`` this worker sends (the union the controller's ``signalBound`` schema takes; null exactly when qualified).  ``no_job_cgroup`` (PX-R8
# RULING 1, ECO-D-146) is the space guard's: the worker's unit is not delegated, so it runs without per-job cgroups (the ``job-groups.unqualified`` marker).
# ``no_cgroup_namespace`` (PX-R8 S1) is the same fallback for a different cause and fix: the agent's sandbox cannot take a cgroup namespace rooted at its job group (or a pod-only
# agent runs without the sandbox), so an agent could leave its group; running the setup again does not help there.
SIGNAL_BOUND_REASONS = (None, "cpu_below_minimum", "memory_below_minimum", "limits_unknown", "no_job_cgroup", "no_cgroup_namespace")


def signal_bound(*, proc_cgroup: Path = Path("/proc/self/cgroup"), root: Path = CGROUP_ROOT, affinity: Callable[[], int] | None = None,
                 meminfo: Path = Path("/proc/meminfo")) -> dict[str, Any]:
    """The ``signal_bound`` field: effective vCPUs (the tightest of every ancestor's ``cpu.max``, the effective ``cpuset``, this process's affinity) and memory (the tightest
    ``memory.max``, at most the machine's own memory).  Any limit that cannot be read is ``limits_unknown``: unqualified."""
    try:
        chain = _cgroup_dirs(proc_cgroup, root)
        if not chain or not (root / "cgroup.controllers").exists() or not chain[0].is_dir():
            raise OSError("no cgroup v2")      # (a cgroup v1 or unmounted hierarchy: the limits are unknown)
        cpus = float(affinity() if affinity is not None else len(os.sched_getaffinity(0)))
        memory = None
        for folder in chain:
            quota = folder / "cpu.max"
            if quota.exists():
                limit, period = quota.read_text(encoding="ascii").split()[:2]
                if limit != "max":
                    cpus = min(cpus, int(limit) / int(period))
            cpuset = folder / "cpuset.cpus.effective"
            if cpuset.exists() and cpuset.read_text(encoding="ascii").strip():
                cpus = min(cpus, float(_cpuset_count(cpuset.read_text(encoding="ascii"))))
            ceiling = folder / "memory.max"
            if ceiling.exists():
                value = ceiling.read_text(encoding="ascii").strip()
                if value != "max":
                    memory = int(value) if memory is None else min(memory, int(value))
        total = None
        for line in meminfo.read_text(encoding="ascii").splitlines():
            if line.startswith("MemTotal:"):
                total = int(line.split()[1]) * 1024
        if total is None:
            raise OSError("no MemTotal")
        memory = total if memory is None else min(memory, total)
    except (OSError, ValueError, IndexError, ZeroDivisionError):
        return {"qualified": False, "reason": "limits_unknown", "cpus": None, "memory_bytes": None}
    cpus = round(cpus, 3)
    reason = "cpu_below_minimum" if cpus < MIN_CPUS else ("memory_below_minimum" if memory < MIN_MEMORY_BYTES else None)
    return {"qualified": reason is None, "reason": reason, "cpus": cpus, "memory_bytes": memory}


if __name__ == "__main__":
    if sys.argv[1:2] == ["--helper"]:
        sys.exit(helper_main(sys.argv[2], sys.argv[4] if sys.argv[3:4] == ["--fault"] else None))
    sys.exit(2)
