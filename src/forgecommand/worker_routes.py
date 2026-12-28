"""The worker protocol's routes, without any transport (Stage 18a, extracted for Stage 18c, D-046).

A machine reaches the controller over mutual TLS (``worker_listener``) or, for an SSH machine, over the standard streams of an SSH session (``ssh_sessions`` with ``worker.stdio``).  The
paths, the JSON bodies, the limits and the stream checks are the same either way, and they live here: this module decides *what* a request means (which route it is, what an
authenticated machine may do with it, what a long wait does, how an upload is received and checked); the transports only carry bytes.

What stays in a transport: how the machine was authenticated, the connection limits that depend on the transport, and the way bytes move.  Nothing here takes the controller's execution
lock: handlers write evidence rows in short transactions, exactly as ``WorkerService`` documents.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import queue
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

from .access_fence import ACCESS_REMOVED_CODE, CHUNK_BYTES, CHUNK_DEADLINE_SECONDS, AccessRemoved, ChunkDeadline
from .database import is_lock_timeout, lock_wait_until
from .enrollment import MachineRefused
from .errors import ConductorError
from .worker_protocol import LONG_POLL_SECONDS, MAX_JSON_BODY_BYTES, ProtocolError, job_id_ok
from .worker_service import WorkerRefusal, WorkerService

POLL_STEP_SECONDS = 0.5
JOBS_PREFIX = "/worker/v1/jobs/"
_ROUTE = re.compile(r"^/worker/v1/jobs/([^/]+)/(inputs|artifacts)/([a-z]+)$")
_JOB_ROUTE = re.compile(r"^/worker/v1/jobs/([^/]+)/(accept|heartbeat|activity|finish|stopped|report)$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_PATH_BYTES = 512
LOG = logging.getLogger("forgecommand")
#: PX-11 X1: the most input readers (``_ChunkReader``: one thread, one descriptor, a read of up to CHUNK_BYTES) live in one controller process at once, across every transport.  A reader is
#: live until its thread has ended and its descriptor is closed, not until its request ends: a reader stuck in a stalled filesystem read keeps its place until that read returns.
MAX_LIVE_INPUT_READERS = 64
#: At most one "input reader refused" log line in this many seconds (the refusals in between are counted in the next line, never logged one by one).
READER_REFUSAL_LOG_SECONDS = 60.0
#: PX-11 X2 (ECO-D-139): the machine-readable ``reason`` a 503 ``busy`` carries beside its unchanged code and message.  ``same_input`` is this input's earlier reader still reading (a
#: worker that asks again soon may be answered); ``reader_ceiling`` is the process's ``MAX_LIVE_INPUT_READERS`` reached; ``upload_ceiling`` is the uploads received at once reached.
BUSY_SAME_INPUT, BUSY_READER_CEILING, BUSY_UPLOAD_CEILING = "same_input", "reader_ceiling", "upload_ceiling"
#: PX-11 X2: reaching the reader ceiling is recorded for the controller's health (the file ``READER_CEILING_FILE`` beside the database, read by the Status page's Controller row) at most
#: once in this many seconds.  A file, not a database row: a refused request writes nothing to the database (X1), and the record never waits on a database lock.
READER_CEILING_REPORT_SECONDS = 60.0
READER_CEILING_FILE = "input-reader-ceiling.json"
#: PX-R6 S6 (ECO-D-143): the persisted record is read once, when the controller starts, on its own thread; the start waits for that read at most this many seconds.  No request reads it.
READER_CEILING_LOAD_SECONDS = 2.0
#: PX-R6 S7 (ECO-D-143): why the event's values are not known (the ``reason`` of a ``could_not_be_recorded`` event), a fixed set: never an OS error's text or a path.
#: ``unreadable`` (the saved record exists but cannot be opened or read), ``not_json``, ``bad_shape`` (JSON, but not the record the controller writes), ``read_timeout`` (the start-time read
#: did not return within ``READER_CEILING_LOAD_SECONDS``), ``write_failed`` (this process reached the ceiling but its persisted copy could not be written).
CEILING_UNREADABLE, CEILING_NOT_JSON, CEILING_BAD_SHAPE, CEILING_READ_TIMEOUT, CEILING_WRITE_FAILED = "unreadable", "not_json", "bad_shape", "read_timeout", "write_failed"
CEILING_REASONS = frozenset({CEILING_UNREADABLE, CEILING_NOT_JSON, CEILING_BAD_SHAPE, CEILING_READ_TIMEOUT, CEILING_WRITE_FAILED})
_CEILING_RECORD_KEYS = ("ceiling", "live", "refusals")


def read_ceiling_record(folder: Path | str) -> dict[str, Any] | None:
    """PX-R6 S6: the persisted reader-ceiling record beside the database in ``folder``, classified: ``None`` when there is none (never reached), the record (``at``, ``ceiling``,
    ``live``, ``refusals``) when it is the one the controller writes, else ``{"reason": <a CEILING_REASONS code>}``.  May block on a stalled filesystem, so only
    ``_CeilingEvents.load_persisted`` calls it, on its own thread at the controller's start; never a request."""
    try:
        with open(Path(folder) / READER_CEILING_FILE, encoding="utf-8") as handle:
            text = handle.read(4096)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        return {"reason": CEILING_UNREADABLE}
    try:
        record = json.loads(text)
    except ValueError:
        return {"reason": CEILING_NOT_JSON}
    if (not isinstance(record, dict) or not isinstance(record.get("at"), str) or not record["at"]
            or any(not isinstance(record.get(key), int) or isinstance(record.get(key), bool) for key in _CEILING_RECORD_KEYS)):
        return {"reason": CEILING_BAD_SHAPE}
    return {"at": record["at"], **{key: record[key] for key in _CEILING_RECORD_KEYS}}


#: How a machine the controller does not accept is answered (status, short stable code), by the reason the controller gives.
REFUSALS = {"no_certificate": (401, "certificate_required"), "unknown_certificate": (401, "certificate_unknown"), "expired": (401, "certificate_expired"),
            "not_yet_valid": (401, "certificate_not_yet_valid"), "superseded": (401, "certificate_replaced"), "revoked": (403, "machine_revoked"), "machine_refused": (403, "machine_refused")}


def describe_failure(exc: BaseException) -> tuple[int, dict[str, Any]]:
    """The status and the JSON body a failed request is answered with: the same failures in the same words whichever way the request arrived (the TLS listener and an SSH session both use this)."""
    if isinstance(exc, WorkerRefusal):
        return exc.status, {"schema_version": "1.0", "error": {"code": exc.code, "message": str(exc), **exc.extra}}
    if isinstance(exc, MachineRefused):
        status, code = REFUSALS.get(exc.reason, (401, "refused"))
        return status, {"schema_version": "1.0", "error": {"code": code, "message": str(exc)}}
    if isinstance(exc, ProtocolError):
        return 400, {"schema_version": "1.0", "error": {"code": "bad_request", "message": str(exc)}}
    if isinstance(exc, AccessRemoved):      # (FC-PX-11 W2c-4: a removal of this machine's access says so, so the worker can report it plainly; every other refusal keeps its own code)
        return 409, {"schema_version": "1.0", "error": {"code": ACCESS_REMOVED_CODE, "message": str(exc)[:600]}}
    if isinstance(exc, ConductorError):
        return 409, {"schema_version": "1.0", "error": {"code": "refused", "message": str(exc)[:600]}}
    return 500, {"schema_version": "1.0", "error": {"code": "internal_error", "message": "The controller could not handle this request. Try again shortly."}}


@dataclass(frozen=True)
class Route:
    """One recognised route.  ``kind`` is ``renew``, ``report``, ``next``, ``input``, ``artifact`` or ``job`` (``action`` names which)."""

    kind: str
    method: str
    path: str
    job_id: str | None = None
    name: str | None = None
    action: str | None = None

    @property
    def long(self) -> bool:
        """A wait for work, an input download and an upload are *long*; everything else is short and always has room of its own (so a transfer can never keep a heartbeat out)."""
        return self.kind in ("next", "input", "artifact") or self.action == "inputs_full"


def classify(method: str, path: str) -> Route | None:
    """The route a request is for, or ``None`` when the controller has no such address.  (Only the routes a machine with an identity may use; ``/ca``, ``/enroll`` and ``/pod/redeem`` are
    the TLS listener's own.)"""
    if method == "POST" and path == "/worker/v1/renew":
        return Route("renew", method, path)
    if method == "POST" and path == "/worker/v1/machine/report":
        return Route("report", method, path)
    if method == "POST" and path == "/worker/v1/jobs/next":
        return Route("next", method, path)
    found = _ROUTE.fullmatch(path)
    if found is not None and job_id_ok(found.group(1)):
        if method == "POST" and found.group(2) == "inputs" and found.group(3) == "full":
            return Route("job", method, path, found.group(1), None, "inputs_full")      # (FC-PX-11: a long route; the service refuses it on any session that is not mutual TLS)
        if method == "GET" and found.group(2) == "inputs":
            return Route("input", method, path, found.group(1), found.group(3))
        if method == "PUT" and found.group(2) == "artifacts":
            return Route("artifact", method, path, found.group(1), found.group(3))
    found = _JOB_ROUTE.fullmatch(path)
    if found is not None and method == "POST" and job_id_ok(found.group(1)):
        return Route("job", method, path, found.group(1), None, found.group(2))
    return None


def is_long(method: str, path: str) -> bool:
    """Whether a request is a long one (decided before the machine is authenticated, so the right connection limit can be taken)."""
    route = classify(method, path)
    return route is not None and route.long


def check_path(path: str) -> None:
    if len(path) > MAX_PATH_BYTES:
        raise ProtocolError("The address is too long.")


def check_scope(machine: Mapping[str, Any], method: str, path: str) -> None:
    """A pod's job credential is good for that one step's own routes only, and a finished step's for sending the same result again."""
    if machine.get("job_id") is not None and (not path.startswith(JOBS_PREFIX) or path == JOBS_PREFIX + "next"):
        raise WorkerRefusal(403, "job_credential_scope", "This credential is good for one step's own routes only, not for this one.")
    if machine.get("job_state") == "FINISHED" and not (method == "POST" and path.endswith("/finish")):
        raise WorkerRefusal(403, "job_credential_scope", "This step has delivered its result, so its credential is good only for sending that same result again.")


class InputSink(Protocol):
    """Where ``emit_input`` hands a transfer: a transport's own way of writing a response.  ``begin`` sends the answer's head (the declared size and sha256); ``write`` hands over ONE chunk of
    at most 1 MiB and must either accept it within ``deadline`` seconds or raise ``ChunkDeadline``; ``started`` says whether ``begin`` ran (so a failure later is not answered a second time)."""

    started: bool

    def begin(self, size: int, digest: str) -> None: ...

    def write(self, chunk: bytes, deadline: float) -> None: ...


class ArtifactReceiver:
    """An upload being received into the controller's staging folder: bytes are written to a private temporary file while the sha256 and the length are checked, and only an upload that is
    complete and exactly what was declared is kept.  A transport feeds it chunks, in order, and calls ``finish`` (or ``abort``)."""

    def __init__(self, service: WorkerService, machine: Mapping[str, Any], job_id: str, name: str, directory: Path, length: int, declared: str, release: Callable[[], None]) -> None:
        self.service, self.machine, self.job_id, self.name, self.length, self.declared = service, machine, job_id, name, length, declared
        self._release = release
        self._guard = threading.Lock()
        self.temporary = directory / f".{name}.{secrets.token_hex(6)}.partial"
        self._digest = hashlib.sha256()
        self.received = 0
        self._closed = False
        descriptor = os.open(self.temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self._handle = os.fdopen(descriptor, "wb")

    def write(self, chunk: bytes) -> None:
        if self.received + len(chunk) > self.length:
            raise WorkerRefusal(400, "too_long", "The upload is longer than its declared length; nothing was kept.")
        self._handle.write(chunk)
        self._digest.update(chunk)
        self.received += len(chunk)

    def finish(self) -> dict[str, Any]:
        try:
            self._handle.flush()
            os.fsync(self._handle.fileno())
            self._handle.close()
            if self.received != self.length:
                raise WorkerRefusal(400, "truncated", "The upload ended before its declared length; nothing was kept.")
            if self._digest.hexdigest() != self.declared:
                raise WorkerRefusal(400, "digest_mismatch", "The upload does not match the sha256 you declared; nothing was kept.")
            return self.service.store_artifact(self.machine, self.job_id, self.name, self.temporary, self.declared, self.received)
        finally:
            self.abort()

    def abort(self) -> None:
        with self._guard:
            if self._closed:
                return
            self._closed = True
        with contextlib.suppress(Exception):
            self._handle.close()
        with contextlib.suppress(OSError):
            self.temporary.unlink()
        self._release()



class _ReaderSlots:
    """PX-11 X1: the one process-wide register of live input readers.  At most one live reader per (job, input) and at most ``ceiling`` in all; a place is taken before the input file is
    opened and given back by the reader's own exit (its thread has ended and its descriptor is closed), never by the request that started it."""

    def __init__(self, ceiling: int) -> None:
        self.ceiling = ceiling
        self._guard = threading.Lock()
        self._live: set[tuple[str, str]] = set()
        self._refused = 0               # refusals not yet named in a log line
        self._logged_at: float | None = None
        self._at_ceiling = 0            # X2: ceiling refusals not yet named in a health report
        self._reported_at: float | None = None

    def take(self, key: tuple[str, str]) -> Callable[[], None] | None:
        """A release callable (safe to call more than once; only the first call gives the place back), or ``None`` when ``key`` already has a live reader or the ceiling is reached."""
        return self.claim(key)[0]

    def claim(self, key: tuple[str, str]) -> tuple[Callable[[], None] | None, str | None, dict[str, Any] | None]:
        """X2: ``(release, None, None)``, or ``(None, reason, report)`` when refused: ``reason`` is ``BUSY_SAME_INPUT`` or ``BUSY_READER_CEILING``; ``report`` is the health record to
        write when the ceiling refusal is the first in ``READER_CEILING_REPORT_SECONDS`` (else ``None``)."""
        with self._guard:
            if key in self._live or len(self._live) >= self.ceiling:
                same_input = key in self._live
                self._note_refusal(same_input)
                return None, BUSY_SAME_INPUT if same_input else BUSY_READER_CEILING, None if same_input else self._ceiling_report()
            self._live.add(key)
        given_back = threading.Lock()

        def release() -> None:
            if given_back.acquire(blocking=False):
                with self._guard:
                    self._live.discard(key)
        return release, None, None

    def _note_refusal(self, same_input: bool) -> None:
        self._refused += 1
        now = time.monotonic()
        if self._logged_at is not None and now - self._logged_at < READER_REFUSAL_LOG_SECONDS:
            return
        LOG.warning("input download refused %d time(s): %s; %d input reader(s) live of at most %d (a reader stuck in a stalled filesystem read keeps its place until the read returns)",
                    self._refused, "this input's earlier reader is still reading" if same_input else "the reader ceiling is reached", len(self._live), self.ceiling)
        self._refused, self._logged_at = 0, now

    def _ceiling_report(self) -> dict[str, Any] | None:
        self._at_ceiling += 1
        now = time.monotonic()
        if self._reported_at is not None and now - self._reported_at < READER_CEILING_REPORT_SECONDS:
            return None
        report = {"ceiling": self.ceiling, "live": len(self._live), "refusals": self._at_ceiling}
        self._at_ceiling, self._reported_at = 0, now
        return report

    def live(self) -> int:
        with self._guard:
            return len(self._live)

    def is_live(self, job_id: str, name: str) -> bool:
        with self._guard:
            return (job_id, name) in self._live


#: The process's one register (every ``WorkerRoutes``, so every transport and every SSH session, shares it).
READER_SLOTS = _ReaderSlots(MAX_LIVE_INPUT_READERS)


class _CeilingEvents:
    """PX-11 P4 (S4, ECO-D-142): the reader-ceiling event in the controller's process memory, the authoritative copy the authenticated ``/health`` and the Status page read
    (``READER_CEILING_FILE`` is only the persisted copy, read back once when the controller starts: ``load_persisted``).  One record per database folder (one in a running controller): ``at``, ``ceiling``, ``live``,
    ``refusals`` and ``write_failed`` (the persisted copy of this record could not be written).  Noted in the refusing thread before the file is written, so a write that stalls
    or fails never loses the event."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._events: dict[str, dict[str, Any]] = {}
        self._persisted: dict[str, dict[str, Any] | None] = {}      # (PX-R6 S6: the start-time read of each folder's persisted record)
        self._sequence = 0

    @staticmethod
    def _key(folder: Path | str) -> str:
        return os.path.abspath(folder)      # (a string operation only: the refusing thread never touches a filesystem that may be stalled)

    def note(self, folder: Path | str, record: Mapping[str, Any]) -> int:
        """Keep ``record`` as the folder's event (its write not yet known to have failed); returns the number its write's outcome is reported against."""
        with self._guard:
            self._sequence += 1
            self._events[self._key(folder)] = {**record, "write_failed": False, "sequence": self._sequence}
            return self._sequence

    def write_failed(self, folder: Path | str, sequence: int) -> None:
        """The persisted copy of event ``sequence`` could not be written (ignored when a newer event has been noted since)."""
        with self._guard:
            event = self._events.get(self._key(folder))
            if event is not None and event["sequence"] == sequence:
                event["write_failed"] = True

    def get(self, folder: Path | str) -> dict[str, Any] | None:
        """A copy of the folder's event (``at``, ``ceiling``, ``live``, ``refusals``, ``write_failed``), or ``None`` when this process has not reached the ceiling."""
        with self._guard:
            event = self._events.get(self._key(folder))
            return None if event is None else {key: value for key, value in event.items() if key != "sequence"}

    def load_persisted(self, folder: Path | str, *, timeout: float | None = None,
                       reader: Callable[[Path | str], dict[str, Any] | None] | None = None) -> dict[str, Any] | None:
        """PX-R6 S6 (ECO-D-143): read the folder's persisted record ONCE, at the controller's start, and keep the result in memory for ``persisted``.  The read runs on its own
        daemon thread; this waits at most ``timeout`` (``READER_CEILING_LOAD_SECONDS``) and never raises.  A read that has not returned by then is kept as
        ``{"reason": "read_timeout"}`` and its late result, if it ever comes, is discarded (the record is read once).  Returns what was kept."""
        key, wait = self._key(folder), READER_CEILING_LOAD_SECONDS if timeout is None else timeout
        read = reader or read_ceiling_record
        box: dict[str, Any] = {}
        done = threading.Event()

        def run() -> None:
            try:
                box["result"] = read(folder)
            except Exception:  # noqa: BLE001 - a start-time health read never stops the start
                box["result"] = {"reason": CEILING_UNREADABLE}
            finally:
                done.set()
        threading.Thread(target=run, name="reader-ceiling-load", daemon=True).start()
        result = box.get("result") if done.wait(wait) else {"reason": CEILING_READ_TIMEOUT}
        if isinstance(result, dict) and result.get("reason") not in (None, *CEILING_REASONS):
            result = {"reason": CEILING_UNREADABLE}
        with self._guard:
            self._persisted[key] = None if result is None else dict(result)
        return None if result is None else dict(result)

    def persisted(self, folder: Path | str) -> dict[str, Any] | None:
        """PX-R6 S6: what ``load_persisted`` kept for the folder (a copy), or ``None`` when it found no record or never ran.  Memory only: a request never opens the file."""
        with self._guard:
            result = self._persisted.get(self._key(folder))
            return None if result is None else dict(result)

    def forget(self, folder: Path | str | None = None) -> None:
        """Drop the event of ``folder`` (or every event) and what was loaded for it at the start: what a restart does to process memory."""
        with self._guard:
            if folder is None:
                self._events.clear()
                self._persisted.clear()
            else:
                self._events.pop(self._key(folder), None)
                self._persisted.pop(self._key(folder), None)


#: The process's reader-ceiling events (P4 S4), beside ``READER_SLOTS``.
READER_CEILING_EVENTS = _CeilingEvents()


class _ChunkReader:
    """S2: reads one input's chunks on its own thread, so ``emit_input`` waits for a read only up to a bound and never while it holds a fence.  It owns the descriptor and closes it after
    its last read returns (``close`` may come while a read is stuck: the descriptor is closed when that read returns, never under it)."""

    def __init__(self, descriptor: int, release: Callable[[], None]) -> None:
        """Owns ``descriptor`` and the reader place ``release`` gives back once its thread has started (when the start fails, the caller still owns both)."""
        self._descriptor = descriptor
        self._release = release
        self._requests: queue.SimpleQueue[int | None] = queue.SimpleQueue()
        self._results: queue.SimpleQueue[bytes | BaseException] = queue.SimpleQueue()
        self._busy = False
        self._thread = threading.Thread(target=self._run, name="forgecommand-input-reader", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            with os.fdopen(self._descriptor, "rb", closefd=False) as handle:
                while True:
                    size = self._requests.get()
                    if size is None:
                        return
                    try:
                        self._results.put(handle.read(size))
                    except BaseException as exc:  # noqa: BLE001 - handed to the stream, which raises it
                        self._results.put(exc)
        finally:
            try:
                os.close(self._descriptor)
            finally:
                self._release()         # (X1: the place is given back only here, when the read has returned and the descriptor is closed)

    def read(self, size: int, bound: float) -> bytes:
        """The next ``size`` bytes (fewer at the end of the file), or ``ChunkDeadline`` when the read has not returned within ``bound`` seconds (the reader is then unusable: close it)."""
        if self._busy:
            raise ChunkDeadline("An earlier read of this input is still stuck.")
        self._busy = True
        self._requests.put(size)
        try:
            result = self._results.get(timeout=max(0.0, bound))
        except queue.Empty:
            raise ChunkDeadline("The controller's copy of this input could not be read in time to send the next chunk.") from None
        self._busy = False
        if isinstance(result, BaseException):
            raise result
        return result

    def close(self) -> None:
        """End the reader.  When no read is outstanding its thread ends at once and is waited for (briefly), so the next request for the same input finds the place free; a stuck read is
        never waited for: its thread gives the place back when the read returns."""
        self._requests.put(None)
        if not self._busy:
            self._thread.join(1.0)

class WorkerRoutes:
    """What a request means, for any transport.  ``uploads`` bounds the uploads received at once; ``stopping`` ends a long wait when the controller is shutting down."""

    def __init__(self, service: WorkerService, *, stopping: threading.Event | None = None, uploads: threading.BoundedSemaphore | None = None, chunk_deadline: float = CHUNK_DEADLINE_SECONDS,
                 pair_lock: Callable[[str, str | None], Any] | None = None) -> None:
        """``pair_lock`` is a TEST-AND-BENCHMARK-ONLY seam (PX-12 "G1 off"): a callable ``(machine_id, repository) -> lock`` used in place of the pair's emission mutex (G1).  It exists only as this
        constructor argument: no setting, environment variable or command-line flag reaches it, every shipped construction (``worker_listener``, ``ssh_sessions``) leaves it ``None``, and a
        hygiene test (``tests/test_px11_controller_seams.py``) asserts both.  A no-op lock here measures the emitter without G1; it must never run in a shipped controller."""
        self.service = service
        self.chunk_deadline = chunk_deadline
        self._pair_lock = pair_lock
        self._in_flight_guard = threading.Lock()
        self._in_flight: dict[tuple[str, str], int] = {}
        self._in_flight_peak: dict[tuple[str, str], int] = {}
        self.stopping = stopping or threading.Event()
        self.uploads = uploads or threading.BoundedSemaphore(8)
        self.last_ceiling_report: threading.Thread | None = None

    # ---- short routes
    def handle_json(self, machine: Mapping[str, Any], route: Route, body: Any) -> dict[str, Any]:
        service = self.service
        if route.kind == "renew":
            return service.renew(machine, body)
        if route.kind == "report":
            return service.report(machine, body)
        assert route.job_id is not None and route.action is not None
        handler = {"accept": service.accept, "heartbeat": service.heartbeat, "activity": service.activity_chunk, "finish": service.finish, "stopped": service.stopped,
                   "report": service.job_report, "inputs_full": service.inputs_full}[route.action]
        return handler(machine, route.job_id, body)

    # ---- a wait for work
    def long_poll(self, machine: Mapping[str, Any], body: Any, reauthenticate: Callable[[], Mapping[str, Any]]) -> dict[str, Any]:
        """Offer work, repeatedly, for up to the time the machine asked for (at most 30 seconds).  The machine is judged again each time it waits (``reauthenticate`` returns the machine
        as it is now, or raises): revoking it ends the wait with a refusal on the very next step."""
        asked = body.get("wait_seconds", LONG_POLL_SECONDS) if isinstance(body, dict) else LONG_POLL_SECONDS
        if isinstance(asked, bool) or not isinstance(asked, int) or asked < 0:
            raise ProtocolError("wait_seconds must be a whole number of seconds.")
        deadline = time.monotonic() + min(asked, 30)
        while True:
            answer = self.service.offer(machine, body)
            if answer.get("job") is not None or answer.get("commands") or time.monotonic() >= deadline or self.stopping.is_set():
                return answer
            time.sleep(POLL_STEP_SECONDS)
            machine = reauthenticate()

    # ---- downloads
    def input_file(self, machine: Mapping[str, Any], route: Route) -> tuple[Path, str, int]:
        assert route.job_id is not None and route.name is not None
        return self.service.input_file(machine, route.job_id, route.name)

    def emit_input(self, machine: Mapping[str, Any], route: Route, sink: InputSink, reauthenticate: Callable[[], Any] | None = None) -> int:
        """FC-PX-11 F4, G1: the transport-neutral emission of one input, and the only code that sends a mutual-TLS machine's input bytes.  The file is opened without following links and read in
        chunks of at most 1 MiB.  For each chunk it first reads the chunk from disk, outside every fence and within its own bound (S2: a stalled filesystem read holds no fence, so it never
        delays a removal; a read still stuck at the bound ends the stream with ``ChunkDeadline``).  Then it takes the pair's emission mutex (one chunk of a pair in flight, G1), then the pair
        fence shared (F1), re-checks (the machine's own authentication, the pair's epoch since admission, the machine's state and the repository's access) and only then hands the chunk to
        ``sink.write`` under the one absolute deadline; a chunk read before a removal that commits first fails those checks and is discarded, never sent.  A chunk is
        *released* when ``sink.write`` returns; once an access removal has committed no further chunk of the pair is released (ECO-D-105).  Raises ``AccessRemoved``, ``ChunkDeadline`` or
        ``MachineRefused`` mid-stream (the caller closes the connection); before the first byte it raises an ordinary refusal.  X1: before the file is opened the stream takes a place in
        ``READER_SLOTS`` (one live reader per job and input, at most ``MAX_LIVE_INPUT_READERS`` in the process); when this input's earlier reader is still in a read, or the ceiling is
        reached, it is refused at once with the retryable 503 ``busy`` and nothing is opened, started or written.  Returns the bytes released."""
        assert route.job_id is not None and route.name is not None
        service = self.service
        access = service.enrollment.access
        machine_id = str(machine["machine_id"])
        repository = service.job_repository(route.job_id)
        pair = access.fences.pair(machine_id, repository)
        epoch = pair.epoch            # (read at admission, before any check: a removal after this makes every later chunk refuse)
        path, digest, size = service.input_file(machine, route.job_id, route.name)
        if reauthenticate is not None:
            reauthenticate()
        access.check_pair(machine_id, repository)
        # X1: a place among the live readers before anything is opened.  Refused at once (the retryable "busy"; nothing opened, started or written) while this input's earlier reader is
        # still in a read, or when the process's ceiling is reached.
        release, reason, report = READER_SLOTS.claim((route.job_id, route.name))
        if release is None:
            if report is not None:
                self.report_ceiling(report)
            raise WorkerRefusal(503, "busy", "The controller is still reading this input for an earlier request, or is reading as many inputs as it takes at once; try again shortly.",
                                reason=reason)
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except BaseException:
            release()
            raise
        released = 0
        reader: _ChunkReader | None = None
        try:
            info = os.fstat(descriptor)
            if info.st_size != size:
                raise WorkerRefusal(503, "input_changed", "The controller's copy of this input is not the file it recorded.")
            reader = _ChunkReader(descriptor, release)      # (owns the descriptor and the reader place from here: it closes and gives back both when its last read has returned, even a read that outlived the stream)
            sink.begin(size, digest)
            while released < size:
                # S2: the read happens before the fence, with its own bound, so a stalled filesystem read never holds the shared fence
                chunk = reader.read(min(CHUNK_BYTES, size - released), self.chunk_deadline)
                if not chunk:
                    raise WorkerRefusal(503, "input_changed", "The controller's copy of this input ended early.")
                if route.name == "folders" and released == 0:
                    # RC-F1 (R2-S1), RC-F1e: before the first chunk of a folders input can leave, one FOLDER_COPY_BYTES_SERVED row per snapshot commits (written once whatever the
                    # retries), so the sweep never closes as never sent a copy whose bytes may be on the machine.  It runs before the fence, so no fence is held while its
                    # transaction runs, and its lock wait ends at the chunk deadline.  If it fails, the stream ends with no chunk sent and the worker asks again.  When a later
                    # check refuses the chunk, the row stands for bytes that never left; the most that costs is one UNCONFIRMED copy that a person writes off.
                    from . import folder_snapshot
                    try:
                        with lock_wait_until(time.monotonic() + self.chunk_deadline):
                            folder_snapshot.record_bytes_served(service.db, route.job_id, machine_id)
                    except sqlite3.OperationalError as exc:
                        if not is_lock_timeout(exc):
                            raise
                        raise ChunkDeadline("The controller could not record this copy of a shared folder in time to send its first chunk.") from exc
                with access.fences.emission(machine_id, repository, mutex=None if self._pair_lock is None else self._pair_lock(machine_id, repository)) as fence:
                    # S1: one absolute deadline over the checks and the write, so a database that waits (its 30 s busy timeout) cannot hold the shared fence past the bound
                    limit = time.monotonic() + self.chunk_deadline
                    if fence.epoch != epoch:
                        raise AccessRemoved("This machine's access changed while the input was being sent; no more of it is sent.")
                    try:
                        with lock_wait_until(limit):
                            if reauthenticate is not None:
                                reauthenticate()
                            access.check_pair(machine_id, repository)
                    except sqlite3.OperationalError as exc:
                        if not is_lock_timeout(exc):
                            raise
                        raise ChunkDeadline("The controller's records could not be read in time to send the next chunk.") from exc
                    remaining = limit - time.monotonic()
                    if remaining <= 0:
                        raise ChunkDeadline("The controller's checks used the chunk's whole deadline.")
                    self._chunk_begins(machine_id, repository)
                    try:
                        sink.write(chunk, remaining)
                    finally:
                        self._chunk_ends(machine_id, repository)
                    if time.monotonic() > limit:
                        raise ChunkDeadline("The transport did not take a chunk in time.")
                released += len(chunk)
        finally:
            if reader is None:
                try:
                    os.close(descriptor)
                finally:
                    release()
            else:
                reader.close()
        return released

    # ---- chunks in flight (a read-only counter for PX-12 benchmarks and tests; with G1 on it never exceeds 1 for a pair)
    def report_ceiling(self, report: dict[str, Any]) -> threading.Thread:
        """X2: record that the reader ceiling was reached, for the controller's health and the Status page (``READER_CEILING_FILE`` beside the database: when, the ceiling, the readers
        live, the ceiling refusals since the last record).  Written on its own thread so the refusal is still answered at once while a filesystem stalls; a failed write is logged, never raised.
        P4 S4: the event is first kept in ``READER_CEILING_EVENTS`` (process memory, what health reads); a failed write marks it ``write_failed``."""
        record = {**report, "at": self.service.now().astimezone(UTC).isoformat(timespec="seconds")}
        target = Path(self.service.db.path).parent / READER_CEILING_FILE
        sequence = READER_CEILING_EVENTS.note(target.parent, record)      # (P4 S4: in memory first, in this thread, so a stalled or failed write never loses the event)

        def write() -> None:
            temporary = target.with_name(f".{target.name}.{secrets.token_hex(4)}")
            try:
                descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    json.dump(record, handle, sort_keys=True)
                os.replace(temporary, target)
            except Exception:  # noqa: BLE001 - the health record never changes the answer
                READER_CEILING_EVENTS.write_failed(target.parent, sequence)
                with contextlib.suppress(OSError):
                    temporary.unlink()
                LOG.warning("the input reader ceiling could not be recorded for the controller's health", exc_info=True)
        thread = threading.Thread(target=write, name="reader-ceiling-report", daemon=True)
        thread.start()
        self.last_ceiling_report = thread
        return thread

    def _chunk_begins(self, machine_id: str, repository: str | None) -> None:
        key = (machine_id, repository or "")
        with self._in_flight_guard:
            now = self._in_flight[key] = self._in_flight.get(key, 0) + 1
            if now > self._in_flight_peak.get(key, 0):
                self._in_flight_peak[key] = now

    def _chunk_ends(self, machine_id: str, repository: str | None) -> None:
        key = (machine_id, repository or "")
        with self._in_flight_guard:
            self._in_flight[key] = self._in_flight.get(key, 1) - 1

    def chunks_in_flight(self, machine_id: str, repository: str | None) -> int:
        """Chunks of the pair that are between "handed to the transport" and "the transport took it" right now."""
        with self._in_flight_guard:
            return self._in_flight.get((machine_id, repository or ""), 0)

    def peak_chunks_in_flight(self, machine_id: str, repository: str | None) -> int:
        """The most chunks of the pair that were in flight at once since this object was made (1 when G1 holds)."""
        with self._in_flight_guard:
            return self._in_flight_peak.get((machine_id, repository or ""), 0)

    # ---- uploads
    @staticmethod
    def declared_digest(value: Any) -> str:
        if value is not None and not isinstance(value, str):
            raise ProtocolError("An upload needs its sha256 in the X-Content-SHA256 header.")
        declared = (value or "").lower()
        if _HEX64.fullmatch(declared) is None:
            raise ProtocolError("An upload needs its sha256 in the X-Content-SHA256 header.")
        return declared

    def artifact_slot(self, machine: Mapping[str, Any], route: Route) -> tuple[Path, int]:
        """Where an upload would be written and the most it may be; refused (409) unless this machine's job may deliver that artifact now.  Checked before the request's own framing."""
        assert route.job_id is not None and route.name is not None
        return self.service.artifact_slot(machine, route.job_id, route.name)

    def open_artifact(self, machine: Mapping[str, Any], route: Route, slot: tuple[Path, int], length: int, declared: str) -> ArtifactReceiver:
        """Check the declared length against the cap, take one of the upload places, and open the receiver."""
        assert route.job_id is not None and route.name is not None
        directory, cap = slot
        if length < 1 or length > cap:
            raise WorkerRefusal(413, "too_large", f"This upload may be at most {cap} bytes.")
        if not self.uploads.acquire(blocking=False):
            raise WorkerRefusal(503, "busy", "The controller is receiving as many uploads as it takes at once; try again shortly.", reason=BUSY_UPLOAD_CEILING)
        try:
            return ArtifactReceiver(self.service, machine, route.job_id, route.name, directory, length, declared, self.uploads.release)
        except BaseException:
            self.uploads.release()
            raise


def json_body_limit() -> int:
    return MAX_JSON_BODY_BYTES
