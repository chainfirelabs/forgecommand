"""The worker protocol over standard streams (Stage 18c, D-046): the SSH fallback's transport, on the worker's side and as the one framing both sides share.

An SSH machine's ``authorized_keys`` line forces ``forgecommand-worker --root ROOT stdio``.  The controller's SSH client talks to that command: what the worker writes to its standard output
reaches the controller, and what the controller writes reaches the worker's standard input.  The requests are the same requests the TLS listener serves (same paths, same JSON bodies, same
limits, same stream checks - the routes are ``worker_routes``), carried in **frames** that are multiplexed, so a heartbeat is never held up behind an upload or a download.

Frames
------
A frame is 9 bytes (kind, stream number, payload length) and a payload of at most 64 KiB.  Kinds: ``H`` hello (each side says it speaks this protocol; the worker's comes first, and since the
command only runs after SSH authenticated the controller's key, receiving it proves authentication finished), ``Q`` request head (method, path, a few headers, the body length), ``R``
response head (status, a few headers, the body length), ``D`` data (the body, in order), ``A`` acknowledgement (the receiver has consumed so many bytes of a stream, which is how a bulk sender
is held to a window of 4 MiB so one slow consumer cannot block the others) and ``X`` abort (this stream is over).  Small frames are written ahead of bulk data: the writer drains every
waiting small frame before it writes the next chunk of a bulk body.

Descriptors
-----------
``open_standard_streams`` takes private, close-on-exec copies of descriptors 0 and 1 for the frames and points 0 and 1 at ``/dev/null``, so nothing the worker starts (or anything that writes to
"standard output") can corrupt the stream, and no child inherits it.  Logs go to standard error, which the controller's SSH client collects and keeps out of the evidence.

Nothing here is trusted: a frame that is too large, of an unknown kind, or out of order ends the session.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import queue
import struct
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, BinaryIO, Callable, Mapping

from ..errors import ConductorError
from .client import ACCESS_REMOVED_CODE, ACCESS_REMOVED_REASON, MAX_JSON_RESPONSE_BYTES, AccessRemovedByController, ControllerUnreachable, Response, refusal_busy, refusal_is_access_removal
from .download_budget import PAIR_BUDGET_BYTES, PAIRS, SHARE_BYTES, DownloadProgress

HEADER = struct.Struct(">BII")
MAX_FRAME_BYTES = 65_536
CHUNK_BYTES = 60_000
WINDOW_BYTES = 4 * 1024 * 1024
ACK_EVERY_BYTES = 256 * 1024
# FC-PX-11 W2c-6 / ECO-D-114: the per-download window the controller sends an input under when the worker's hello advertises no (valid) ``download_window_bytes`` (a worker that predates the
# advertisement), instead of the 4 MiB bulk WINDOW_BYTES.  It is the worker's per-stream share of the (machine, repository) pair's 1 MiB budget (fc-px11-worker download_budget.SHARE_BYTES =
# PAIR_BUDGET_BYTES // STREAMS_PER_PAIR = 1 MiB // 4), so four streams of one pair hold at most 1 MiB ahead of the worker.  It is NOT the current worker's DOWNLOAD_WINDOW_BYTES (SHARE_BYTES -
# MAX_FRAME_BYTES = 196608): such a peer acknowledges only once it has consumed ACK_EVERY_BYTES (256 KiB, ``_data`` below), so any window under that, or one the sender cannot fill exactly, stalls
# every input larger than the window.  Hence exactly ACK_EVERY_BYTES, sent in UNADVERTISED_STEP_BYTES frames (a divisor of it, so the window fills to the byte and the peer's acknowledgement comes).
UNADVERTISED_WINDOW_BYTES = ACK_EVERY_BYTES
UNADVERTISED_STEP_BYTES = 32_768
# FC-PX-11 G1 / ECO-D-114 (the worker's half): for an input download the worker asks for a per-stream window of DOWNLOAD_WINDOW_BYTES instead of the 4 MiB bulk window (the hello's ``download_window_bytes``;
# a controller that honours it opens the stream's Window with ``credit=`` that value and echoes it in its hello), credits the sender only for bytes it has WRITTEN (an ack per written frame), and ends a
# stream whose sender overruns the window.  What a stream can hold between the sender's transport and the file is its credit (the pipe, the reader and the per-stream queue are all inside it: ``_Incoming.limit``
# is that same number) plus the one frame an overrunning sender may get past the check.  A download RESERVES that (window + MAX_FRAME_BYTES) from its (machine, repository) pair's 1 MiB budget before it
# sends its request (download_budget.py): the initial credit cannot be taken back once the stream is open.  There is no worker-wide cap: a full pair makes only its own downloads wait.  The window is a quarter
# of the budget less one frame, so four streams of one pair fit exactly.  A controller that does not echo the value (one that predates this) keeps the 4 MiB window: the transfer works, and the download
# reserves the whole pair budget (the bound is not in force: the seam for the controller's side, Lane B W2c-2).
DOWNLOAD_WINDOW_BYTES = SHARE_BYTES - MAX_FRAME_BYTES
ACK_DOWNLOAD_BYTES = 32 * 1024
STALL_SECONDS = 300.0
BULK_QUEUE = 4
PROTOCOL = "1.0"
HELLO, REQUEST, RESPONSE, DATA, ACK, ABORT = (ord(letter) for letter in "HQRDAX")
KINDS = frozenset({HELLO, REQUEST, RESPONSE, DATA, ACK, ABORT})
HEAD_HEADERS = ("content-length", "x-content-sha256", "content-type", "accept")
MAX_HEAD_BYTES = 8192


class ChannelClosed(ConductorError):
    """The other end of the stream is gone (the SSH session ended, or the controller's side closed it)."""


class ChannelStalled(ConductorError):
    """A bulk frame could not be queued before the caller's deadline: the writer is not draining (the other end stopped reading but did not close).  Deliberately NOT a ``ChannelClosed``: the
    session is still open, and the callers that treat ``ChannelClosed`` as "the session is gone, end quietly" (no ABORT, no answer) must not swallow a stall as if it were an end."""


class FrameError(ConductorError):
    """A frame that is not one this protocol allows: the session is ended."""


def encode_frame(kind: int, stream: int, payload: bytes = b"") -> bytes:
    if len(payload) > MAX_FRAME_BYTES:
        raise FrameError("a frame is larger than the protocol allows")
    return HEADER.pack(kind, stream, len(payload)) + payload


def read_exact(stream: BinaryIO, count: int) -> bytes | None:
    """``count`` bytes, or ``None`` when the stream ended before the first of them (a stream that ends in the middle of a frame is an error)."""
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            if remaining == count:
                return None
            raise FrameError("the stream ended in the middle of a frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(stream: BinaryIO) -> tuple[int, int, bytes] | None:
    header = read_exact(stream, HEADER.size)
    if header is None:
        return None
    kind, number, length = HEADER.unpack(header)
    if kind not in KINDS or length > MAX_FRAME_BYTES:
        raise FrameError("a frame is of a kind or a size this protocol does not allow")
    payload = read_exact(stream, length) if length else b""
    if payload is None:
        raise FrameError("the stream ended in the middle of a frame")
    return kind, number, payload


class Window:
    """How much a bulk sender may still send on one stream before the receiver has to say it consumed some."""

    def __init__(self, credit: int = WINDOW_BYTES) -> None:
        self._cond = threading.Condition()
        self.credit = credit
        self.dead = False

    def take(self, count: int) -> None:
        deadline = time.monotonic() + STALL_SECONDS
        with self._cond:
            while self.credit < count and not self.dead:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise ChannelClosed("the other end stopped taking data")
                self._cond.wait(min(left, 1.0))
            if self.dead:
                raise ChannelClosed("the stream was ended")
            self.credit -= count

    def give(self, count: int) -> None:
        with self._cond:
            self.credit += count
            self._cond.notify_all()

    def kill(self) -> None:
        with self._cond:
            self.dead = True
            self._cond.notify_all()


class Channel:
    """Frames over a pair of byte streams: one thread writes (small frames first), the caller of ``read_frame`` reads."""

    def __init__(self, reader: BinaryIO, writer: BinaryIO) -> None:
        self.reader, self.writer = reader, writer
        self.closed = threading.Event()
        self._cond = threading.Condition()
        self._urgent: deque[bytes] = deque()
        self._bulk: deque[bytes] = deque()
        self._windows: dict[int, Window] = {}
        self._windows_lock = threading.Lock()
        self.write_error: str | None = None
        self._thread = threading.Thread(target=self._write_loop, name="stdio-writer", daemon=True)
        self._thread.start()

    # ---- writing
    def send(self, kind: int, stream: int, payload: bytes = b"", *, bulk: bool = False, deadline: float | None = None) -> None:
        """Queue one frame.  A bulk frame waits for room in the bulk queue; ``deadline`` (a ``time.monotonic()`` limit) bounds that wait and raises ``ChannelStalled`` when it passes.  Without
        it the wait is unbounded, as it always was (only a fenced emission passes one, FC-PX-11 W2c-5)."""
        frame = encode_frame(kind, stream, payload)
        with self._cond:
            while bulk and len(self._bulk) >= BULK_QUEUE and not self.closed.is_set():
                if deadline is None:
                    self._cond.wait(1.0)
                    continue
                left = deadline - time.monotonic()
                if left <= 0:
                    raise ChannelStalled("the other end did not take bulk data in time")
                self._cond.wait(min(left, 1.0))
            if self.closed.is_set():
                raise ChannelClosed("the session has ended")
            (self._bulk if bulk else self._urgent).append(frame)
            self._cond.notify_all()

    def send_json(self, kind: int, stream: int, value: Mapping[str, Any]) -> None:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_HEAD_BYTES:
            raise FrameError("a frame head is larger than the protocol allows")
        self.send(kind, stream, encoded)

    def send_body(self, stream: int, data: bytes, *, window: Window | None = None) -> None:
        """A small body: small frames, ahead of any bulk data."""
        for offset in range(0, len(data), CHUNK_BYTES):
            self.send(DATA, stream, data[offset:offset + CHUNK_BYTES])

    def send_bulk(self, stream: int, source: BinaryIO, length: int, window: Window) -> None:
        """A large body from a file: chunks behind the small frames, held to the receiver's window."""
        sent = 0
        while sent < length:
            chunk = source.read(min(CHUNK_BYTES, length - sent))
            if not chunk:
                raise ChannelClosed("the file ended before the declared length")
            window.take(len(chunk))
            self.send(DATA, stream, chunk, bulk=True)
            sent += len(chunk)

    def _write_loop(self) -> None:
        try:
            while True:
                with self._cond:
                    while not self._urgent and not self._bulk and not self.closed.is_set():
                        self._cond.wait(1.0)
                    if self.closed.is_set() and not self._urgent and not self._bulk:
                        return
                    frame = self._urgent.popleft() if self._urgent else self._bulk.popleft()
                    self._cond.notify_all()
                self.writer.write(frame)
                self.writer.flush()
        except (OSError, ValueError) as exc:
            self.write_error = type(exc).__name__
            self.close()
        finally:
            try:
                self.writer.close()          # (the other end sees the stream end)
            except (OSError, ValueError):
                pass

    # ---- reading
    def read_frame(self) -> tuple[int, int, bytes] | None:
        try:
            return read_frame(self.reader)
        except (OSError, ValueError) as exc:
            raise ChannelClosed(f"the stream could not be read ({type(exc).__name__})") from exc

    def parse_head(self, payload: bytes) -> dict[str, Any]:
        if len(payload) > MAX_HEAD_BYTES:
            raise FrameError("a frame head is larger than the protocol allows")
        try:
            head = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise FrameError("a frame head is not valid JSON") from exc
        if not isinstance(head, dict):
            raise FrameError("a frame head is not an object")
        return head

    # ---- windows
    def open_window(self, stream: int, credit: int = WINDOW_BYTES) -> Window:
        with self._windows_lock:
            window = self._windows[stream] = Window(credit)
        return window

    def close_window(self, stream: int) -> None:
        with self._windows_lock:
            window = self._windows.pop(stream, None)
        if window is not None:
            window.kill()

    def acknowledged(self, stream: int, payload: bytes) -> None:
        if len(payload) != 4:
            raise FrameError("an acknowledgment is not four bytes")
        with self._windows_lock:
            window = self._windows.get(stream)
        if window is not None:
            window.give(struct.unpack(">I", payload)[0])

    def acknowledge(self, stream: int, count: int) -> None:
        try:
            self.send(ACK, stream, struct.pack(">I", count))
        except ChannelClosed:
            pass

    # ---- ending
    def close(self) -> None:
        self.closed.set()
        with self._cond:
            self._cond.notify_all()
        with self._windows_lock:
            windows, self._windows = list(self._windows.values()), {}
        for window in windows:
            window.kill()


def open_standard_streams() -> tuple[BinaryIO, BinaryIO]:
    """Private copies of standard input and output for the frames; descriptors 0 and 1 then lead to ``/dev/null`` (the copies are close-on-exec, so no child ever holds them)."""
    reader_fd, writer_fd = os.dup(0), os.dup(1)
    null = os.open(os.devnull, os.O_RDWR)
    try:
        os.dup2(null, 0)
        os.dup2(null, 1)
    finally:
        os.close(null)
    return os.fdopen(reader_fd, "rb", buffering=1 << 16), os.fdopen(writer_fd, "wb", buffering=0)


class _Incoming:
    """A response being received: its head, then its data, in order."""

    def __init__(self, stream: int) -> None:
        self.stream = stream
        self.items: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.consumed = 0
        self.unacknowledged = 0
        self.window: Window | None = None
        self.limit: int | None = None            # (an input download whose window the controller confirmed: the most the sender may have unacknowledged)
        self.queued = 0                          # (bytes received and not yet written; guarded by lock)
        self.lock = threading.Lock()

    def put(self, kind: str, value: Any = None) -> None:
        self.items.put((kind, value))


class StdioClient:
    """The same methods as ``ControllerClient`` (``request``, ``get_json``, ``post_json``, ``download``, ``upload``), carried over frames.  There is no certificate and no TLS: the SSH session is
    the machine's identity, and the controller judges the machine on every request."""

    def __init__(self, channel: Channel, *, timeout: float = 30.0) -> None:
        self.channel = channel
        self.timeout = timeout
        self.clock: Callable[[], float] = time.monotonic       # (the progress rule's clock; injectable for tests)
        self._streams: dict[int, _Incoming] = {}
        self._lock = threading.RLock()       # (re-entrant: a signal that ends the session may arrive while this thread holds it)
        self._next = 1
        self.hello: dict[str, Any] | None = None
        self.download_window: int | None = None        # (the per-stream window the controller confirmed for input downloads; None: it did not, the bulk window applies)
        self.hello_seen = threading.Event()
        self.ended = threading.Event()
        self.reason: str | None = None
        self._reader = threading.Thread(target=self._read_loop, name="stdio-reader", daemon=True)

    # ---- life
    def start(self, worker_version: str, *, wait: float = 20.0) -> dict[str, Any]:
        """Start reading, say hello, and wait for the controller's hello (it comes after the controller has judged this machine)."""
        self._reader.start()
        self.channel.send_json(HELLO, 0, {"protocol": PROTOCOL, "role": "worker", "worker_version": worker_version[:64], "download_window_bytes": DOWNLOAD_WINDOW_BYTES})
        if not self.hello_seen.wait(wait) or self.hello is None:
            raise ControllerUnreachable("The controller did not answer the worker's hello; the session is closed.")
        if self.hello.get("error"):
            raise ControllerUnreachable(str((self.hello["error"] or {}).get("message") or "The controller refused this session."))
        if self.hello.get("protocol") != PROTOCOL:
            raise ControllerUnreachable("The controller speaks a protocol this worker does not.")
        confirmed = self.hello.get("download_window_bytes")
        if isinstance(confirmed, int) and not isinstance(confirmed, bool) and 0 < confirmed <= DOWNLOAD_WINDOW_BYTES:
            self.download_window = confirmed
        return self.hello

    def _read_loop(self) -> None:
        try:
            while True:
                frame = self.channel.read_frame()
                if frame is None:
                    self._end("the controller closed the session")
                    return
                kind, number, payload = frame
                if kind == HELLO:
                    self.hello = self.channel.parse_head(payload)
                    self.hello_seen.set()
                elif kind == ACK:
                    self.channel.acknowledged(number, payload)
                elif kind in (RESPONSE, DATA, ABORT):
                    with self._lock:
                        incoming = self._streams.get(number)
                    if incoming is None:
                        continue         # (a stream this side gave up on)
                    if kind == RESPONSE:
                        incoming.put("head", self.channel.parse_head(payload))
                        self.channel.close_window(number)         # (an answer before the body was all sent - a refusal - ends the sending)
                    elif kind == DATA:
                        if incoming.limit is not None:
                            with incoming.lock:
                                incoming.queued += len(payload)
                                overrun = incoming.queued > incoming.limit
                            if overrun:               # (a sender past the window it was given: the stream ends, nothing more is queued)
                                with self._lock:
                                    self._streams.pop(number, None)
                                incoming.put("overrun")
                                with contextlib.suppress(ChannelClosed):
                                    self.channel.send(ABORT, number, b"")
                                continue
                        incoming.put("data", payload)
                    else:
                        incoming.put("abort", payload.decode("utf-8", "replace")[:200])
                        self.channel.close_window(number)
                else:
                    raise FrameError("the controller sent a request to a worker")
        except (ChannelClosed, FrameError) as exc:
            self._end(str(exc))

    def _end(self, reason: str) -> None:
        self.reason = reason
        self.ended.set()
        self.hello_seen.set()
        with self._lock:
            streams = list(self._streams.values())
        for incoming in streams:
            incoming.put("closed", reason)
        self.channel.close()

    # ---- one request
    def _open(self) -> _Incoming:
        with self._lock:
            if self.ended.is_set():
                raise ControllerUnreachable("The SSH session to the controller has ended.")
            number = self._next
            self._next += 2
            incoming = self._streams[number] = _Incoming(number)
        return incoming

    def _forget(self, incoming: _Incoming, *, abort: bool = False) -> None:
        with self._lock:
            self._streams.pop(incoming.stream, None)
        if incoming.window is not None:
            self.channel.close_window(incoming.stream)
        if abort:
            try:
                self.channel.send(ABORT, incoming.stream, b"")
            except ChannelClosed:
                pass

    def _head(self, incoming: _Incoming, timeout: float, *, input_stream: bool = False) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise ControllerUnreachable("The controller did not answer in time.")
            try:
                kind, value = incoming.items.get(timeout=left)
            except queue.Empty:
                raise ControllerUnreachable("The controller did not answer in time.") from None
            if kind == "head":
                return value
            if input_stream and kind == "abort" and value == ACCESS_REMOVED_CODE:
                raise AccessRemovedByController(ACCESS_REMOVED_REASON)
            if kind in ("abort", "closed"):
                raise ControllerUnreachable("The controller ended the request." if kind == "abort" else "The SSH session to the controller has ended.")

    def _data(self, incoming: _Incoming, timeout: float) -> bytes:
        try:
            kind, value = incoming.items.get(timeout=timeout)
        except queue.Empty:
            raise ControllerUnreachable("The controller stopped sending an answer.") from None
        if kind == "data":
            incoming.consumed += len(value)
            incoming.unacknowledged += len(value)
            if incoming.unacknowledged >= ACK_EVERY_BYTES:
                self.channel.acknowledge(incoming.stream, incoming.unacknowledged)
                incoming.unacknowledged = 0
            return value
        raise ControllerUnreachable("The SSH session to the controller has ended." if kind == "closed" else "The controller ended the answer.")

    def _chunk(self, incoming: _Incoming, timeout: float) -> bytes:
        """The next piece of an input download.  Nothing is acknowledged here: the sender is credited only for bytes the worker has written (``_written``)."""
        try:
            kind, value = incoming.items.get(timeout=timeout)
        except queue.Empty:
            raise ControllerUnreachable("The controller stopped sending an answer.") from None
        if kind == "data":
            return value
        if kind == "overrun":
            raise ControllerUnreachable("The controller sent more than the window this worker allowed.")
        if kind == "abort" and value == ACCESS_REMOVED_CODE:          # (FC-PX-11: the controller cut this input because the machine's access was removed; any other or empty reason is not that)
            raise AccessRemovedByController(ACCESS_REMOVED_REASON)
        raise ControllerUnreachable("The SSH session to the controller has ended." if kind == "closed" else "The controller ended the answer.")

    def _written(self, incoming: _Incoming, count: int) -> None:
        with incoming.lock:
            incoming.queued -= count
            incoming.unacknowledged += count
            due = incoming.unacknowledged >= ACK_DOWNLOAD_BYTES
            if due:
                count, incoming.unacknowledged = incoming.unacknowledged, 0
        if due:
            self.channel.acknowledge(incoming.stream, count)

    @staticmethod
    def _request_head(method: str, path: str, headers: Mapping[str, str] | None, length: int) -> dict[str, Any]:
        kept = {key.lower(): str(value) for key, value in (headers or {}).items() if key.lower() in HEAD_HEADERS}
        return {"method": method, "path": path, "headers": kept, "body_bytes": length}

    def request(self, method: str, path: str, *, json_body: Mapping[str, Any] | None = None, body: bytes | None = None, headers: Mapping[str, str] | None = None,
                timeout: float | None = None, limit: int = MAX_JSON_RESPONSE_BYTES) -> Response:
        data = body if body is not None else (json.dumps(json_body, sort_keys=True).encode("utf-8") if json_body is not None else b"")
        wait = timeout or self.timeout
        incoming = self._open()
        try:
            self.channel.send_json(REQUEST, incoming.stream, self._request_head(method, path, headers, len(data)))
            self.channel.send_body(incoming.stream, data)
            head = self._head(incoming, wait)
            length = int(head.get("body_bytes") or 0)
            if length > limit:
                raise ControllerUnreachable("The controller's answer was larger than this worker reads.")
            parts: list[bytes] = []
            while sum(map(len, parts)) < length:
                parts.append(self._data(incoming, wait))
            payload = b"".join(parts)
            if len(payload) != length:
                raise ControllerUnreachable("The controller's answer was not the length it declared.")
            return Response(int(head.get("status") or 0), {str(key).lower(): str(value) for key, value in (head.get("headers") or {}).items()}, payload)
        except ChannelClosed as exc:
            raise ControllerUnreachable(f"The SSH session to the controller has ended ({exc}).") from None
        finally:
            self._forget(incoming)

    def get_json(self, path: str) -> Response:
        return self.request("GET", path)

    def post_json(self, path: str, body: Mapping[str, Any], *, timeout: float | None = None) -> Response:
        return self.request("POST", path, json_body=body, timeout=timeout)

    # ---- bulk
    def download(self, path: str, target: Path, *, expected_sha256: str, expected_bytes: int, max_bytes: int, pair: object = None, cancel: Callable[[], bool] | None = None) -> None:
        """Fetch an input into ``target`` (a new file), checking its length and sha256 as it arrives; nothing partial is left behind.

        ``pair`` is the budget key: the job's repository id, or the job's own key for its packet (None: the one shared fallback pair).  The stream's worst-case hold is reserved from that pair's 1 MiB
        budget before the request is sent (``DownloadWaitEnded`` if ``cancel`` says to stop while it waits for it, ``DownloadWaitTimeout`` past the wait deadline).  With a confirmed window the
        stream's credit is min(window, the granted size): a sender may never have more unacknowledged than the input itself (FC-PX-11 S3: a small packet reserves little)."""
        window = self.download_window
        if window is not None:
            window = min(window, max(0, int(expected_bytes)))
        hold = PAIR_BUDGET_BYTES if window is None else window + MAX_FRAME_BYTES
        with PAIRS.reserve(pair, hold, cancel=cancel):
            self._download(path, target, expected_sha256=expected_sha256, expected_bytes=expected_bytes, max_bytes=max_bytes, limit=window)

    def _download(self, path: str, target: Path, *, expected_sha256: str, expected_bytes: int, max_bytes: int, limit: int | None = None) -> None:
        incoming = self._open()
        incoming.limit = limit
        digest, received = hashlib.sha256(), 0
        try:
            self.channel.send_json(REQUEST, incoming.stream, self._request_head("GET", path, {"accept": "application/octet-stream"}, 0))
            head = self._head(incoming, self.timeout, input_stream=True)
            if int(head.get("status") or 0) != 200:
                if int(head.get("status") or 0) == 409 and 0 <= int(head.get("body_bytes") or 0) <= MAX_JSON_RESPONSE_BYTES:
                    refusal, wanted = b"", int(head.get("body_bytes") or 0)
                    while len(refusal) < wanted:
                        refusal += self._data(incoming, self.timeout)
                    if refusal_is_access_removal(refusal):
                        raise AccessRemovedByController(ACCESS_REMOVED_REASON)
                if int(head.get("status") or 0) == 503 and 0 <= int(head.get("body_bytes") or 0) <= MAX_JSON_RESPONSE_BYTES:
                    # (X2: the retryable busy and its reason; the body is read exactly as the 409's is)
                    refusal, wanted = b"", int(head.get("body_bytes") or 0)
                    while len(refusal) < wanted:
                        refusal += self._data(incoming, self.timeout)
                    busy = refusal_busy(refusal)
                    if busy is not None:
                        raise busy
                raise ControllerUnreachable(f"The controller refused to hand over an input (status {head.get('status')}).")
            declared = int(head.get("body_bytes") if head.get("body_bytes") is not None else -1)
            if declared != expected_bytes or declared > max_bytes:
                raise ControllerUnreachable("An input is not the size the controller granted.")
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(descriptor, "wb", closefd=False) as handle:
                    progress = DownloadProgress(expected_bytes, clock=self.clock)
                    while received < declared:
                        chunk = self._chunk(incoming, self.timeout)
                        received += len(chunk)
                        if received > expected_bytes:
                            raise ControllerUnreachable("An input is longer than the controller granted.")
                        slow = progress.check(received)
                        if slow is not None:            # (FC-PX-11 S3: a drip resets the per-chunk timeout; the rate floor and the total deadline do not reset)
                            raise ControllerUnreachable(f"An input was cut: {slow}.")
                        digest.update(chunk)
                        handle.write(chunk)
                        self._written(incoming, len(chunk))
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                os.close(descriptor)
            if received != expected_bytes or digest.hexdigest() != expected_sha256:
                raise ControllerUnreachable("An input does not match the digest the controller granted.")
        except (OSError, ValueError, ChannelClosed) as exc:
            target.unlink(missing_ok=True)
            if isinstance(exc, ControllerUnreachable):
                raise
            raise ControllerUnreachable(f"An input could not be fetched ({type(exc).__name__}).") from exc
        except ControllerUnreachable:
            target.unlink(missing_ok=True)
            raise
        finally:
            self._forget(incoming, abort=received < expected_bytes)

    def upload(self, path: str, source: Path, *, sha256: str, timeout: float = 900.0) -> Response:
        size = source.stat().st_size
        incoming = self._open()
        incoming.window = self.channel.open_window(incoming.stream)
        try:
            self.channel.send_json(REQUEST, incoming.stream, self._request_head("PUT", path, {"content-length": str(size), "x-content-sha256": sha256, "content-type": "application/octet-stream"}, size))
            try:
                with open(source, "rb") as handle:
                    self.channel.send_bulk(incoming.stream, handle, size, incoming.window)
            except ChannelClosed:
                pass            # (the controller answered - or the session ended - before the whole file was sent: what it said is read next)
            head = self._head(incoming, timeout)
            length = int(head.get("body_bytes") or 0)
            parts: list[bytes] = []
            while sum(map(len, parts)) < length:
                parts.append(self._data(incoming, timeout))
            return Response(int(head.get("status") or 0), {str(key).lower(): str(value) for key, value in (head.get("headers") or {}).items()}, b"".join(parts))
        except (OSError, ValueError, ChannelClosed) as exc:
            raise ControllerUnreachable(f"An upload could not be completed ({type(exc).__name__}).") from exc
        finally:
            self._forget(incoming)
