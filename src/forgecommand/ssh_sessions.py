"""SSH sessions: the controller's side of the SSH fallback (Stage 18c, D-037, D-046).

``serve`` starts one thread for each SSH machine that is not refused or revoked.  The thread keeps one session to its machine: it runs the system's OpenSSH client (``ssh_transport``), waits
for the worker's hello (which proves authentication finished, so the fallback key file, if one was needed, is removed), judges the machine, and then answers the worker's requests exactly as
the TLS listener does, through ``worker_routes`` and ``WorkerService``.  Over the session the poll, heartbeat, fence, activity and report loops of the worker are unchanged.

* **Evidence only.**  A session writes the same evidence rows a listener request writes, in short transactions, and never takes the controller's execution lock.
* **The session is the identity.**  There is no certificate: the thread knows which machine it opened the session to (from its own record), and every request is judged again by
  ``Enrollment.session_machine`` - a machine refused or revoked meanwhile is refused on its very next request and its session is closed, and it is never reconnected.
* **A dropped session** ends the thread's session at once; the worker (which sees the stream end) stops its agent and keeps its work copy, and the controller sets the lease of that
  machine's running jobs to end now, so the existing silent-machine path (retry on another qualified machine, recovered evidence) runs.
* **A changed host key** keeps the session down, in plain words, until an administrator's ``ssh-machine change`` appends a new configuration version.
* **Capped.**  At most 32 sessions; each session answers at most two long and four short requests per approved step at a time, like the listener.
"""
from __future__ import annotations

import contextlib
import io
import json
import logging
import secrets
import struct
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from . import __version__
from . import worker_routes
from .access_fence import ACCESS_REMOVED_CODE, AccessRemoved, ChunkDeadline
from .enrollment import MachineRefused
from .errors import ConductorError
from .key_rules import ssh_key_file_text
from .key_store import KeyUnavailable
from .security import redact_text
from .ssh_transport import (HostKey, KeyFile, SshProblem, SshProcess, alias_of, client_path, explain_failure, minimal_environment, require_modern_client, ssh_command,
                            ssh_directory, sweep_key_files, write_known_hosts)
from .worker.stdio import (ABORT, ACK, DATA, HELLO, PROTOCOL, REQUEST, RESPONSE, CHUNK_BYTES, UNADVERTISED_STEP_BYTES, UNADVERTISED_WINDOW_BYTES, WINDOW_BYTES, Channel, ChannelClosed, ChannelStalled, FrameError, Window)
from .worker_protocol import (MAX_JSON_BODY_BYTES, MAX_LONG_PER_MACHINE_BASE, MAX_SHORT_PER_MACHINE, ProtocolError, parse_json_body)
from .worker_service import WorkerRefusal, WorkerService

LOG = logging.getLogger("forgecommand")
MAX_SESSIONS = 32
MAX_PENDING_REQUESTS = 64           # requests whose bodies have not all arrived; more ends the session
HELLO_SECONDS = 30.0
BODY_SECONDS = 30.0                 # a small request body must arrive within this
TRANSFER_SECONDS = 900.0
MIN_BACKOFF_SECONDS = 5.0
MAX_BACKOFF_SECONDS = 60.0
HEALTHY_SESSION_SECONDS = 30.0      # a session that lasted this long was a real one: the next attempt is not delayed
TOUCH_SECONDS = 5.0
SYNC_SECONDS = 5.0
KEY_FILE_GRACE_SECONDS = 60.0         # a fallback key file younger than this may belong to a connection in progress
PROOF_WAIT_SECONDS = 45.0           # how long a key proof waits for the controller's own session to step aside
PAUSED = "paused for a key check"
WATCH_SECONDS = 1.0                 # how often a session looks for a body that did not arrive in time and for a configuration that changed
NEW_CONFIGURATION = "a new configuration version exists"


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def describe_failure(exc: BaseException) -> tuple[int, dict[str, Any]]:
    """The status and JSON body a failed request is answered with (``worker_routes.describe_failure``); a fault of the controller's own is logged."""
    status, body = worker_routes.describe_failure(exc)
    if status == 500:
        LOG.error("ssh session request failed", exc_info=exc)
    return status, body


@dataclass
class Opened:
    """A started SSH client whose worker has said hello."""

    process: SshProcess
    key_file: KeyFile
    channel: Channel
    config: Any
    hello: dict[str, Any]
    command: list[str]


class ProofPause:
    """A request, kept in a small file in the controller's state folder, that the controller's service leave a machine alone for a while: a key proof needs the machine's one session.  The file
    holds the time it stops mattering, so a proof that crashed cannot keep a machine down; the service looks at it every second and again before each connection."""

    def __init__(self, state_dir: str | Path, machine_id: str) -> None:
        self.state_dir, self.path = Path(state_dir), Path(state_dir) / "ssh" / "pauses" / machine_id

    def request(self, seconds: float) -> None:
        ssh_directory(self.state_dir)
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_text(_iso(datetime.now(UTC) + timedelta(seconds=seconds)), encoding="ascii")
        temporary.replace(self.path)

    def clear(self) -> None:
        with contextlib.suppress(OSError):
            self.path.unlink()

    def active(self) -> bool:
        try:
            return datetime.fromisoformat(self.path.read_text(encoding="ascii").strip()) > datetime.now(UTC)
        except (OSError, ValueError):
            return False


class SshConnector:
    """Starts the SSH client for a machine from its stored configuration and gets as far as the worker's hello.  Used by the sessions, by ``ssh-machine check`` and by the proof of a rotated key."""

    def __init__(self, database: Any, store: Any, keys: Callable[[], Any], state_dir: str | Path, *, client: str | None = None, popen: Callable[..., Any] = subprocess.Popen,
                 use_memory_key: bool = True, hello_seconds: float = HELLO_SECONDS, run: Callable[..., Any] = subprocess.run) -> None:
        self.db, self.store, self.keys, self.state_dir = database, store, keys, Path(state_dir)
        self._client, self._popen, self.use_memory_key, self.hello_seconds, self._run = client, popen, use_memory_key, hello_seconds, run
        self._checked_client: str | None = None

    def client(self) -> str:
        if self._checked_client is None:
            path = client_path(self._client)
            require_modern_client(path, run=self._run)
            self._checked_client = path
        return self._checked_client

    def open(self, machine_id: str, *, secret: Any = None, version: int | None = None, hosts: Any = None) -> Opened:
        """Connect and wait for the worker's hello.  ``secret`` replaces the stored key's value (a rotation proves the new value before it is switched in); ``hosts`` are then the hosts the key is,
        or after the rotation will be, bound to.  Raises ``SshProblem`` with the plain reason (and a stable ``code``) when no session results."""
        stored = self.store.current(machine_id) if version is None else self.store.version(machine_id, version)
        config = stored.config
        client = self.client()
        with contextlib.suppress(Exception):
            sweep_key_files(self.state_dir, older_than=KEY_FILE_GRACE_SECONDS)           # (a key file a crashed run left behind is removed once nothing could still be using it)
        if secret is not None:
            info = self.keys().get(config.key_name)
            if info is None or info.purpose != "ssh":
                raise SshProblem(f"The stored key `{config.key_name}` is not an SSH key, so it is never used to sign in to {machine_id}. Nothing was sent.", "key_unavailable")
            if config.host not in (hosts if hosts is not None else info.hosts):
                raise SshProblem(f"{machine_id} is reached at {config.host}, which is not among the hosts the key `{config.key_name}` is bound to, so nothing was sent.", "key_unavailable")
        if secret is None:
            keys = self.keys()
            refusal = keys.refusal_for_use(config.key_name, config.host, "ssh")
            if refusal is not None:
                raise SshProblem(f"The stored key `{config.key_name}` cannot be used for {machine_id}: {refusal[1]}.", "key_unavailable")
            try:
                secret = keys.resolve(config.key_name, host=config.host, purpose="ssh").value
            except KeyUnavailable as exc:
                raise SshProblem(f"The stored key `{config.key_name}` for {machine_id} could not be read: {str(exc)[:240]}", "key_unavailable") from None
        known_hosts = write_known_hosts(self.state_dir, machine_id, config.host_key)
        key_file = KeyFile(ssh_key_file_text(secret.reveal()), self.state_dir, use_memory=self.use_memory_key)
        command = ssh_command(client, host=config.host, port=config.port, user=config.user, known_hosts=known_hosts, alias=alias_of(machine_id), algorithms=config.host_key.algorithms,
                              identity=key_file.path)
        process: SshProcess | None = None
        try:
            process = SshProcess(command, minimal_environment(self.state_dir), popen=self._popen)
            channel = Channel(io.BufferedReader(process.stdout, 1 << 16), process.stdin)
            timer = threading.Timer(self.hello_seconds, process.terminate)
            timer.daemon = True
            timer.start()
            try:
                frame = channel.read_frame()
            except (ChannelClosed, FrameError) as exc:
                frame = None
                broken = exc
            else:
                broken = None
            finally:
                timer.cancel()
            if frame is None or frame[0] != HELLO or isinstance(broken, FrameError):
                exit_code = process.wait(3.0)
                if isinstance(broken, FrameError) or (frame is not None and frame[0] != HELLO):
                    raise SshProblem(f"{config.host} port {config.port} answered, but not with the worker's hello. The account's shell or login script may be printing text, or the authorized_keys line is not the "
                                     "one `forgecommand ssh-machine authorized-key --print` prints. Look at the machine, then check again.", "not_protocol")
                code, words = explain_failure(redact_text(process.stderr_text()), host=config.host, port=config.port, user=config.user, key_name=config.key_name, exit_code=exit_code, machine_id=machine_id)
                raise SshProblem(words, code)
            try:
                hello = channel.parse_head(frame[2])
            except FrameError:
                raise SshProblem(f"{config.host} port {config.port} sent a hello the controller cannot read, so the session was closed.", "not_protocol") from None
            if hello.get("protocol") != PROTOCOL or hello.get("role") != "worker":
                raise SshProblem(f"The worker on {config.host} speaks a different protocol version than this controller, so the session was closed. Install the same release of "
                                 "forgecommand-worker on the machine.", "protocol")
            key_file.remove()          # the worker's command ran, so the key was accepted: the key is taken away now (a fallback file is deleted, a memory file closed)
            return Opened(process, key_file, channel, stored, hello, command)
        except BaseException:
            if process is not None:
                process.close()
            key_file.close()
            raise

    def prove(self, machine_id: str, secret: Any, *, hosts: Any = None, wait_seconds: float = PROOF_WAIT_SECONDS) -> None:
        """One connect and hello with a key value (a rotation's proof); the session is closed again at once.  A worker serves one session at a time, so while the controller's service holds
        the machine's session the proof asks it to step aside (a durable pause, see ``ProofPause``): the service ends the session, the proof connects, and the service connects again when the
        pause is over."""
        pause = ProofPause(self.state_dir, machine_id)
        pause.request(wait_seconds + 30.0)
        try:
            deadline = time.monotonic() + wait_seconds
            while True:
                try:
                    opened = self.open(machine_id, secret=secret, hosts=hosts)
                    break
                except SshProblem as exc:
                    if exc.code != "busy" or time.monotonic() >= deadline:
                        if exc.code == "busy":
                            raise SshProblem(f"The controller's session to {machine_id} did not end within {int(wait_seconds)} seconds, so the key could not be checked against it. Look at the machine and "
                                             "the controller's log, then try again.", "busy") from None
                        raise
                    time.sleep(0.5)
            opened.channel.close()
            opened.process.close()
            opened.key_file.close()
        finally:
            pause.clear()


class _EitherEvent:
    """An event-like view that is set when any of the events it watches is set (a long wait ends when the controller stops *or* when this one session does)."""

    def __init__(self, *events: threading.Event) -> None:
        self.events = events

    def is_set(self) -> bool:
        return any(event.is_set() for event in self.events)


class _AlreadyAnswered(Exception):
    """The answer to a request was started and then broke off (an ABORT was sent): there is nothing more to say about it."""


def download_window_for(hello: Any) -> tuple[int, int, bool]:
    """The (window, frame step, advertised) an input download is sent under, from the worker's hello: an advertised positive integer ``download_window_bytes`` gives min(it, the bulk window)
    and frames of min(CHUNK_BYTES, window) (a frame is never larger than the whole window); anything else gives UNADVERTISED_WINDOW_BYTES in UNADVERTISED_STEP_BYTES frames (W2c-6)."""
    advertised = hello.get("download_window_bytes") if isinstance(hello, dict) else None
    if isinstance(advertised, int) and not isinstance(advertised, bool) and advertised > 0:
        window = min(WINDOW_BYTES, advertised)
        return window, min(CHUNK_BYTES, window), True
    return UNADVERTISED_WINDOW_BYTES, UNADVERTISED_STEP_BYTES, False


class SessionConnection:
    """The frame loop of one open session: the worker's requests in, the controller's answers out."""

    def __init__(self, opened: Opened, machine_id: str, enrollment: Any, service: WorkerService, *, stopping: threading.Event, on_contact: Callable[[], None] | None = None,
                 should_end: Callable[[], str | None] | None = None, uploads: threading.BoundedSemaphore | None = None) -> None:
        self.opened, self.channel, self.machine_id = opened, opened.channel, machine_id
        self.should_end = should_end            # says why the session must end now (the machine's configuration changed), or None
        self.enrollment, self.service, self.stopping = enrollment, service, stopping
        self.ended = threading.Event()          # set the moment this session is over: what is still waiting for work on it stops offering any
        self.routes = worker_routes.WorkerRoutes(service, stopping=_EitherEvent(stopping, self.ended), uploads=uploads or threading.BoundedSemaphore(8))
        self.on_contact = on_contact or (lambda: None)
        # FC-PX-11 G1 / ECO-D-105 (the controller's half of the stdio bound): the per-download window the worker advertised in its hello, honoured for every input this session sends and echoed in the
        # controller's hello (the worker enforces it as the contract).  Never above the bulk window, never below one byte.  W2c-6: not advertised (or not a positive integer): UNADVERTISED_WINDOW_BYTES
        # (256 KiB, the worker's 1 MiB // 4 share; the largest window such a peer's 256 KiB acknowledgement step can still drive), not the 4 MiB bulk window, so ECO-D-114's 1 MiB per pair holds for
        # four of its streams too; the peer is not refused, and the value is not echoed (the handshake of a peer that did not advertise is unchanged).
        self.download_window, self.download_step, self.download_window_advertised = download_window_for(opened.hello)
        self._pending: dict[int, dict[str, Any]] = {}            # requests whose bodies have not all arrived (guarded by _lock)
        self._active: dict[int, threading.Thread] = {}
        self._outgoing: dict[int, Window] = {}
        self._lock = threading.Lock()
        self._long = 0
        self._short = 0
        self.ended_because: str | None = None
        self.requests_answered = 0
        self.report_answered = threading.Event()

    # ---- the loop
    def greet(self) -> None:
        machine = self.enrollment.session_machine(self.machine_id)          # raises MachineRefused for a refused or revoked machine
        self._machine = machine
        hello: dict[str, Any] = {"protocol": PROTOCOL, "role": "controller", "controller_version": __version__, "machine_id": self.machine_id}
        if self.download_window_advertised:
            hello["download_window_bytes"] = self.download_window
        self.channel.send_json(HELLO, 0, hello)

    def refuse_hello(self, message: str) -> None:
        with contextlib.suppress(ChannelClosed):
            self.channel.send_json(HELLO, 0, {"protocol": PROTOCOL, "role": "controller", "error": {"message": message}})

    def run(self, until: Callable[[], bool] | None = None) -> str:
        """Answer requests until the stream ends, the machine is refused, the controller is stopping or ``until`` says enough.  Returns why it ended."""
        watchdog = threading.Thread(target=self._watch, name="ssh-session-watchdog", daemon=True)
        watchdog.start()
        try:
            while not self.stopping.is_set():
                if until is not None and until():
                    self.ended_because = self.ended_because or "done"
                    break
                try:
                    frame = self.channel.read_frame()
                except ChannelClosed as exc:
                    self.ended_because = self.ended_because or f"the stream could not be read ({exc})"
                    break
                except FrameError as exc:
                    self.ended_because = f"not_protocol: {exc}"
                    break
                if frame is None:
                    self.ended_because = self.ended_because or "the worker closed the session"
                    break
                try:
                    self._frame(*frame)
                except FrameError as exc:
                    self.ended_because = f"not_protocol: {exc}"
                    break
                except MachineRefused as exc:
                    self.ended_because = f"refused: {exc}"
                    break
            else:
                self.ended_because = self.ended_because or "the controller is stopping"
        finally:
            self.close()
            self.opened.process.terminate()          # (the session is over: the SSH client stops, so the worker's side of the stream ends too)
        return self.ended_because or "the session ended"

    def end(self, reason: str) -> None:
        """End the session now: the SSH client is told to stop, so the worker's side of the stream ends too (and the worker stops its agent)."""
        self.ended_because = self.ended_because or reason
        self.ended.set()
        self.channel.close()
        self.opened.process.terminate()

    def close(self) -> None:
        self.ended.set()
        self.channel.close()
        with self._lock:
            windows = list(self._outgoing.values())
            active = [thread for thread in self._active.values() if thread is not threading.current_thread()]
        for window in windows:
            window.kill()
        deadline = time.monotonic() + 3.0
        for thread in active:           # (requests being answered finish or give up before the session's records are closed)
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._lock:
            streams = list(self._pending)
        for stream in streams:
            self._forget(stream)

    def _watch(self) -> None:
        """A request whose body does not arrive in time is dropped (as the listener's receive deadline does); the session ends when the controller's own SSH client does or when its machine's
        configuration changes."""
        while not self.channel.closed.wait(WATCH_SECONDS):
            if self.should_end is not None:
                try:
                    why = self.should_end()
                except Exception:  # noqa: BLE001 - a check that cannot be made leaves the session as it is
                    why = None
                if why:
                    self.end(why)
                    return
            now = time.monotonic()
            with self._lock:
                late = [stream for stream, pending in self._pending.items() if now > pending["deadline"]]
            for stream in late:
                if self._forget(stream):
                    self._reply_error(stream, 408, "timeout", "The request body did not arrive in time.")
            if self.opened.process.poll() is not None:
                self.ended.set()
                self.channel.close()
                return

    # ---- the requests that are waiting for their bodies (every change goes through here, under the lock, so a request is dropped, completed or answered by exactly one thread)
    def _take_pending(self, stream: int) -> dict[str, Any] | None:
        with self._lock:
            return self._pending.pop(stream, None)

    def _forget(self, stream: int) -> bool:
        """Drop a request that will not be answered by a thread of its own: its upload is thrown away and its place (a slot, an upload place) is given back.  True if there was one."""
        pending = self._take_pending(stream)
        if pending is None:
            return False
        receiver = pending.get("receiver")
        if receiver is not None:
            receiver.abort()
        self._give_slot(bool(pending["route"].long)) if pending.get("route") is not None else None
        return True

    # ---- the places a machine may use at once (taken when the request's head arrives, before anything is stored)
    def _take_slot(self, route: worker_routes.Route, machine: dict[str, Any]) -> None:
        with self._lock:
            cap = MAX_LONG_PER_MACHINE_BASE + 2 * max(1, int(machine.get("concurrency") or 1)) if route.long else MAX_SHORT_PER_MACHINE
            held = self._long if route.long else self._short
            if held >= cap:
                raise WorkerRefusal(503, "too_many_connections", f"This machine already has {cap} {'long' if route.long else 'short'} requests open; wait for one to finish and try again.")
            if route.long:
                self._long += 1
            else:
                self._short += 1

    def _give_slot(self, long: bool) -> None:
        with self._lock:
            if long:
                self._long = max(0, self._long - 1)
            else:
                self._short = max(0, self._short - 1)

    # ---- frames
    def _frame(self, kind: int, stream: int, payload: bytes) -> None:
        if kind == ACK:
            self.channel.acknowledged(stream, payload)
            return
        if kind == REQUEST:
            self._request(stream, self.channel.parse_head(payload))
        elif kind == DATA:
            self._data(stream, payload)
        elif kind == ABORT:
            self._forget(stream)
            with self._lock:
                window = self._outgoing.pop(stream, None)
            if window is not None:
                window.kill()
        elif kind == HELLO:
            raise FrameError("a second hello")
        else:
            raise FrameError("the worker sent a response to a controller")

    def _request(self, stream: int, head: dict[str, Any]) -> None:
        method, path = head.get("method"), head.get("path")
        declared = head.get("body_bytes")
        headers = head.get("headers") if isinstance(head.get("headers"), dict) else {}
        with self._lock:
            duplicate = stream in self._pending or stream in self._active
            too_many = len(self._pending) >= MAX_PENDING_REQUESTS
        if duplicate or stream % 2 == 0 or not isinstance(method, str) or not isinstance(path, str) or isinstance(declared, bool) or not isinstance(declared, int) or declared < 0:
            raise FrameError("a request head is not one this protocol allows")
        if too_many:
            raise FrameError("too many requests are open at once")
        pending: dict[str, Any] = {"method": method, "path": path, "headers": headers, "length": declared, "received": 0, "parts": [], "deadline": time.monotonic() + BODY_SECONDS, "receiver": None}
        slot: bool | None = None
        try:
            worker_routes.check_path(path)
            route = worker_routes.classify(method, path)
            machine = self.enrollment.session_machine(self.machine_id)
            self._machine = machine
            if route is None:
                raise WorkerRefusal(404, "not_found", "The controller has no such address." if not self._turned_away(path) else "That address is only for a machine that connects over TLS, not over SSH.")
            worker_routes.check_scope(machine, method, path)
            if route.kind == "renew":
                raise WorkerRefusal(403, "not_over_ssh", "An SSH machine has no certificate to renew: its session is its identity.")
            pending["route"], pending["machine"] = route, machine
            self._take_slot(route, machine)          # (before an upload is opened: the cap holds from the head on, not only once the body is on disk)
            slot = bool(route.long)
            if route.kind == "artifact":
                slot_info = self.routes.artifact_slot(machine, route)
                if declared < 1:
                    raise ProtocolError("An upload needs a Content-Length.")
                digest = self.routes.declared_digest(headers.get("x-content-sha256"))
                pending["receiver"] = self.routes.open_artifact(machine, route, slot_info, declared, digest)
                pending["deadline"] = time.monotonic() + TRANSFER_SECONDS
            elif declared > MAX_JSON_BODY_BYTES:
                raise WorkerRefusal(413, "too_large", f"A request body can be at most {MAX_JSON_BODY_BYTES // 1024} KiB.")
        except MachineRefused as exc:
            if slot is not None:
                self._give_slot(slot)
            self._reply_failure(stream, exc)
            raise
        except Exception as exc:  # noqa: BLE001 - every failure is the answer to this request
            if slot is not None:
                self._give_slot(slot)
            self._reply_failure(stream, exc)
            self._discard(stream)
            return
        with self._lock:
            self._pending[stream] = pending
        if declared == 0:
            self._complete(stream)

    @staticmethod
    def _turned_away(path: str) -> bool:
        return path in ("/worker/v1/ca", "/worker/v1/enroll", "/worker/v1/pod/redeem")

    def _discard(self, stream: int) -> None:
        """A request that was refused at its head: the worker is told to stop sending its body (what still arrives for it is ignored)."""
        with contextlib.suppress(ChannelClosed):
            self.channel.send(ABORT, stream, b"")

    def _data(self, stream: int, payload: bytes) -> None:
        acknowledge = 0
        with self._lock:
            pending = self._pending.get(stream)
            if pending is None:
                return           # (a body we already refused, timed out or were told to stop)
            pending["received"] += len(payload)
            if pending["received"] > pending["length"]:
                raise FrameError("a request body is longer than it declared")
            receiver = pending["receiver"]
            try:
                if receiver is not None:
                    receiver.write(payload)          # (under the lock: the watchdog cannot close the file in the middle of a write)
                    pending["unacknowledged"] = pending.get("unacknowledged", 0) + len(payload)
                    if pending["unacknowledged"] >= 256 * 1024:
                        acknowledge, pending["unacknowledged"] = pending["unacknowledged"], 0
                else:
                    pending["parts"].append(payload)
                complete = pending["received"] == pending["length"]
                failure: BaseException | None = None
            except Exception as exc:  # noqa: BLE001
                complete, failure = False, exc
                self._pending.pop(stream, None)
        if failure is not None:
            receiver and receiver.abort()
            self._give_slot(bool(pending["route"].long))
            self._reply_failure(stream, failure)
            return
        if acknowledge:
            self.channel.acknowledge(stream, acknowledge)
            if pending["received"] % (4 << 20) < 256 * 1024:
                self.enrollment.session_machine(self.machine_id)           # (a machine revoked meanwhile is refused during a long upload, not only at its next request)
        if complete:
            self._complete(stream)

    def _complete(self, stream: int) -> None:
        pending = self._take_pending(stream)
        if pending is None:
            return
        thread = threading.Thread(target=self._answer, args=(stream, pending), name=f"ssh-request-{stream}", daemon=True)
        with self._lock:
            self._active[stream] = thread
        thread.start()

    # ---- answering
    def _answer(self, stream: int, pending: dict[str, Any]) -> None:
        route, machine = pending["route"], pending["machine"]
        try:
            self.on_contact()
            if route.kind == "artifact":
                receiver = pending["receiver"]
                self.enrollment.session_machine(self.machine_id)
                answer = receiver.finish()
                self._reply(stream, 200, answer)
            else:
                body = b"".join(pending["parts"])
                parsed = parse_json_body(body) if body else {}
                if route.kind == "next":
                    answer = self.routes.long_poll(machine, parsed, lambda: self.enrollment.session_machine(self.machine_id))
                elif route.kind == "input":
                    self._send_input(stream, machine, route)
                    return
                else:
                    answer = self.routes.handle_json(machine, route, parsed)
                if route.kind == "report":
                    self.report_answered.set()
                self._reply(stream, 200, answer)
            self.requests_answered += 1
        except MachineRefused as exc:
            self._reply_failure(stream, exc)
            self.end(f"refused: {exc}")
        except (ChannelClosed, _AlreadyAnswered):
            return
        except Exception as exc:  # noqa: BLE001
            receiver = pending.get("receiver")
            if receiver is not None:
                receiver.abort()
            self._reply_failure(stream, exc)
        finally:
            with self._lock:
                self._active.pop(stream, None)
            self._give_slot(bool(route.long))

    def _send_input(self, stream: int, machine: dict[str, Any], route: worker_routes.Route) -> None:
        """FC-PX-11 W2c-3: an ssh/stdio machine's input leaves through ``routes.emit_input``, the same code as the mutual-TLS path (G1 emission mutex, F1 shared fence, epoch / machine-state /
        repository-access re-check before EVERY chunk of at most 1 MiB, a per-chunk deadline).  This method only supplies the sink and, when the stream ends mid-way, cuts it off with an ABORT."""
        window = self.channel.open_window(stream, credit=self.download_window)
        step = self.download_step
        with self._lock:
            self._outgoing[stream] = window
        sink = StdioInputSink(self.channel, stream, window, step)
        try:
            self.routes.emit_input(machine, route, sink, lambda: self.enrollment.session_machine(self.machine_id))
        except ChannelClosed:
            raise
        except BaseException as exc:
            if sink.started:           # the answer is half sent: it is cut off with an ABORT, never answered a second time
                reason = ACCESS_REMOVED_CODE.encode("ascii") if isinstance(exc, AccessRemoved) else b""      # (W2c-4: a cut made by an access removal names it)
                with contextlib.suppress(ChannelClosed):
                    self.channel.send(ABORT, stream, reason)
                if isinstance(exc, MachineRefused):
                    self.end(f"refused: {exc}")
                raise _AlreadyAnswered() from None
            raise
        finally:
            self.channel.close_window(stream)
            with self._lock:
                self._outgoing.pop(stream, None)

    def _reply(self, stream: int, status: int, value: dict[str, Any], headers: dict[str, str] | None = None) -> None:
        body = json.dumps(value, sort_keys=True, default=str).encode("utf-8")
        with contextlib.suppress(ChannelClosed):
            self.channel.send_json(RESPONSE, stream, {"status": status, "headers": {"content-type": "application/json", **(headers or {})}, "body_bytes": len(body)})
            self.channel.send_body(stream, body)

    def _reply_error(self, stream: int, status: int, code: str, message: str) -> None:
        self._reply(stream, status, {"schema_version": "1.0", "error": {"code": code, "message": message}})

    def _reply_failure(self, stream: int, exc: BaseException) -> None:
        status, body = describe_failure(exc)
        self._reply(stream, status, body)


class StdioInputSink:
    """The ssh/stdio transport's side of ``WorkerRoutes.emit_input``: the answer's head, then each chunk as frames of at most ``step`` bytes, each needing window credit first.  A chunk is
    accepted when its frames are queued; the receiver's window (the hello's ``download_window_bytes``) bounds what sits ahead of it.  Every wait ``write`` makes (for credit, and for room in the
    channel's bulk queue) is bounded by ONE limit, the chunk's deadline, shared by every frame of the chunk, so neither a stalled receiver nor a stalled transport (its writer blocked, the queue
    never draining, the channel not closed) can hold the pair fence (FC-PX-11 W2c-5)."""

    def __init__(self, channel: Channel, stream: int, window: Window, step: int) -> None:
        self.channel, self.stream, self.window, self.step = channel, stream, window, step
        self.started = False

    def begin(self, size: int, digest: str) -> None:
        self.channel.send_json(RESPONSE, self.stream, {"status": 200, "headers": {"x-content-sha256": digest, "content-type": "application/octet-stream"}, "body_bytes": size})
        self.started = True

    def write(self, chunk: bytes, deadline: float) -> None:
        limit = time.monotonic() + deadline
        view = memoryview(chunk)
        for start in range(0, len(view), self.step):
            piece = bytes(view[start:start + self.step])
            while self.window.credit < len(piece):        # (only this thread takes credit, so once it is there ``take`` returns at once)
                if self.window.dead:
                    raise ChannelClosed("the stream was ended")
                if time.monotonic() >= limit:
                    raise ChunkDeadline("The machine did not take a chunk in time; the transfer was ended.")
                time.sleep(0.002)
            self.window.take(len(piece))
            try:
                self.channel.send(DATA, self.stream, piece, bulk=True, deadline=limit)
            except ChannelStalled:
                raise ChunkDeadline("The machine did not take a chunk in time; the transfer was ended.") from None


# ================================================================================================= the manager
class _MachineSession(threading.Thread):
    def __init__(self, manager: "SshSessionManager", machine_id: str) -> None:
        super().__init__(name=f"forgecommand-ssh-{machine_id}", daemon=True)
        self.manager, self.machine_id = manager, machine_id
        self.stop_event = threading.Event()
        self.connection: SessionConnection | None = None
        self.blocked_version: int | None = None
        self.state_words = "starting"

    def stop(self) -> None:
        self.stop_event.set()
        connection = self.connection
        if connection is not None:
            connection.end("the controller is stopping" if self.manager.stopping.is_set() else "the machine is no longer one the controller keeps a session to")

    def run(self) -> None:
        manager = self.manager
        delay = 0.0
        try:
            while not self.stop_event.is_set() and not manager.stopping.is_set():
                identity = manager.identity(self.machine_id)
                if identity is None or identity["state"] in ("REFUSED", "REVOKED"):
                    return
                try:
                    stored = manager.store.current(self.machine_id)
                except ConductorError:
                    self.stop_event.wait(SYNC_SECONDS)
                    continue
                if self.blocked_version is not None and stored.version == self.blocked_version:
                    self.stop_event.wait(SYNC_SECONDS)       # a changed host key keeps the session down until a new configuration version exists
                    continue
                if ProofPause(manager.connector.state_dir, self.machine_id).active():
                    self.state_words = "paused while a key is checked against the machine"
                    self.stop_event.wait(1.0)
                    continue
                self.blocked_version = None
                started = time.monotonic()
                code, words = self._session_once(stored)
                lasted = time.monotonic() - started
                if code in ("host_key_changed",):
                    self.blocked_version = stored.version
                    delay = 0.0
                    continue
                if code in ("new_configuration", "paused"):
                    delay = 0.0
                    continue
                if code in ("refused",):
                    return
                delay = 0.0 if lasted >= HEALTHY_SESSION_SECONDS else min(MAX_BACKOFF_SECONDS, max(MIN_BACKOFF_SECONDS, delay * 2 or MIN_BACKOFF_SECONDS))
                self.state_words = f"waiting {int(delay)} seconds before it connects again" if delay else "reconnecting"
                self.stop_event.wait(delay)
        except Exception:  # noqa: BLE001 - one machine's session never takes the controller down
            LOG.exception("ssh session thread for %s failed", self.machine_id)

    def _session_once(self, stored: Any) -> tuple[str, str]:
        manager = self.manager
        session_id = "s-" + secrets.token_hex(8)
        try:
            opened = manager.connector.open(self.machine_id, version=stored.version)
        except SshProblem as exc:
            manager.record_failure(self.machine_id, stored.version, session_id, f"{exc.code}: {exc}")
            self.state_words = str(exc)[:200]
            return exc.code, str(exc)
        except Exception as exc:  # noqa: BLE001
            manager.record_failure(self.machine_id, stored.version, session_id, f"failed: {type(exc).__name__}")
            return "failed", type(exc).__name__
        def newer() -> str | None:
            # A session vouches for the configuration it was opened with (its host, port, user, key and pinned host key).  A newer version is proved over its own connection, so this one ends.
            if ProofPause(manager.connector.state_dir, self.machine_id).active():
                return PAUSED
            current = manager.store.current(self.machine_id).version
            return None if current == stored.version else f"{NEW_CONFIGURATION} (version {current}; this session was opened with version {stored.version})"
        connection = SessionConnection(opened, self.machine_id, manager.enrollment, manager.service, stopping=self.stop_event, on_contact=lambda: manager.touch(session_id), should_end=newer,
                                       uploads=manager.uploads)
        self.connection = connection
        try:
            try:
                connection.greet()
            except MachineRefused as exc:
                connection.refuse_hello(str(exc))
                connection.close()
                manager.record_failure(self.machine_id, stored.version, session_id, f"refused: {exc}")
                return "refused", str(exc)
            manager.record_start(self.machine_id, stored.version, session_id, str(opened.hello.get("worker_version") or "")[:64])
            self.state_words = "connected"
            reason = connection.run()
            code = reason.split(":", 1)[0] if reason.startswith(("refused", "not_protocol")) else "new_configuration" if reason.startswith(NEW_CONFIGURATION) else "paused" if reason == PAUSED else "ended"
            if reason.startswith("the worker closed") or reason.startswith("the stream could not be read"):
                text = redact_text(opened.process.stderr_text()).strip()
                if text:
                    reason = f"{reason} ({' '.join(text.split())[:160]})"
            manager.record_end(self.machine_id, session_id, reason)
            self.state_words = f"the last session ended: {reason[:160]}"
            return code, reason
        finally:
            self.connection = None
            opened.process.close()
            opened.key_file.close()


class SshSessionManager:
    """The sessions of one controller: ``sync`` starts a thread for each SSH machine that is not refused or revoked (up to 32) and stops the threads of those that are."""

    def __init__(self, database: Any, enrollment: Any, service: WorkerService, store: Any, connector: SshConnector, *, clock: Callable[[], datetime] | None = None,
                 max_sessions: int = MAX_SESSIONS) -> None:
        self.db, self.enrollment, self.service, self.store, self.connector = database, enrollment, service, store, connector
        self._clock = clock or (lambda: datetime.now(UTC))
        self.stopping = threading.Event()
        self.uploads = threading.BoundedSemaphore(8)            # one bound for the uploads of all sessions together, as the listener has
        self.threads: dict[str, _MachineSession] = {}
        self.max_sessions = max_sessions
        self._touched: dict[str, float] = {}
        self._lock = threading.Lock()

    # ---- life
    def identity(self, machine_id: str) -> Any:
        rows = self.db.query("SELECT state FROM machine_identities WHERE machine_id=? AND kind='SSH'", (machine_id,))
        return rows[0] if rows else None

    def sync(self) -> list[str]:
        """Start and stop session threads to match the machines.  Returns the ids that are running."""
        wanted = [str(row["machine_id"]) for row in self.db.query("SELECT machine_id FROM machine_identities WHERE kind='SSH' AND state IN ('QUARANTINED','APPROVED') ORDER BY enrolled_at, machine_id")]
        with self._lock:
            for machine_id, thread in list(self.threads.items()):
                if machine_id not in wanted or not thread.is_alive():
                    thread.stop()
                    self.threads.pop(machine_id, None)
            for machine_id in wanted[: self.max_sessions]:
                if machine_id not in self.threads:
                    thread = self.threads[machine_id] = _MachineSession(self, machine_id)
                    thread.start()
            return sorted(self.threads)

    def stop(self) -> None:
        self.stopping.set()
        with self._lock:
            threads = list(self.threads.values())
            self.threads.clear()
        for thread in threads:
            thread.stop()
        for thread in threads:
            thread.join(timeout=5.0)

    def state_of(self, machine_id: str) -> str | None:
        with self._lock:
            thread = self.threads.get(machine_id)
        return None if thread is None else thread.state_words

    # ---- the record of sessions (evidence about the connection, never about a step)
    def _stamp(self) -> str:
        return _iso(self._clock())

    def record_start(self, machine_id: str, version: int, session_id: str, worker_version: str) -> None:
        stamp = self._stamp()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO ssh_sessions(session_id,machine_id,config_version,state,started_at,last_contact_at,worker_version) VALUES(?,?,?,?,?,?,?)",
                               (session_id, machine_id, version, "CONNECTED", stamp, stamp, worker_version or None))
        self.mark_ended_others(machine_id, session_id, "a newer session started")

    def mark_ended_others(self, machine_id: str, keep: str, why: str) -> None:
        try:
            with self.db.transaction() as connection:
                connection.execute("UPDATE ssh_sessions SET state='ENDED',ended_at=?,end_reason=? WHERE machine_id=? AND state='CONNECTED' AND session_id<>?", (self._stamp(), why, machine_id, keep))
        except Exception:  # noqa: BLE001
            LOG.debug("old session rows could not be closed", exc_info=True)

    def touch(self, session_id: str) -> None:
        now = time.monotonic()
        if now - self._touched.get(session_id, 0.0) < TOUCH_SECONDS:
            return
        self._touched[session_id] = now
        if len(self._touched) > 256:
            self._touched = {key: value for key, value in self._touched.items() if now - value < 60}
        with contextlib.suppress(Exception):
            with self.db.transaction() as connection:
                connection.execute("UPDATE ssh_sessions SET last_contact_at=? WHERE session_id=? AND state='CONNECTED'", (self._stamp(), session_id))

    def record_end(self, machine_id: str, session_id: str, reason: str) -> None:
        stamp = self._stamp()
        try:
            with self.db.transaction() as connection:
                connection.execute("UPDATE ssh_sessions SET state='ENDED',ended_at=?,end_reason=? WHERE session_id=? AND state='CONNECTED'", (stamp, redact_text(reason)[:400], session_id))
                # The worker stops its agent the moment the stream ends.  What the controller holds for the machine is therefore no longer being worked on: its running jobs' leases end now, so the
                # silent-machine path (a retry on another qualified machine, the late work kept as recovered evidence) starts at once.
                connection.execute("UPDATE worker_jobs SET lease_expires_at=? WHERE machine_id=? AND state IN ('GRANTED','ACCEPTED') AND (lease_expires_at IS NULL OR lease_expires_at>?)",
                                   (stamp, machine_id, stamp))
        except Exception:  # noqa: BLE001
            LOG.warning("the end of an SSH session could not be recorded for %s", machine_id)

    def record_failure(self, machine_id: str, version: int, session_id: str, reason: str) -> None:
        """A connection that never became a session.  Written when the words differ from the last record (a machine that stays unreachable does not fill the table)."""
        text = redact_text(reason)[:400]
        try:
            last = self.db.query("SELECT state,end_reason FROM ssh_sessions WHERE machine_id=? ORDER BY started_at DESC, rowid DESC LIMIT 1", (machine_id,))
            if last and last[0]["state"] == "FAILED" and last[0]["end_reason"] == text:
                return
            stamp = self._stamp()
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO ssh_sessions(session_id,machine_id,config_version,state,started_at,ended_at,end_reason) VALUES(?,?,?,?,?,?,?)",
                                   (session_id, machine_id, version, "FAILED", stamp, stamp, text))
        except Exception:  # noqa: BLE001
            LOG.warning("a failed SSH connection could not be recorded for %s", machine_id)


def latest_session(database: Any, machine_id: str) -> dict[str, Any] | None:
    rows = database.query("SELECT * FROM ssh_sessions WHERE machine_id=? ORDER BY started_at DESC, rowid DESC LIMIT 1", (machine_id,))
    return dict(rows[0]) if rows else None


def session_is_live(database: Any, machine_id: str, *, now: datetime, within: int = 90, version: int | None = None) -> bool:
    """Whether a session is open to the machine now (in this or another controller process), from the last contact the record shows.  With ``version``, only a session that was opened with
    that configuration version counts: a session proves the configuration it was opened with and no other."""
    row = latest_session(database, machine_id)
    if row is None or row["state"] != "CONNECTED" or not row["last_contact_at"]:
        return False
    if version is not None and row["config_version"] != version:
        return False
    return datetime.fromisoformat(str(row["last_contact_at"])) >= now.astimezone(UTC) - timedelta(seconds=within)
