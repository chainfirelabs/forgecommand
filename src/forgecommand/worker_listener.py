"""The worker listener (Stage 18a, D-037, D-043): the one door machines connect through.

* **Off by default.**  It exists only when ``serve`` is given ``--worker-listen HOST:PORT`` (and the names the controller's certificate carries).  It is a separate listener: the
  dashboard's gateway does not proxy it, and it shares no route, no port and no credential with the dashboard.
* **TLS 1.3, and mutual.**  A client certificate is optional only for ``GET /worker/v1/ca``, ``POST /worker/v1/enroll`` and ``POST /worker/v1/pod/redeem`` (a machine, or a Kubernetes pod
  with its one-use token, has no certificate yet).  A pod's **job certificate** may use that one job's routes and nothing else; its limits are kept per job.  Every other route
  needs a certificate whose sha256 is the current one of a machine that is not refused or revoked; that is checked in the controller's database on **every** request, so a revoked
  certificate is refused on its next request even though it still chains to the authority.
* **Bounded.**  Two connections per machine, 32 in all, eight uploads at once, JSON bodies up to 64 KiB, artifacts with a declared length, a sha256 and a cap, and a receive deadline on
  every request.
* **No authority over the controller.**  Handlers call ``WorkerService``, which writes evidence rows in short transactions; they never take the controller's execution lock.
"""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import threading
import time
from collections import OrderedDict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from .access_fence import AccessRemoved, ChunkDeadline
from .enrollment import MachineRefused
from .errors import ConductorError
from .machine_ca import MachineAuthority
from . import worker_protocol, worker_routes
from .worker_protocol import (CANDIDATE_HANDSHAKE_SECONDS, MAX_CANDIDATES, KNOWN_SOURCE_SECONDS, MAX_LONG_PER_MACHINE_BASE, MAX_PRE_AUTH_PER_SOURCE, MAX_PRE_AUTH_TOTAL, MAX_SHORT_PER_MACHINE, MAX_CONNECTIONS_TOTAL, MAX_JSON_BODY_BYTES, MAX_UPLOADS_AT_ONCE, ProtocolError, parse_json_body)
from .worker_service import WorkerRefusal, WorkerService

LOG = logging.getLogger("forgecommand")
HANDSHAKE_SECONDS = 10.0
REQUEST_SECONDS = 10.0          # a small request must arrive within this
TRANSFER_SECONDS = 900.0        # an input or an upload may take this long in all
POLL_STEP_SECONDS = 0.5
ENROLL_FAILURES_PER_WINDOW = 10
ENROLL_WINDOW_SECONDS = 300.0
#: A pod's token is 256 random bits, so guessing one is hopeless; the limit only keeps junk from filling the controller's attention.  It is its own limit, apart from enrollment, and counts
#: only credentials the controller does not know (401) or requests that are not well formed (400): never a refusal that is the cluster's slowness (503), a spent or void token, or a
#: step that has moved on, because many pods of a cluster arrive from one translated address.
REDEEM_FAILURES_PER_WINDOW = 60
REDEEM_PATH = worker_protocol.REDEEM_PATH
#: Known stamps (see ``_Server.verify_request``) are bounded when one is made, not when a connection arrives: a certificate may hold stamps at this many addresses, and the table at most
#: this many in all.  Past a bound the soonest-ending stamp goes (expired ones first).
MAX_KNOWN_ADDRESSES_PER_CERTIFICATE = 4
MAX_KNOWN_STAMPS = 1024
_REFUSALS = worker_routes.REFUSALS


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def parse_worker_listen(value: str, *, allow_unspecified: bool = False) -> tuple[str, int]:
    """``HOST:PORT`` with a literal address (no name lookups).  Binding every interface needs an explicit opt-in; the traffic is TLS 1.3 with a client certificate either way."""
    text = str(value).strip()
    host, separator, port_text = text.rpartition(":")
    if not separator or not port_text.isdigit() or not 0 <= int(port_text) <= 65535:
        raise ConductorError("--worker-listen needs HOST:PORT with a literal address, for example 192.0.2.10:9443 or [2001:db8::10]:9443.")
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if "%" in host:
        raise ConductorError("--worker-listen takes an address without a scope id (no %name); use the plain address.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ConductorError("--worker-listen host must be a literal IP address; names are not resolved, so a typo cannot silently expose the listener.") from exc
    if address.is_unspecified and not allow_unspecified:
        raise ConductorError(f"--worker-listen {host} would accept worker connections on every network interface. Bind the one address your workers use, "
                             "or add --worker-allow-unspecified-bind if this machine's network is already isolated.")
    if address.is_multicast:
        raise ConductorError("--worker-listen cannot be a multicast address.")
    return host, int(port_text)


def _stamp_known(known: dict[str, dict[str, float]], address: str, certificate: str, expires: float, now: float) -> None:
    """Record that ``certificate`` was accepted at ``address`` until ``expires``, and keep the table inside its bounds (the caller holds the lock).  A certificate holds at most
    ``MAX_KNOWN_ADDRESSES_PER_CERTIFICATE`` addresses (its soonest-ending stamp elsewhere goes first), and the table at most ``MAX_KNOWN_STAMPS`` stamps (ended ones go, then the soonest-ending)."""
    known.setdefault(address, {})[certificate] = expires
    held = sorted((stamps[certificate], other) for other, stamps in known.items() if certificate in stamps and other != address)
    while len(held) >= MAX_KNOWN_ADDRESSES_PER_CERTIFICATE:
        _, other = held.pop(0)
        _drop_known(known, other, certificate)
    total = sum(len(stamps) for stamps in known.values())
    if total > MAX_KNOWN_STAMPS:
        for other in list(known):
            for sha in [sha for sha, end in known[other].items() if end <= now and not (other == address and sha == certificate)]:
                _drop_known(known, other, sha)
        stamps = sorted((end, other, sha) for other, entries in known.items() for sha, end in entries.items() if not (other == address and sha == certificate))
        total = sum(len(entries) for entries in known.values())
        for _, other, sha in stamps:
            if total <= MAX_KNOWN_STAMPS:
                break
            _drop_known(known, other, sha)
            total -= 1


def _drop_known(known: dict[str, dict[str, float]], address: str, certificate: str) -> None:
    stamps = known.get(address)
    if stamps is not None:
        stamps.pop(certificate, None)
        if not stamps:
            known.pop(address, None)


def _throttle_key(address: str) -> str:
    """The network a connection is counted under before it has shown a certificate, and the key of both failure trackers.  An IPv4 address counts as itself (a /24 is often a whole
    site, and one mistyped code would make every worker there wait).  An IPv4-mapped IPv6 address counts as its IPv4.  Any other IPv6 address counts as its /64, because one host
    or one customer usually holds a whole /64 and can pick any address in it.  A zone (``%eth0``) is dropped.  Text that is not an address counts as itself; this never raises."""
    text = address.split("%", 1)[0]
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return address
    if isinstance(parsed, ipaddress.IPv6Address):
        if parsed.ipv4_mapped is not None:
            return str(parsed.ipv4_mapped)
        return str(ipaddress.ip_network(f"{parsed}/64", strict=False))
    return str(parsed)


def _candidate_key(address: str) -> str:
    """The network a candidate (FC-37.7c) is counted and barred under: an IPv4 address as itself, an IPv4-mapped IPv6 address as its IPv4, any other IPv6 address as its /48 (a /64 is cheap
    to vary within one allocation).  A zone is dropped.  Text that is not an address counts as itself; this never raises."""
    text = address.split("%", 1)[0]
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return address
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is None:
        return str(ipaddress.ip_network(f"{parsed}/48", strict=False))
    return _throttle_key(address)


X509_V_FLAG_NO_CHECK_TIME = 0x200000      # (OpenSSL: skip the validity-period check of the peer chain; every certificate use is judged by the database)


class _Tracker:
    """Failed attempts per throttle key (see ``_throttle_key``): too many in a few minutes and that key waits.  Only a failure counts as activity.  The table holds at most 4096 keys;
    past that the key that has gone longest without a failure is forgotten, one at a time, so a flood of other keys can never reset the count of a key that is failing now.  What it bounds
    is the failures of each network, nothing more: a network forgotten after 4096 newer ones starts again from zero.  Total work is bounded elsewhere, by the counts of unauthenticated
    connections (4 per network, 16 in all).  There is deliberately no overflow bucket or global failure counter, because either would let anyone with enough addresses make every enrollment wait."""

    def __init__(self, clock=time.monotonic, *, failures_per_window: int = ENROLL_FAILURES_PER_WINDOW) -> None:
        self._clock, self._lock = clock, threading.Lock()
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._limit = failures_per_window

    def wait_seconds(self, source: str) -> int:
        """Seconds this key must wait (0 if none).  Reading neither adds a key nor changes the order."""
        with self._lock:
            queue = self._failures.get(source)
            if queue is None:
                return 0
            now = self._clock()
            while queue and now - queue[0] > ENROLL_WINDOW_SECONDS:
                queue.popleft()
            if not queue:
                self._failures.pop(source, None)
                return 0
            return int(ENROLL_WINDOW_SECONDS - (now - queue[0])) + 1 if len(queue) >= self._limit else 0

    def failed(self, source: str) -> None:
        with self._lock:
            while len(self._failures) >= 4096 and source not in self._failures:
                self._failures.popitem(last=False)      # (the key quiet longest is forgotten first, never everyone at once)
            queue = self._failures.setdefault(source, deque())
            queue.append(self._clock())
            self._failures.move_to_end(source)


def _admit_candidate(limits: dict[str, Any], request, source: str) -> bool:
    """FC-37.7c (the caller holds ``limits["lock"]``; ``total`` is already below its limit): a connection that is not ``known`` and was refused only by the unauthenticated counts may be a
    *candidate*, taken from the reserved share: at most ``MAX_CANDIDATES`` in all, one per candidate network, and none for a network barred by an earlier candidate that closed without
    promotion.  A candidate counts in ``total`` and ``candidates``, never in ``unauth``.  Its certificate is vetted right after the handshake; it is promoted by its first accepted request."""
    bar = limits.get("candidate_bar")
    networks = limits.get("candidate_networks")
    if bar is None or networks is None:
        return False        # (unknown state fails closed)
    network = _candidate_key(source)
    if limits.get("candidates", 0) >= MAX_CANDIDATES or network in networks or bar.wait_seconds(network) > 0:
        return False
    try:
        request._fc_candidate = network
    except AttributeError:
        return False
    limits["total"] += 1
    limits["candidates"] = limits.get("candidates", 0) + 1
    networks[network] = networks.get(network, 0) + 1
    return True


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, address, handler, context: ssl.SSLContext, limits: dict[str, Any]) -> None:
        self.tls_context = context
        self.limits = limits
        family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        self.address_family = family
        super().__init__(address, handler)

    def get_request(self):
        raw, address = super().get_request()
        try:
            return self.tls_context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False), address
        except (ssl.SSLError, OSError):
            raw.close()
            raise OSError("the connection could not start TLS")

    def verify_request(self, request, client_address) -> bool:
        """Count a connection before its handshake.  Until a request on it carries a certificate that ``enrollment.authenticate`` accepts, it is *unauthenticated*: a network (an IPv4
        address, or an IPv6 /64: ``_throttle_key``) may hold only a few such connections and all of them together may take only part of the 32, so half-open handshakes cannot lock the
        machines out.  A certificate that merely chains to the
        authority at the handshake proves nothing here (a revoked, superseded or unknown one chains too).  An exact address with an accepted certificate on a request in the last ten minutes
        may use the reserved share (the count it is held to is still its network's); ``known`` holds, for each such exact address, each certificate that earned it and when that ends (an ended stamp is not known).  This only reads ``known``: the stamps are bounded when one is made."""
        source = client_address[0] if client_address else "?"
        key = _throttle_key(source)
        now = time.monotonic()
        with self.limits["lock"]:
            known = any(end > now for end in self.limits["known"].get(source, {}).values())
            if self.limits["total"] >= MAX_CONNECTIONS_TOTAL:
                return False
            full = (self.limits["unauth_by_source"].get(key, 0) >= (16 if known else MAX_PRE_AUTH_PER_SOURCE)
                    or (not known and self.limits["unauth"] >= MAX_PRE_AUTH_TOTAL))
            if full:
                return _admit_candidate(self.limits, request, source) if not known else False
            self.limits["total"] += 1
            self.limits["unauth"] += 1
            self.limits["unauth_by_source"][key] = self.limits["unauth_by_source"].get(key, 0) + 1
        return True

    def handle_error(self, request, client_address) -> None:   # a broken connection is not worth a stack trace
        LOG.debug("worker listener connection error from %s", client_address[0] if client_address else "?")


# FC-PX-11 G1 / ECO-D-105 (the controller's half of the receive bound): the send buffer of a connection that carries an input.  Left to the kernel it autotunes to megabytes on loopback and a fast
# path, and 2.2 to 2.6 MB sat ahead of the commit in it.  The worker (worker/client.py CONTROLLER_SNDBUF_BYTES) reserves its share of the pair's 1 MiB on exactly this number, so the two are one
# contract: change both together.  The kernel reports twice the value set (Linux), which both sides measure rather than assume.
INPUT_SNDBUF_BYTES = 32 * 1024


class TlsInputSink:
    """The mutual-TLS transport's side of ``WorkerRoutes.emit_input``: the answer's head, then each chunk written to the connection under a socket deadline (a stalled receiver ends the stream)."""

    def __init__(self, handler: BaseHTTPRequestHandler, received: Callable[[float], None] | None = None) -> None:
        self.handler = handler
        self.received = received      # (the handler's own "a transfer is under way" hook: it stretches the connection's deadline)
        self.started = False
        self.send_buffer: int | None = None       # (the effective SO_SNDBUF of this input's connection, read back: what the kernel really gave)

    def begin(self, size: int, digest: str) -> None:
        handler = self.handler
        # before the head: from here on this connection can hold at most this (plus the one emission in hand) between "sent" and "received", the pair emission mutex being held until each send has returned
        with contextlib.suppress(OSError):
            handler.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, INPUT_SNDBUF_BYTES)
            self.send_buffer = int(handler.connection.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF))
        if self.received is not None:
            self.received(TRANSFER_SECONDS)
        handler.send_response(HTTPStatus.OK)
        handler.send_header("Content-Type", "application/octet-stream")
        handler.send_header("Content-Length", str(size))
        handler.send_header("X-Content-SHA256", digest)
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        self.started = True

    def write(self, chunk: bytes, deadline: float) -> None:
        connection = self.handler.connection
        previous = connection.gettimeout()
        limit = time.monotonic() + deadline
        connection.settimeout(deadline)
        try:
            self.handler.wfile.write(chunk)
            # "accepted by the transport" means the peer's TCP stack has the chunk, not that the kernel queued it: wait for the send queue to drain, so the controller never has more than this one
            # chunk in flight for the pair (ECO-D-105).  Where the queue cannot be read (not Linux) the write itself is the acceptance.
            while unsent_bytes(connection) > 0:
                if time.monotonic() >= limit:
                    raise ChunkDeadline("The machine did not take a chunk in time; the transfer was ended.")
                time.sleep(0.005)
        except (TimeoutError, socket.timeout) as exc:
            raise ChunkDeadline("The machine did not take a chunk in time; the transfer was ended.") from exc
        finally:
            with contextlib.suppress(OSError):
                connection.settimeout(previous)


def unsent_bytes(connection: socket.socket) -> int:
    """Bytes still in the connection's send queue (written but not yet acknowledged by the peer's TCP stack); 0 when the system cannot say."""
    try:
        import fcntl
        import struct
        import termios
        return int(struct.unpack("i", fcntl.ioctl(connection.fileno(), termios.TIOCOUTQ, struct.pack("i", 0)))[0])
    except (OSError, ImportError, ValueError, AttributeError):
        return 0


def make_handler(service: WorkerService, enrollment: Any, authority: MachineAuthority, limits: dict[str, Any], tracker: _Tracker, stopping: threading.Event, uploads: threading.BoundedSemaphore, redeem_tracker: _Tracker | None = None):
    redeem_tracker = redeem_tracker or _Tracker(failures_per_window=REDEEM_FAILURES_PER_WINDOW)
    routes = worker_routes.WorkerRoutes(service, stopping=stopping, uploads=uploads)

    class Handler(BaseHTTPRequestHandler):
        server_version = ""
        sys_version = ""
        protocol_version = "HTTP/1.0"   # one request per connection: the connection limits stay simple and a long poll cannot be confused with a later request
        timeout = REQUEST_SECONDS

        def setup(self) -> None:
            super().setup()
            self._machine_id: str | None = None
            self._machine_kind = "short"
            self._certificate: str | None = None
            self._authenticated = False
            self._source = self.client_address[0] if self.client_address else "?"      # (the exact address: evidence, and the key of ``known``)
            self._throttle = _throttle_key(self._source)      # (the network it is counted under: the same key ``verify_request`` incremented)
            marked = getattr(self.connection, "_fc_candidate", None)
            self._candidate: str | None = marked if isinstance(marked, str) else None      # (the candidate network, while this connection holds a candidate slot)
            self._receive = threading.Timer(REQUEST_SECONDS, self._expire)
            self._receive.daemon = True
            self._receive.start()
            try:
                self.connection.settimeout(CANDIDATE_HANDSHAKE_SECONDS if self._candidate else HANDSHAKE_SECONDS)
                self.connection.do_handshake()
                der = self.connection.getpeercert(binary_form=True)
                self._certificate = hashlib.sha256(der).hexdigest() if der else None      # (only what the peer showed: the database judges it, on a request, in ``_machine``)
                if self._candidate:
                    # Vetting (FC-37.7c): no certificate is closed with no database read; otherwise the read-only ``standing`` must accept it.  Passing authenticates nothing.
                    if not self._certificate:
                        raise ValueError("a candidate needs a certificate")
                    enrollment.standing(self._certificate)
            except Exception:   # (a handshake failure, a refusal, or anything unexpected: closed before a byte of request is read)
                self._receive.cancel()
                self._handshake_failed = True
                return
            self._handshake_failed = False
            self.connection.settimeout(REQUEST_SECONDS)

        def _became_authenticated(self) -> None:
            """``enrollment.authenticate`` accepted this connection's certificate on a request (called from ``_machine`` and nowhere else): the connection no longer counts against the
            unauthenticated limits, and its address is known for ``KNOWN_SOURCE_SECONDS``, stamped with the certificate that earned it.  Idempotent."""
            with limits["lock"]:
                if not self._authenticated and self._certificate:
                    self._authenticated = True
                    if self._candidate is not None:
                        self._release_candidate()      # (a candidate holds no unauthenticated count: promotion frees its candidate slot instead)
                    else:
                        limits["unauth"] -= 1
                        left = limits["unauth_by_source"].get(self._throttle, 1) - 1
                        if left > 0:
                            limits["unauth_by_source"][self._throttle] = left
                        else:
                            limits["unauth_by_source"].pop(self._throttle, None)
                    now = time.monotonic()
                    _stamp_known(limits["known"], self._source, self._certificate, now + KNOWN_SOURCE_SECONDS, now)

        def _release_candidate(self) -> None:
            """Give back this connection's candidate slot (the caller holds ``limits["lock"]``).  Idempotent."""
            network, self._candidate = self._candidate, None
            if network is None:
                return
            limits["candidates"] -= 1
            networks = limits["candidate_networks"]
            networks[network] = networks.get(network, 1) - 1
            if networks[network] <= 0:
                networks.pop(network, None)

        def _forget_refused(self) -> None:
            """A request was refused: the address loses its reserved share only if the stamp is this same certificate (a dead certificate cannot clear a healthy neighbour's stamp)."""
            with limits["lock"]:
                if self._certificate:
                    _drop_known(limits["known"], self._source, self._certificate)

        def _authenticate_again(self) -> dict[str, Any]:
            """Every check of the certificate against the controller's records goes through here: a refusal takes this certificate's stamp away before it is raised again."""
            try:
                return enrollment.authenticate(self._certificate)
            except MachineRefused:
                self._forget_refused()
                raise

        def _expire(self) -> None:
            with contextlib.suppress(OSError):
                self.connection.shutdown(socket.SHUT_RDWR)

        def _received(self, seconds: float | None = None) -> None:
            """The request (headers and, for a small one, the body) has arrived: stop the receive deadline, or move it for a transfer."""
            self._receive.cancel()
            if seconds is not None:
                self._receive = threading.Timer(seconds, self._expire)
                self._receive.daemon = True
                self._receive.start()

        def handle(self) -> None:
            if getattr(self, "_handshake_failed", True):
                self.close_connection = True
                return
            try:
                super().handle()
            except (OSError, ssl.SSLError):
                self.close_connection = True

        def finish(self) -> None:
            with contextlib.suppress(Exception):
                self._receive.cancel()
            try:
                super().finish()
            except (OSError, ssl.SSLError):
                pass
            finally:
                unpromoted = getattr(self, "_candidate", None)
                with limits["lock"]:
                    limits["total"] -= 1
                    if getattr(self, "_candidate", None) is not None:
                        self._release_candidate()
                    elif not self._authenticated:
                        limits["unauth"] -= 1
                        left = limits["unauth_by_source"].get(self._throttle, 1) - 1
                        if left > 0:
                            limits["unauth_by_source"][self._throttle] = left
                        else:
                            limits["unauth_by_source"].pop(self._throttle, None)
                    if self._machine_id is not None:
                        held = limits[self._machine_kind]
                        held[self._machine_id] = held.get(self._machine_id, 1) - 1
                        if held[self._machine_id] <= 0:
                            held.pop(self._machine_id, None)
                if unpromoted is not None:
                    limits["candidate_bar"].failed(unpromoted)      # (a candidate that closed without promotion bars its network for the window; the normal path is never barred)

        # ---- answers
        def _send(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8", extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, value: dict[str, Any], status: int = HTTPStatus.OK, extra: dict[str, str] | None = None) -> None:
            self._send(status, json.dumps(value, sort_keys=True, default=str).encode("utf-8"), extra=extra)

        def _error(self, status: int, code: str, message: str, extra: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> None:
            self._json({"schema_version": "1.0", "error": {"code": code, "message": message, **(extra or {})}}, status, headers)

        def log_message(self, format: str, *args: object) -> None:   # no request line is ever logged (paths carry job ids; bodies never)
            return

        # ---- authentication, on every request
        def _machine(self, kind: str = "short") -> dict[str, Any] | None:
            try:
                machine = self._authenticate_again()
            except MachineRefused as exc:
                status, code = _REFUSALS.get(exc.reason, (HTTPStatus.UNAUTHORIZED, "refused"))
                self._error(status, code, str(exc))
                return None
            self._became_authenticated()     # (accepted: even if the per-machine cap below answers too_many_connections, this machine is known)
            # Long requests (a wait for work, an input download, an upload) are limited by the machine's approved concurrency; short ones (heartbeats, activity, reports, accepts, finishes,
            # stop notices) have room of their own, so a transfer or a wait can never keep a heartbeat out and make a healthy job fence itself.
            # (a cluster's pods are counted one job at a time: its limits are per job, so one busy pod cannot keep another out)
            scope = machine["machine_id"] if machine.get("job_id") is None else f"{machine['machine_id']}/{machine['job_id']}"
            cap = MAX_LONG_PER_MACHINE_BASE + 2 * max(1, 1 if machine.get("job_id") is not None else int(machine.get("concurrency") or 1)) if kind == "long" else MAX_SHORT_PER_MACHINE
            with limits["lock"]:
                held = limits[kind]
                if held.get(scope, 0) >= cap:
                    over = True
                else:
                    over = False
                    held[scope] = held.get(scope, 0) + 1
                    self._machine_id = scope
                    self._machine_kind = kind
            if over:
                self._error(HTTPStatus.SERVICE_UNAVAILABLE, "too_many_connections", f"This machine already has {cap} {'long' if kind == 'long' else 'short'} requests open; "
                            "wait for one to finish and try again.", headers={"Retry-After": "2"})
                return None
            return machine

        # ---- bodies
        def _body(self) -> Any:
            if self.headers.get("Transfer-Encoding") or self.headers.get("Expect"):
                raise ProtocolError("That request framing is not supported.")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError as exc:
                raise ProtocolError("A request body needs a Content-Length.") from exc
            if length < 0 or length > MAX_JSON_BODY_BYTES:
                raise WorkerRefusal(413, "too_large", f"A request body can be at most {MAX_JSON_BODY_BYTES // 1024} KiB.")
            raw = self.rfile.read(length) if length else b""
            if len(raw) != length:
                raise ProtocolError("The request body ended before its Content-Length.")
            self._received()
            return parse_json_body(raw) if raw else {}

        def _drain_refused(self) -> None:
            """A refused request is answered at once; the body is not read, so the connection is closed after the answer."""
            self.close_connection = True

        # ---- dispatch
        def _handle(self) -> None:
            try:
                self._route()
            except (WorkerRefusal, MachineRefused, ProtocolError, ConductorError) as exc:
                self._drain_refused()
                status, body = worker_routes.describe_failure(exc)
                self._json(body, status)
            except (OSError, ssl.SSLError):
                self.close_connection = True
            except Exception:  # noqa: BLE001 - a handler fault is the controller's, not the machine's
                LOG.exception("worker listener request failed")
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error", "The controller could not handle this request. Try again shortly.")

        def do_GET(self) -> None:  # noqa: N802
            self._handle()

        def do_POST(self) -> None:  # noqa: N802
            self._handle()

        def do_PUT(self) -> None:  # noqa: N802
            self._handle()

        def _route(self) -> None:
            path = urlsplit(self.path).path
            method = self.command
            worker_routes.check_path(self.path)
            if (method, path) == ("GET", worker_protocol.AUTHORITY_PATH):
                self._received()
                self._json(service.authority())
                return
            if (method, path) == ("POST", worker_protocol.ENROLL_PATH):
                source = self.client_address[0]
                wait = tracker.wait_seconds(self._throttle)
                if wait:
                    raise WorkerRefusal(429, "too_many_attempts", f"Too many enrollment attempts from this network. Wait {wait} seconds, then try again.")
                body = self._body()
                try:
                    answer = service.enroll(body, source)
                except ConductorError:
                    tracker.failed(self._throttle)
                    raise
                self._json(answer)
                return
            if (method, path) == ("POST", REDEEM_PATH):
                source = self.client_address[0]
                wait = redeem_tracker.wait_seconds(self._throttle)
                if wait:
                    raise WorkerRefusal(429, "too_many_attempts", f"Too many unrecognized credentials from this network. Wait {wait} seconds, then try again.")
                body = self._body()
                try:
                    answer = service.redeem(body, source)
                except (WorkerRefusal, ProtocolError) as exc:
                    if isinstance(exc, ProtocolError) or exc.status in (400, 401):
                        redeem_tracker.failed(self._throttle)
                    raise
                self._json(answer)
                return
            route = worker_routes.classify(method, path)
            machine = self._machine("long" if route is not None and route.long else "short")
            if machine is None:
                self._drain_refused()
                return
            worker_routes.check_scope(machine, method, path)
            if route is None:
                raise WorkerRefusal(404, "not_found", "The controller has no such address.")
            if route.kind == "next":
                self._long_poll(machine)
            elif route.kind == "input":
                self._send_input(machine, route)
            elif route.kind == "artifact":
                self._receive_artifact(machine, route)
            else:
                self._json(routes.handle_json(machine, route, self._body()))

        def _long_poll(self, machine: dict[str, Any]) -> None:
            body = self._body()

            try:
                self._json(routes.long_poll(machine, body, self._authenticate_again))
            except MachineRefused as exc:      # (revoking a machine ends its wait with a refusal on the very next step)
                status, code = _REFUSALS.get(exc.reason, (HTTPStatus.UNAUTHORIZED, "refused"))
                self._error(status, code, str(exc))

        def _send_input(self, machine: dict[str, Any], route: worker_routes.Route) -> None:
            """FC-PX-11 F4: every input byte of a mutual-TLS machine leaves through ``routes.emit_input`` (fenced, one chunk of a pair at a time, each chunk under a deadline); this handler only
            supplies the sink and closes the connection when a stream ends mid-way."""
            sink = TlsInputSink(self, self._received)
            try:
                routes.emit_input(machine, route, sink, self._authenticate_again)
            except (AccessRemoved, ChunkDeadline, MachineRefused):
                if not sink.started:
                    raise
                self.close_connection = True        # (the answer is half sent: it is cut off, never answered a second time)

        def _receive_artifact(self, machine: dict[str, Any], route: worker_routes.Route) -> None:
            slot = routes.artifact_slot(machine, route)
            if self.headers.get("Transfer-Encoding") or self.headers.get("Expect"):
                raise ProtocolError("That request framing is not supported.")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError as exc:
                raise ProtocolError("An upload needs a Content-Length.") from exc
            declared = routes.declared_digest(self.headers.get("X-Content-SHA256"))
            receiver = routes.open_artifact(machine, route, slot, length, declared)
            try:
                self._received(TRANSFER_SECONDS)
                received = 0
                while received < length:
                    chunk = self.rfile.read(min(1 << 20, length - received))
                    if not chunk:
                        break
                    if (received // (1 << 20)) % 4 == 3:
                        self._authenticate_again()    # (a machine revoked during an upload is cut off; MachineRefused ends the request)
                    receiver.write(chunk)
                    received += len(chunk)
                self._received()
                self._authenticate_again()
                self._json(receiver.finish())
            finally:
                receiver.abort()

    return Handler


class WorkerListener:
    """The running listener: bind, serve on a thread, stop."""

    def __init__(self, service: WorkerService, enrollment: Any, authority: MachineAuthority, *, listen: str, names: list[str], allow_unspecified: bool = False) -> None:
        self.host, self.port = parse_worker_listen(listen, allow_unspecified=allow_unspecified)
        wanted = [name for name in names if name]
        if not wanted:
            raise ConductorError("The worker listener needs the name or address its workers will use (for example --worker-name worker.example.test), because the controller's certificate must carry it.")
        if not ipaddress.ip_address(self.host).is_unspecified and self.host not in wanted:
            wanted.append(self.host)
        certificate, key = authority.server_credentials(wanted)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(str(certificate), str(key))
        context.verify_mode = ssl.CERT_OPTIONAL
        # P5-06: the database, not OpenSSL, is the only judge of a certificate's time (``enrollment._judge`` checks not_after and not_before on every request), so a machine whose
        # certificate ended gets the controller's plain "expired" refusal instead of a failed handshake that looks like a network fault.  The chain and signature are still verified.
        context.verify_flags |= X509_V_FLAG_NO_CHECK_TIME
        context.load_verify_locations(cadata=authority.certificate_pem())
        self.limits: dict[str, Any] = {"lock": threading.Lock(), "total": 0, "long": {}, "short": {}, "unauth": 0, "unauth_by_source": {}, "known": {}, "candidates": 0, "candidate_networks": {}, "candidate_bar": _Tracker(failures_per_window=1)}
        self.authority, self.names, self.context = authority, list(wanted), context
        self._credential_stamp = self._stamp_of(certificate)
        self._stopping = threading.Event()
        handler = make_handler(service, enrollment, authority, self.limits, _Tracker(), self._stopping, threading.BoundedSemaphore(MAX_UPLOADS_AT_ONCE), _Tracker(failures_per_window=REDEEM_FAILURES_PER_WINDOW))
        self.server = _Server((self.host, self.port), handler, context, self.limits)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.2}, name="forgecommand-worker-listener", daemon=True)

    @staticmethod
    def _stamp_of(certificate: Any) -> tuple[int, int]:
        info = os.stat(certificate)
        return info.st_ino, info.st_mtime_ns

    def refresh_credentials(self) -> bool:
        """Keep the listener's own certificate from running out: the authority issues a new one before the old one ends (or when the names change) and it is loaded into the live
        context, so the next connection gets it.  True when a new certificate was loaded."""
        certificate, key = self.authority.server_credentials(self.names)
        stamp = self._stamp_of(certificate)
        if stamp == self._credential_stamp:
            return False
        self.context.load_cert_chain(str(certificate), str(key))
        self._credential_stamp = stamp
        return True

    def reachable_addresses(self, environment: Any = None) -> tuple[str, ...]:
        """P10-03: the HOST:PORT addresses a machine uses to reach this listener, for the enrollment command the Admin page hands over: each name the certificate carries, with
        the bound port.  A container or pod install passes the address workers reach from outside (FORGECOMMAND_WORKER_ADDRESS: Compose's published port, a Kubernetes node
        port); when it is a valid HOST:PORT it comes first and its port is the one used for every name."""
        port = self.port
        found: list[str] = []
        published = str((environment if environment is not None else os.environ).get("FORGECOMMAND_WORKER_ADDRESS", "")).strip()
        host, _, port_text = published.rpartition(":")
        if host.strip("[]") and port_text.isdigit() and 0 < int(port_text) < 65536:
            port = int(port_text)
            found.append(published)
        for name in self.names:
            if _is_address(name) and ipaddress.ip_address(name).is_unspecified:
                continue
            found.append(f"[{name}]:{port}" if ":" in name else f"{name}:{port}")
        return tuple(dict.fromkeys(found))

    @property
    def address(self) -> str:
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"

    def start(self) -> "WorkerListener":
        self.thread.start()
        return self

    def stop(self) -> None:
        self._stopping.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
