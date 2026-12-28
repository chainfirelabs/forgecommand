"""SOL-MAX H-05 slice h05d2a: the model host's TLS front (contract T5, B3, S2).

A model host that serves a model on its own loopback address lets the controller reach it from another machine through this small front: it listens on the host's private
address and the model server's port, speaks TLS 1.3 only, and passes bytes to the model server on 127.0.0.1.

What the front accepts, and nothing else:

* the TLS handshake must present a client certificate that chains to the machine authority's certificate given here (that certificate is the only trust anchor; no system store);
* after the handshake, and before one byte is passed on, the certificate must carry exactly one URI name, ``machine_ca.inference_client_uri(<this machine's ID>)`` (so another
  machine's controller certificate does not open this front), the client-authentication usage, and a serial equal to the serial the controller last told this front is current.
  The serial is set at run time with ``set_client_serial``; a rotated or revoked certificate is therefore refused on its next connection.  Until a serial is known the front
  refuses everything (fail closed).

* **Accept deadline** (FC-CERTWD): when the owner sets ``accept_until`` (a time on the front's clock) and that time has passed, the front refuses every new handshake and ends every live connection, whether or
  not anything else tells it to close.  The owner moves it forward while it hears from the controller; ``None`` (the default) means no deadline.

A refused connection is closed with nothing passed on and the model server is never contacted.  The peer is told nothing beyond the close; the reason is logged and counted.

The certificate facts are read straight from the DER bytes the handshake verified (a small strict reader below), so the worker needs no extra package.
"""
from __future__ import annotations

import errno
import ipaddress
import logging
import os
import selectors
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..errors import ConfigurationError
from ..machine_ca import inference_client_uri

LOG = logging.getLogger("forgecommand.worker.tls_front")

DEFAULT_UPSTREAM_ADDRESS = "127.0.0.1"
HANDSHAKE_SECONDS = 10.0
CONNECT_SECONDS = 5.0
IDLE_SECONDS = 600.0
WAIT_SECONDS = 3600.0     # how long a request may wait, in silence, for the model server's answer (long non-streamed answers can take many minutes)
MAX_CONNECTIONS = 64
CHUNK_BYTES = 65536
POLL_SECONDS = 0.5
CLIENT_SERIAL_GRACE_SECONDS = 120.0     # a serial the front just stopped accepting still passes this long (a TLS context built before the switch can still be in use)
_WILDCARDS = ("0.0.0.0", "::")

# Refusal reasons: counted, logged, never sent to the peer.
HANDSHAKE_FAILED = "handshake_failed"
NO_CLIENT_CERTIFICATE = "no_client_certificate"
UNREADABLE_CERTIFICATE = "unreadable_certificate"
WRONG_IDENTITY = "wrong_identity"
NOT_CLIENT_AUTH = "not_client_authentication"
NO_SERIAL_KNOWN = "no_serial_known"
WRONG_SERIAL = "wrong_serial"
UPSTREAM_UNAVAILABLE = "upstream_unavailable"
TOO_MANY_CONNECTIONS = "too_many_connections"
ACCEPT_DEADLINE_PASSED = "accept_deadline_passed"
FRONT_CLOSED = "front_closed"

_OID_SAN = bytes.fromhex("551d11")
_OID_EKU = bytes.fromhex("551d25")
_OID_CLIENT_AUTH = bytes.fromhex("2b06010505070302")


# ------------------------------------------------------------------------------------------------ certificate facts
@dataclass(frozen=True)
class PeerFacts:
    serial: str                   # lower-case hex, no prefix, no leading zeros (the form machine_ca records)
    uris: tuple[str, ...]         # every URI subject alternative name
    client_auth: bool             # the extended key usage names client authentication


def _element(data: bytes, position: int) -> tuple[int, int, int]:
    """(tag, start of content, end of content) of the DER element at ``position``; strict about what it accepts."""
    if position + 2 > len(data):
        raise ValueError("truncated")
    tag, first = data[position], data[position + 1]
    if tag & 0x1F == 0x1F:
        raise ValueError("long tag")
    if first < 0x80:
        length, start = first, position + 2
    else:
        count = first & 0x7F
        if count == 0 or count > 3 or position + 2 + count > len(data):
            raise ValueError("bad length")
        length, start = int.from_bytes(data[position + 2:position + 2 + count], "big"), position + 2 + count
    end = start + length
    if end > len(data):
        raise ValueError("truncated")
    return tag, start, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    items, position = [], start
    while position < end:
        tag, begin, finish = _element(data, position)
        if finish > end:
            raise ValueError("overrun")
        items.append((tag, begin, finish))
        position = finish
    return items


def peer_facts(der: bytes) -> PeerFacts:
    """Serial, URI names and client-authentication usage of a DER certificate.  Raises ValueError for anything it does not fully understand."""
    tag, start, end = _element(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a certificate")
    outer = _children(der, start, end)
    if not outer or outer[0][0] != 0x30:
        raise ValueError("no TBSCertificate")
    fields = _children(der, outer[0][1], outer[0][2])
    index = 1 if fields and fields[0][0] == 0xA0 else 0      # optional version
    if len(fields) < index + 6 or fields[index][0] != 0x02:
        raise ValueError("no serial")
    serial_tag, serial_start, serial_end = fields[index]
    raw = der[serial_start:serial_end]
    if not raw or raw[0] & 0x80:
        raise ValueError("bad serial")
    serial = format(int.from_bytes(raw, "big"), "x")
    uris: list[str] = []
    client_auth = False
    seen: set[bytes] = set()
    for item_tag, item_start, item_end in fields[index + 6:]:
        if item_tag != 0xA3:
            continue
        wrapper = _children(der, item_start, item_end)
        if len(wrapper) != 1 or wrapper[0][0] != 0x30:
            raise ValueError("bad extensions")
        for extension in _children(der, wrapper[0][1], wrapper[0][2]):
            if extension[0] != 0x30:
                raise ValueError("bad extension")
            parts = _children(der, extension[1], extension[2])
            if len(parts) < 2 or parts[0][0] != 0x06 or parts[-1][0] != 0x04:
                raise ValueError("bad extension")
            oid, value = der[parts[0][1]:parts[0][2]], parts[-1]
            if oid in seen:
                raise ValueError("repeated extension")
            seen.add(oid)
            if oid == _OID_SAN:
                names = _children(der, value[1], value[2])
                if len(names) != 1 or names[0][0] != 0x30:
                    raise ValueError("bad names")
                for name_tag, name_start, name_end in _children(der, names[0][1], names[0][2]):
                    if name_tag == 0x86:
                        uris.append(der[name_start:name_end].decode("ascii"))
            elif oid == _OID_EKU:
                usages = _children(der, value[1], value[2])
                if len(usages) != 1 or usages[0][0] != 0x30:
                    raise ValueError("bad usage")
                client_auth = any(usage_tag == 0x06 and der[usage_start:usage_end] == _OID_CLIENT_AUTH
                                  for usage_tag, usage_start, usage_end in _children(der, usages[0][1], usages[0][2]))
    return PeerFacts(serial, tuple(uris), client_auth)


def normal_serial(serial: object) -> str:
    """A serial as machine_ca records it (lower-case hex, no prefix, no leading zeros); anything else is refused in plain words."""
    text = serial.strip().lower() if isinstance(serial, str) else ""
    if text.startswith("0x"):
        text = text[2:]
    try:
        if not text or len(text) > 80 or not all(char in "0123456789abcdef" for char in text):
            raise ValueError
        number = int(text, 16)
    except ValueError:
        raise ConfigurationError("The client certificate serial must be a hexadecimal number (for example 3fa9...) as the controller reports it. "
                                 "The front keeps refusing every connection until it is given one; ask the controller for the current serial and try again.") from None
    if number <= 0:
        raise ConfigurationError("The client certificate serial must be above zero. The front keeps refusing every connection until it is given a real one.")
    return format(number, "x")


# ------------------------------------------------------------------------------------------------ the front
def _literal_ip(value: object, what: str) -> str:
    try:
        return str(ipaddress.ip_address(value))        # type: ignore[arg-type]
    except ValueError:
        raise ConfigurationError(f"The {what} must be a literal IP address (for example 192.0.2.10), not a name; got {value!r}. "
                                 "A name could point somewhere else later, so the front does not resolve names. Use the address itself.") from None


def check_layout(bind_address: str, port: int, upstream_address: str, upstream_port: int) -> tuple[str, str]:
    """Refuse a layout that would loop or listen on everything: returns the checked (bind, upstream) addresses.

    The exact (address, port) pair is compared: a front on 192.0.2.10:8000 passing to 127.0.0.1:8000 is the intended layout.
    """
    bind, upstream = _literal_ip(bind_address, "front's address"), _literal_ip(upstream_address, "model server's address")
    if bind in _WILDCARDS or ipaddress.ip_address(bind).is_unspecified:
        raise ConfigurationError("The TLS front will not listen on every address (0.0.0.0 or ::): it would also take the model server's own loopback port and open it to the whole network. "
                                 "Give it the host's one private address instead.")
    if port != 0 and bind == upstream and port == upstream_port:
        raise ConfigurationError(f"The TLS front and the model server would both use {bind} port {port}; the front would be passing connections to itself. "
                                 "Put the front on the host's private address and keep the model server on 127.0.0.1, or choose a different port for one of them.")
    return bind, upstream


class TlsFront:
    """Listens on (bind address, port), accepts only the controller's certificate for this machine, and passes bytes to the model server.

    ``ca_file`` (a path) or ``ca_data`` (PEM text) is the machine authority's certificate: the only trust anchor.  ``upstream_port`` defaults to the front's own port.
    """

    def __init__(self, bind_address: str, port: int, certificate: str | Path, key: str | Path, machine_id: str, *, ca_file: str | Path | None = None,
                 ca_data: str | None = None, upstream_address: str = DEFAULT_UPSTREAM_ADDRESS, upstream_port: int | None = None, handshake_seconds: float = HANDSHAKE_SECONDS,
                 connect_seconds: float = CONNECT_SECONDS, idle_seconds: float = IDLE_SECONDS, max_connections: int = MAX_CONNECTIONS,
                 wait_seconds: float = WAIT_SECONDS, clock: Callable[[], float] = time.monotonic) -> None:
        if (ca_file is None) == (ca_data is None):
            raise ConfigurationError("The TLS front needs exactly one trust anchor: the machine authority's certificate, as a file (ca_file) or as text (ca_data). "
                                     "Without it the front cannot tell the controller from anyone else, so it will not start.")
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            raise ConfigurationError(f"The TLS front's port must be a number from 1 to 65535; got {port!r}. Use the port the model server listens on.")
        if upstream_port is not None and (not isinstance(upstream_port, int) or isinstance(upstream_port, bool) or not 1 <= upstream_port <= 65535):
            raise ConfigurationError(f"The model server's port must be a number from 1 to 65535; got {upstream_port!r}.")
        self._expected_uri = inference_client_uri(machine_id)       # raises with the machine-ID rule when the ID is not one
        self.machine_id = machine_id
        self._requested_port = port
        self._upstream_port_given = upstream_port
        self._bind, self._upstream_address = check_layout(bind_address, port, upstream_address, upstream_port if upstream_port is not None else port)
        self._ca_file, self._ca_data = (str(ca_file) if ca_file is not None else None), ca_data
        self._handshake_seconds, self._connect_seconds, self._idle_seconds = float(handshake_seconds), float(connect_seconds), float(idle_seconds)
        self._wait_seconds = float(wait_seconds)
        self._max_connections = int(max_connections)
        self._lock = threading.Lock()
        self._serial: str | None = None
        self._staged: str | None = None
        self._grace: tuple[str, float] | None = None     # (previous serial, clock deadline)
        self._clock = clock
        self._accept_until: float | None = None
        self._counts: dict[str, int] = {"accepted": 0, "forwarded": 0}
        self._live: set[_Connection] = set()
        self._stop = threading.Event()
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.port = 0
        self.upstream_port = 0
        self._context = self._make_context(certificate, key)

    # -- configuration
    def _make_context(self, certificate: str | Path, key: str | Path) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.num_tickets = 0                  # no resumed sessions: every connection presents its certificate and meets the serial check
        try:
            context.load_cert_chain(str(certificate), str(key))
        except (OSError, ssl.SSLError):
            raise ConfigurationError("The TLS front could not read its server certificate and private key. They must be the pair the controller signed for this machine "
                                     "(readable by the worker, key and certificate matching). Fetch the certificate again from the controller and restart the front.") from None
        try:
            context.load_verify_locations(cafile=self._ca_file, cadata=self._ca_data)
        except (OSError, ssl.SSLError, ValueError, TypeError):
            raise ConfigurationError("The TLS front could not read the machine authority's certificate, which it needs to recognize the controller. "
                                     "Check that the file or text is the authority's certificate in PEM form, then restart the front.") from None
        return context

    def reload_certificate(self, certificate: str | Path, key: str | Path) -> None:
        """Use a renewed server certificate for new connections (live ones continue).  A bad pair leaves the old one in use."""
        context = self._make_context(certificate, key)
        with self._lock:
            self._context = context

    def set_client_serial(self, serial: str | None) -> None:
        """Set the one client certificate serial that is current (no staged one).  See ``set_client_serials``."""
        self.set_client_serials(serial, None)

    def set_client_serials(self, active: str | None, staged: str | None = None) -> None:
        """Set the active client serial and, optionally, a staged one; both pass.  None for the active, or never calling this, means none is known and every connection is refused
        (and no grace serial survives).  A serial this call removes keeps passing for ``CLIENT_SERIAL_GRACE_SECONDS`` (one previous serial at most).  Takes effect on the next connection."""
        new_active = None if active is None else normal_serial(active)
        new_staged = None if staged is None else normal_serial(staged)
        if new_staged == new_active:
            new_staged = None
        with self._lock:
            if new_active is None:
                self._serial, self._staged, self._grace = None, None, None
                return
            now = self._clock()
            kept = {new_active, new_staged}
            removed = [x for x in (self._serial, self._staged) if x is not None and x not in kept]
            if removed:
                self._grace = (removed[0], now + CLIENT_SERIAL_GRACE_SECONDS)
            elif self._grace is not None and (self._grace[0] in kept or self._grace[1] <= now):
                self._grace = None
            self._serial, self._staged = new_active, new_staged

    @property
    def client_serial(self) -> str | None:
        with self._lock:
            return self._serial

    @property
    def client_serials(self) -> tuple[str, ...]:
        """The (active, staged) serials the front applied: no grace serial, no None, at most two."""
        with self._lock:
            return tuple(x for x in (self._serial, self._staged) if x is not None)

    @property
    def accept_until(self) -> float | None:
        with self._lock:
            return self._accept_until

    @accept_until.setter
    def accept_until(self, value: float | None) -> None:
        with self._lock:
            self._accept_until = value

    def deadline_passed(self) -> bool:
        """True once the accept deadline the owner set has passed (never when none is set)."""
        with self._lock:
            until = self._accept_until
        return until is not None and self._clock() > until

    def _end_live_connections(self) -> None:
        with self._lock:
            live = list(self._live)
        for connection in live:
            connection.abort()

    def _accepts(self, serial: str) -> bool:
        with self._lock:
            if self._serial is None:
                return False
            if serial in (self._serial, self._staged):
                return True
            if self._grace is not None:
                if self._clock() < self._grace[1]:
                    return serial == self._grace[0]
                self._grace = None
            return False

    def stats(self) -> dict[str, int]:
        """Counts of accepted, forwarded and refused connections (each refusal reason has its own count)."""
        with self._lock:
            return dict(self._counts)

    def _count(self, name: str) -> None:
        with self._lock:
            self._counts[name] = self._counts.get(name, 0) + 1

    # -- lifecycle
    def start(self) -> tuple[str, int]:
        """Bind and start accepting.  Returns the (address, port) the front listens on."""
        if self._listener is not None:
            raise ConfigurationError("The TLS front is already running.")
        listener = socket.socket(socket.AF_INET6 if ":" in self._bind else socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self._bind, self._requested_port))
            self.port = listener.getsockname()[1]
            self.upstream_port = self._upstream_port_given if self._upstream_port_given is not None else self.port
            check_layout(self._bind, self.port, self._upstream_address, self.upstream_port)       # again with the real port when 0 was asked for
            listener.listen(32)
        except OSError as error:
            listener.close()
            raise ConfigurationError(f"The TLS front could not listen on {self._bind} port {self._requested_port}: {error.strerror or error}. "
                                     "Another program may already use that address and port, or the address does not belong to this machine. "
                                     "Check the model host's private address and the port, then start the front again.") from None
        except ConfigurationError:
            listener.close()
            raise
        listener.settimeout(POLL_SECONDS)
        self._listener = listener
        stop = self._stop = threading.Event()          # one Event per start: an accept thread that outlives close() keeps its own, set, Event and never resumes
        self._thread = threading.Thread(target=self._accept_loop, args=(stop, listener), name=f"tls-front-{self.port}", daemon=True)
        self._thread.start()
        return self._bind, self.port

    def close(self) -> None:
        """Stop listening and end every live connection."""
        self._stop.set()
        listener, self._listener = self._listener, None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        self._end_live_connections()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3.0)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            with self._lock:
                live = list(self._live)
            if not live:
                break
            for connection in live:                 # every pass, not one snapshot: aborting again is harmless
                connection.abort()
            time.sleep(0.02)

    def __enter__(self) -> "TlsFront":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def live_connections(self) -> int:
        with self._lock:
            return len(self._live)

    # -- connections
    def _accept_loop(self, stop: threading.Event, listener: socket.socket) -> None:
        """Accept on the listener of the start that made this thread, never on whatever ``self._listener`` is by now (a restart gives the front a new one)."""
        while not stop.is_set():
            if self.deadline_passed():
                self._end_live_connections()
            try:
                raw, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if self.deadline_passed():
                self._refuse(ACCEPT_DEADLINE_PASSED)
                _quiet_close(raw)
                self._end_live_connections()
                continue
            with self._lock:
                closed = stop.is_set() or self._listener is None        # close() sets `stop` before it snapshots `_live`, so a connection is either in that snapshot or refused here
                crowded = len(self._live) >= self._max_connections
                connection = None if closed or crowded else _Connection(self, raw)
                if connection is not None:
                    self._live.add(connection)
            if connection is None:
                self._refuse(FRONT_CLOSED if closed else TOO_MANY_CONNECTIONS)
                _quiet_close(raw)
                if closed:
                    return
                continue
            self._count("accepted")
            threading.Thread(target=connection.run, name="tls-front-connection", daemon=True).start()

    def _refuse(self, reason: str) -> None:
        self._count("refused")
        self._count("refused:" + reason)
        LOG.info("TLS front on %s:%s refused a connection (%s).", self._bind, self.port, reason)

    def _finished(self, connection: "_Connection") -> None:
        with self._lock:
            self._live.discard(connection)

    def _judge(self, der: bytes | None) -> str | None:
        """None when the peer certificate may pass, otherwise the refusal reason."""
        if not der:
            return NO_CLIENT_CERTIFICATE
        try:
            facts = peer_facts(der)
        except (ValueError, UnicodeDecodeError):
            return UNREADABLE_CERTIFICATE
        if facts.uris != (self._expected_uri,):
            return WRONG_IDENTITY
        if not facts.client_auth:
            return NOT_CLIENT_AUTH
        if self.client_serial is None:
            return NO_SERIAL_KNOWN
        if not self._accepts(facts.serial):
            return WRONG_SERIAL
        return None


def _quiet_close(sock: socket.socket | None) -> None:
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


class _Connection:
    """One client: handshake, judge, then pass bytes both ways on one thread (an SSL object is never read and written from two threads)."""

    def __init__(self, front: TlsFront, raw: socket.socket) -> None:
        self.front = front
        self.raw: socket.socket | None = raw
        self.tls: ssl.SSLSocket | None = None
        self.upstream: socket.socket | None = None
        self._upstream_lock = threading.Lock()          # guards `upstream` against abort(): the socket is published, or the abort seen, under it
        self.aborted = threading.Event()

    def abort(self) -> None:
        """End this connection from another thread, whatever stage it is in (handshaking, judging, or passing bytes).

        wrap_socket() detaches the raw socket and hands its descriptor to the TLS socket, so a client stalled in the handshake is only reachable
        through the TLS socket.  The shutdown goes to the descriptor itself (not through the TLS layer, whose state belongs to the connection's
        own thread).  `aborted` is set first: a connection between wrap_socket() and the assignment of `self.tls` sees it in run() and stops there.
        """
        self.aborted.set()
        with self._upstream_lock:
            upstream = self.upstream
        for sock in (upstream, self.tls, self.raw):
            if sock is not None:
                try:
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
                except OSError:                         # already closed, detached (descriptor -1), or never connected
                    pass

    def run(self) -> None:
        front = self.front
        try:
            if self.aborted.is_set():                   # ended before this thread ran: no handshake byte, no upstream connection
                return
            with front._lock:
                context = front._context
            raw = self.raw
            assert raw is not None
            raw.settimeout(front._handshake_seconds)
            try:
                self.tls = context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
                if self.aborted.is_set():               # abort() ran before self.tls was visible to it: nothing else would end this connection
                    return
                self.tls.do_handshake()
            except (ssl.SSLError, OSError, ValueError):
                if not self.aborted.is_set():
                    front._refuse(HANDSHAKE_FAILED)
                elif front.deadline_passed():           # ended by the accept deadline while handshaking; a close() is not a refusal
                    front._refuse(ACCEPT_DEADLINE_PASSED)  # noqa: SLF001 - the connection reports its own refusal to the front that owns it (same module)
                return
            if self.aborted.is_set():
                return
            reason = ACCEPT_DEADLINE_PASSED if front.deadline_passed() else front._judge(self.tls.getpeercert(binary_form=True))  # noqa: SLF001 - the connection reads its own front's state (same module, CERTWD W1r4)
            if reason is not None:
                front._refuse(reason)
                return
            try:
                if not self._open_upstream():
                    return
            except OSError:
                if not self.aborted.is_set():
                    front._refuse(UPSTREAM_UNAVAILABLE)
                return
            front._count("forwarded")
            self._pump()
        except Exception:      # noqa: BLE001 - one connection's failure must never stop the front
            LOG.exception("TLS front connection ended with an unexpected error.")
        finally:
            for sock in (self.tls, self.raw, self.upstream):
                _quiet_close(sock)
            front._finished(self)

    def _open_upstream(self) -> bool:
        """Create the upstream socket and start its connect under the connection lock, then wait for it outside the lock.  False when aborted first.

        The address is a literal IP (check_layout), so the numeric-host lookup does no name resolution; it yields what create_connection would use.
        abort() sets `aborted` and then takes the lock.  Under the lock this method either sees `aborted` (no SYN is ever sent) or publishes the socket and
        starts a non-blocking connect, so the SYN goes out before abort() can take the lock; abort()'s shutdown then tears the half-open connect down.
        Nothing that blocks runs under the lock.
        """
        front = self.front
        family, kind, proto, _, address = socket.getaddrinfo(front._upstream_address, front.upstream_port, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST)[0]  # noqa: SLF001 - the connection reads its own front's state (same module, CERTWD W1r4)
        sock = socket.socket(family, kind, proto)
        try:
            self._socket_created(sock)
            with self._upstream_lock:
                if self.aborted.is_set():
                    sock.close()
                    return False
                self.upstream = sock
                sock.setblocking(False)
                error = sock.connect_ex(address)
            if error not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
                raise OSError(error, os.strerror(error))
            self._wait_connected(sock, error == 0)
            sock.settimeout(front._connect_seconds)  # noqa: SLF001 - the connection reads its own front's state (same module, CERTWD W1r4)
        except BaseException:
            _quiet_close(sock)
            raise
        return not self.aborted.is_set()

    def _socket_created(self, sock: socket.socket) -> None:
        """Seam: the socket exists, is not yet published, and has not connected."""

    def _wait_connected(self, sock: socket.socket, done: bool) -> None:
        """Wait (outside the lock) until the non-blocking connect finishes; raises OSError (TimeoutError included) when it fails."""
        if not done:
            with selectors.DefaultSelector() as selector:
                selector.register(sock, selectors.EVENT_WRITE)
                if not selector.select(self.front._connect_seconds):  # noqa: SLF001 - the connection reads its own front's state (same module, CERTWD W1r4)
                    raise TimeoutError("the model server did not answer the connection in time")
        error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if error:
            raise OSError(error, os.strerror(error))

    def _pump(self) -> None:
        tls, upstream = self.tls, self.upstream
        assert tls is not None and upstream is not None
        tls.settimeout(self.front._connect_seconds)  # noqa: SLF001 - the connection reads its own front's state (same module, CERTWD W1r4)
        upstream.settimeout(self.front._connect_seconds)  # noqa: SLF001 - the connection reads its own front's state (same module, CERTWD W1r4)
        selector = selectors.DefaultSelector()
        selector.register(tls, selectors.EVENT_READ, "client")
        selector.register(upstream, selectors.EVENT_READ, "upstream")
        last = time.monotonic()
        client_open = True
        waiting = False         # a request has gone to the model server and no answer byte has come back yet
        try:
            while not self.aborted.is_set():
                if self.front.deadline_passed():
                    return
                if client_open and tls.pending():
                    sides = ["client"]                  # bytes the TLS layer already holds are not visible to select
                else:
                    sides = [key.data for key, _ in selector.select(POLL_SECONDS)]
                if not sides:
                    silent = time.monotonic() - last
                    if waiting:
                        # The idle cut does not apply while the model server is still working on a request; only the longer wait ceiling does.
                        # Accepted limit: a silence in the middle of a streamed answer (after the first answer byte) counts as idle.
                        if silent > self.front._wait_seconds:
                            LOG.warning("TLS front ended a connection: the model server sent nothing for %.0f seconds after a request. "
                                        "Raise the front's wait limit if answers legitimately take longer.", self.front._wait_seconds)
                            return
                    elif silent > self.front._idle_seconds:
                        return
                    continue
                for side in sides:
                    last = time.monotonic()
                    if side == "client":
                        try:
                            data = tls.recv(CHUNK_BYTES)
                        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                            data = b""
                        if not data:
                            # The client is done sending: tell the model server (half-close) and keep carrying its answer.
                            client_open = False
                            waiting = True
                            selector.unregister(tls)
                            try:
                                upstream.shutdown(socket.SHUT_WR)
                            except OSError:
                                return
                            continue
                        upstream.sendall(data)
                        waiting = True
                    else:
                        waiting = False
                        data = upstream.recv(CHUNK_BYTES)
                        if not data:
                            self._finish_client(tls)
                            return
                        tls.sendall(data)
        except (OSError, ssl.SSLError):
            return
        finally:
            selector.close()

    def _finish_client(self, tls: ssl.SSLSocket) -> None:
        """The model server finished: close the client's TLS session properly, briefly, and let the caller close the sockets."""
        try:
            tls.settimeout(1.0)
            tls.unwrap()
        except (OSError, ssl.SSLError, ValueError):
            pass
