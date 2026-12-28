"""SOL-MAX H-05 slice h05d2a: the model host's TLS front (``forgecommand.worker.tls_front``).

The front listens on 127.0.0.2:P and a fake model server listens on 127.0.0.1:P (the same port, which is contract B3's intended layout).  Certificates come from the small test
authorities in ``tests.test_inference_tls``.  Every refusal is shown to have passed nothing on: the fake model server records every connection and byte, and must record none.
"""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding

from forgecommand.errors import ConfigurationError
from forgecommand.machine_ca import MachineAuthorityError, inference_client_uri
from forgecommand.worker import tls_front
from forgecommand.worker.tls_front import TlsFront
from tests.test_inference_tls import Authority, Leaf

MACHINE, OTHER = "example-model-host", "other-model-host"
FRONT_ADDRESS, UPSTREAM_ADDRESS = "127.0.0.2", "127.0.0.1"
REQUEST = b"POST /v1/chat HTTP/1.1\r\nHost: example.test\r\nContent-Length: 14\r\n\r\nprompt-marker!"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world"


def setUpModule() -> None:
    probe = socket.socket()
    try:
        probe.bind((FRONT_ADDRESS, 0))
        probe.listen(1)
        with socket.socket() as client:
            client.settimeout(2)
            client.connect(probe.getsockname())
    except OSError as error:
        raise unittest.SkipTest(f"{FRONT_ADDRESS} cannot be bound and reached on this machine ({error}); the front is tested on a second loopback address so that the same "
                                "port can be used twice (contract B3)") from None
    finally:
        probe.close()


def pem_of(leaf: Leaf) -> bytes:
    return leaf.certificate.public_bytes(Encoding.PEM)


def der_of(leaf: Leaf) -> bytes:
    return leaf.certificate.public_bytes(Encoding.DER)


def serial_of(leaf: Leaf) -> str:
    return format(leaf.certificate.serial_number, "x")


class FakeModelServer:
    """Listens on 127.0.0.1, records connections and bytes.  ``mode``: ``reply`` answers a complete request and closes; ``echo`` sends back what it reads; ``hold`` reads and never answers; ``slow`` answers a complete request after ``delay`` seconds."""

    def __init__(self, mode: str = "reply", delay: float = 3.0) -> None:
        self.mode = mode
        self.delay = delay
        self.connections = 0
        self.received = b""
        self.closed_by_peer = threading.Event()
        self._lock = threading.Lock()
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((UPSTREAM_ADDRESS, 0))
        self._listener.listen(8)
        self._listener.settimeout(0.2)
        self.port = self._listener.getsockname()[1]
        self._stop = threading.Event()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                self.connections += 1
            threading.Thread(target=self._handle, args=(connection,), daemon=True).start()

    def _handle(self, connection: socket.socket) -> None:
        connection.settimeout(0.2)
        try:
            while not self._stop.is_set():
                try:
                    chunk = connection.recv(65536)
                except TimeoutError:
                    continue
                if not chunk:
                    self.closed_by_peer.set()
                    return
                with self._lock:
                    self.received += chunk
                if self.mode == "echo":
                    connection.sendall(chunk)
                elif self.mode == "slow" and b"prompt-marker!" in self.received:
                    time.sleep(self.delay)
                    connection.sendall(RESPONSE)
                    return
                elif self.mode == "reply" and b"prompt-marker!" in self.received:
                    connection.sendall(RESPONSE)
                    return
        except OSError:
            self.closed_by_peer.set()
        finally:
            connection.close()

    def seen_nothing(self) -> bool:
        return self.connections == 0 and self.received == b""

    def close(self) -> None:
        self._stop.set()
        self._listener.close()


def wait_for(test: object, seconds: float = 5.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if test():                      # type: ignore[operator]
            return True
        time.sleep(0.02)
    return False


class _GatedListener:
    """Stands in for the front's listener: accept() hands the connection back only when the test lets it, so the test chooses where close() is when accept() returns."""

    def __init__(self, real: socket.socket, on_close: object) -> None:
        self.real = real
        self.on_close = on_close
        self.entered = threading.Event()
        self.got = threading.Event()
        self.release = threading.Event()

    def accept(self) -> tuple[socket.socket, object]:
        self.entered.set()
        pair = self.real.accept()                       # (raises TimeoutError until a client connects: the loop comes back here)
        self.got.set()
        self.release.wait(10)
        return pair

    def close(self) -> None:
        self.real.close()
        self.on_close()                                 # type: ignore[operator]


class _SnapshotSpy(set):
    """close() snapshots the live set with list(); the callback runs once that snapshot has been read, before the set is read again."""
    after_snapshot: object = None

    def __iter__(self):                                 # type: ignore[no-untyped-def]
        members = list(set.__iter__(self))
        yield from members
        if self.after_snapshot is not None:
            callback, self.after_snapshot = self.after_snapshot, None
            callback()                                  # type: ignore[operator]


class FrontTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = Path(tempfile.mkdtemp(prefix="tls-front-"))
        cls.authority = Authority("example machine authority")
        cls.other_authority = Authority("another authority")
        server = cls.authority.issue("front", ips=(FRONT_ADDRESS,), usage="server")
        cls.server_files = server.write(cls.directory, "server")
        cls.ca_file = cls.directory / "ca.crt"
        cls.ca_file.write_bytes(pem_of(cls.authority))
        cls.good = cls.authority.issue("controller", uris=(inference_client_uri(MACHINE),), usage="client")
        cls.rotated = cls.authority.issue("controller", uris=(inference_client_uri(MACHINE),), usage="client")
        cls.third = cls.authority.issue("controller", uris=(inference_client_uri(MACHINE),), usage="client")
        cls.other_machine = cls.authority.issue("controller", uris=(inference_client_uri(OTHER),), usage="client")
        cls.two_names = cls.authority.issue("controller", uris=(inference_client_uri(MACHINE), inference_client_uri(OTHER)), usage="client")
        cls.no_name = cls.authority.issue("controller", usage="client")
        cls.wrong_usage = cls.authority.issue("controller", uris=(inference_client_uri(MACHINE),), usage="server")
        cls.from_other_ca = cls.other_authority.issue("controller", uris=(inference_client_uri(MACHINE),), usage="client")
        cls.expired = cls.authority.issue("controller", uris=(inference_client_uri(MACHINE),), usage="client", expired=True)
        cls.client_files = {name: leaf.write(cls.directory, name) for name, leaf in (
            ("good", cls.good), ("rotated", cls.rotated), ("third", cls.third), ("other_machine", cls.other_machine), ("two_names", cls.two_names), ("no_name", cls.no_name),
            ("wrong_usage", cls.wrong_usage), ("from_other_ca", cls.from_other_ca), ("expired", cls.expired))}

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.directory, ignore_errors=True)

    def setUp(self) -> None:
        self.upstream = FakeModelServer()
        self.addCleanup(self.upstream.close)
        self.front = self.make_front()
        self.addCleanup(self.front.close)
        self.front.start()

    def make_front(self, **overrides: object) -> TlsFront:
        arguments: dict = {"bind_address": FRONT_ADDRESS, "port": self.upstream.port, "certificate": self.server_files[0], "key": self.server_files[1],
                           "machine_id": MACHINE, "ca_file": self.ca_file, "handshake_seconds": 3.0, "connect_seconds": 2.0, "idle_seconds": 5.0}
        arguments.update(overrides)
        return TlsFront(**arguments)

    # -- a client
    def context(self, name: str | None, *, maximum: ssl.TLSVersion | None = None) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=pem_of(self.authority).decode())
        if name is not None:
            context.load_cert_chain(*self.client_files[name])
        if maximum is not None:
            context.maximum_version = maximum
        return context

    def talk(self, name: str | None, payload: bytes = REQUEST, *, maximum: ssl.TLSVersion | None = None) -> bytes:
        """Connect to the front as the named client, send the payload, and return every byte received before the connection ended (empty when it was refused)."""
        received = b""
        try:
            with socket.create_connection((FRONT_ADDRESS, self.front.port), timeout=5) as raw:
                with self.context(name, maximum=maximum).wrap_socket(raw, server_hostname=FRONT_ADDRESS) as tls:
                    tls.settimeout(5)
                    tls.sendall(payload)
                    while True:
                        chunk = tls.recv(65536)
                        if not chunk:
                            break
                        received += chunk
        except (ssl.SSLError, OSError):
            pass
        return received

    def assert_refused(self, name: str | None, reason: str, **keywords: object) -> None:
        before = self.front.stats().get("refused:" + reason, 0)
        self.assertEqual(self.talk(name, **keywords), b"")                                                          # type: ignore[arg-type]
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:" + reason, 0) == before + 1), self.front.stats())
        self.assertTrue(self.upstream.seen_nothing(), "the model server must see no connection and no byte in a refusal")
        self.assertEqual(self.front.stats().get("forwarded", 0), 0)

    # -- forwarding
    def test_the_right_certificate_passes_request_and_response_intact(self) -> None:
        self.front.set_client_serial(serial_of(self.good))
        self.assertEqual(self.talk("good"), RESPONSE)
        self.assertEqual(self.upstream.received, REQUEST)
        self.assertEqual(self.upstream.connections, 1)
        self.assertEqual(self.front.stats()["forwarded"], 1)
        self.assertTrue(wait_for(lambda: self.front.live_connections == 0))

    def test_same_port_on_two_addresses_is_the_layout(self) -> None:
        self.assertEqual((self.front.port, self.front.upstream_port), (self.upstream.port, self.upstream.port))
        self.assertNotEqual(FRONT_ADDRESS, UPSTREAM_ADDRESS)

    def test_a_large_payload_comes_back_unchanged_both_ways(self) -> None:
        self.upstream.close()
        self.upstream = FakeModelServer("echo")
        self.addCleanup(self.upstream.close)
        self.front.close()
        self.front = self.make_front()
        self.addCleanup(self.front.close)
        self.front.start()
        self.front.set_client_serial(serial_of(self.good))
        payload = os.urandom(40000) + b"prompt-marker!"
        received = b""
        with socket.create_connection((FRONT_ADDRESS, self.front.port), timeout=5) as raw, self.context("good").wrap_socket(raw, server_hostname=FRONT_ADDRESS) as tls:
            tls.settimeout(5)
            tls.sendall(payload)
            while len(received) < len(payload):
                chunk = tls.recv(65536)
                self.assertTrue(chunk)
                received += chunk
        self.assertEqual(received, payload)
        self.assertTrue(wait_for(lambda: self.upstream.closed_by_peer.is_set()), "the model server's connection must end when the client leaves")
        self.assertTrue(wait_for(lambda: self.front.live_connections == 0))

    def test_close_ends_live_connections_and_stops_listening(self) -> None:
        self.upstream.close()
        self.upstream = FakeModelServer("hold")
        self.addCleanup(self.upstream.close)
        self.front.close()
        self.front = self.make_front()
        self.addCleanup(self.front.close)
        self.front.start()
        self.front.set_client_serial(serial_of(self.good))
        with socket.create_connection((FRONT_ADDRESS, self.front.port), timeout=5) as raw, self.context("good").wrap_socket(raw, server_hostname=FRONT_ADDRESS) as tls:
            tls.settimeout(5)
            tls.sendall(REQUEST)
            self.assertTrue(wait_for(lambda: self.upstream.received == REQUEST))
            self.assertEqual(self.front.live_connections, 1)
            self.front.close()
            try:
                self.assertEqual(tls.recv(10), b"")
            except (ssl.SSLError, OSError):
                pass
        self.assertTrue(wait_for(lambda: self.upstream.closed_by_peer.is_set()))
        self.assertEqual(self.front.live_connections, 0)
        with self.assertRaises(OSError):
            socket.create_connection((FRONT_ADDRESS, self.front.port), timeout=1).close()

    def test_a_passed_accept_deadline_refuses_new_handshakes_and_ends_every_live_connection(self) -> None:
        """FC-CERTWD r1: the front enforces the deadline its owner set, with nobody calling close(); moving it forward lets the next handshake through."""
        self.front_on("hold")
        now = [1000.0]
        self.front.close()
        self.front = self.make_front(clock=lambda: now[0], port=self.upstream.port)
        self.addCleanup(self.front.close)
        self.front.start()
        self.front.set_client_serial(serial_of(self.good))
        self.front.accept_until = 1300.0
        live = [self.connect(), self.connect()]
        for tls in live:
            tls.sendall(REQUEST)
        self.assertTrue(wait_for(lambda: self.front.live_connections == 2, 3.0))
        now[0] = 1300.0
        self.assertEqual(2, self.front.live_connections, "at the deadline itself nothing has passed yet")
        now[0] = 1300.5
        self.assertTrue(wait_for(lambda: self.front.live_connections == 0, 5.0), "every live connection is ended")
        for tls in live:
            try:
                self.assertEqual(b"", tls.recv(10))
            except (ssl.SSLError, OSError):
                pass
        connections = self.upstream.connections
        self.assert_refused_by_deadline()
        self.assertEqual(connections, self.upstream.connections, "the model server saw nothing of the late handshake")
        self.front.accept_until = 2000.0
        again = self.connect()
        again.sendall(REQUEST)
        self.assertTrue(wait_for(lambda: self.front.live_connections == 1, 3.0), "a deadline moved forward lets a new connection in")
        self.front.accept_until = None
        now[0] = 99999.0
        time.sleep(1.2)
        self.assertEqual(1, self.front.live_connections, "no deadline means none enforced")

    def test_a_passed_accept_deadline_ends_a_client_stalled_in_the_handshake(self) -> None:
        """FC-CERTWD W1r2 (Sol R1 S2): the TLS socket owns the descriptor after wrap_socket, so abort() must end it too, not wait out the handshake timeout."""
        now = [1000.0]
        self.front.close()
        self.front = self.make_front(clock=lambda: now[0], port=self.upstream.port, handshake_seconds=60.0)
        self.addCleanup(self.front.close)
        self.front.start()
        self.front.set_client_serial(serial_of(self.good))
        self.front.accept_until = 1300.0
        stalled = []
        for first in (b"", b"\x16\x03\x01\x02\x00\x01\x00"):                 # nothing at all, then the start of a ClientHello record that never finishes
            raw = socket.create_connection((FRONT_ADDRESS, self.front.port), timeout=5)
            self.addCleanup(raw.close)
            if first:
                raw.sendall(first)
            stalled.append(raw)
        self.assertTrue(wait_for(lambda: self.front.live_connections == 2, 3.0))
        time.sleep(0.3)                                                 # both connection threads are inside the handshake
        now[0] = 1300.5
        started = time.monotonic()
        self.assertTrue(wait_for(lambda: self.front.live_connections == 0, 5.0), "the stalled handshakes are ended at the deadline, not after the handshake timeout")
        self.assertLess(time.monotonic() - started, 5.0)
        for raw in stalled:
            raw.settimeout(3)
            try:
                self.assertEqual(b"", raw.recv(10), "the front closed the socket")
            except ConnectionResetError:
                pass
        self.assertTrue(self.upstream.seen_nothing())
        self.assertEqual(0, self.front.stats().get("forwarded", 0))

    def assert_refused_by_deadline(self) -> None:
        before = self.front.stats().get("refused:accept_deadline_passed", 0)
        try:
            tls = self.connect()
            tls.sendall(REQUEST)
            self.assertEqual(b"", tls.recv(10))
        except (ssl.SSLError, OSError):
            pass
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:accept_deadline_passed", 0) > before), self.front.stats())
        self.assertEqual(self.front.live_connections, 0)

    def front_on(self, mode: str, **overrides: object) -> None:
        self.upstream.close()
        self.upstream = FakeModelServer(mode)
        self.addCleanup(self.upstream.close)
        self.front.close()
        self.front = self.make_front(**overrides)
        self.addCleanup(self.front.close)
        self.front.start()
        self.front.set_client_serial(serial_of(self.good))

    def connect(self) -> ssl.SSLSocket:
        raw = socket.create_connection((FRONT_ADDRESS, self.front.port), timeout=5)
        tls = self.context("good").wrap_socket(raw, server_hostname=FRONT_ADDRESS)
        self.addCleanup(tls.close)
        tls.settimeout(8)
        return tls

    def test_an_idle_connection_ends_by_itself(self) -> None:
        self.front_on("hold", idle_seconds=1.0)
        self.connect()                                                 # handshake done, nothing sent
        self.assertTrue(wait_for(lambda: self.front.live_connections == 1, 2.0))
        self.assertTrue(wait_for(lambda: self.front.live_connections == 0, 6.0))

    def test_a_silent_connection_after_an_answer_ends_by_itself(self) -> None:
        self.front_on("echo", idle_seconds=1.0)
        tls = self.connect()
        tls.sendall(b"ping")
        self.assertEqual(tls.recv(65536), b"ping")
        self.assertTrue(wait_for(lambda: self.front.live_connections == 0, 6.0))

    def test_a_request_waiting_for_a_slow_answer_outlives_the_idle_limit(self) -> None:
        self.front_on("slow", idle_seconds=1.0)
        tls = self.connect()
        tls.sendall(REQUEST)
        time.sleep(2.0)
        self.assertEqual(self.front.live_connections, 1, "the idle cut must not end a request still waiting on the model server")
        received = b""
        while True:
            chunk = tls.recv(65536)
            if not chunk:
                break
            received += chunk
        self.assertEqual(received, RESPONSE)

    def test_a_request_waiting_too_long_is_ended_by_the_wait_limit(self) -> None:
        self.front_on("hold", idle_seconds=0.5, wait_seconds=3.0)
        tls = self.connect()
        tls.sendall(REQUEST)
        time.sleep(1.5)
        self.assertEqual(self.front.live_connections, 1)
        self.assertTrue(wait_for(lambda: self.front.live_connections == 0, 4.5))

    # -- refusals
    def test_another_machines_controller_certificate_is_refused(self) -> None:
        self.front.set_client_serial(serial_of(self.other_machine))             # even with its own serial named, the identity is the other machine's
        self.assert_refused("other_machine", tls_front.WRONG_IDENTITY)

    def test_a_certificate_with_an_extra_name_or_no_name_is_refused(self) -> None:
        self.front.set_client_serial(serial_of(self.two_names))
        self.assert_refused("two_names", tls_front.WRONG_IDENTITY)
        self.front.set_client_serial(serial_of(self.no_name))
        self.assert_refused("no_name", tls_front.WRONG_IDENTITY)

    def test_a_certificate_for_server_use_only_is_refused(self) -> None:
        self.front.set_client_serial(serial_of(self.wrong_usage))
        self.assertEqual(self.talk("wrong_usage"), b"")
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused", 0) == 1), self.front.stats())
        self.assertTrue(self.upstream.seen_nothing())

    def test_a_wrong_serial_is_refused(self) -> None:
        self.front.set_client_serial(serial_of(self.rotated))
        self.assert_refused("good", tls_front.WRONG_SERIAL)

    def test_rotation_refuses_the_old_serial_after_the_grace_and_accepts_the_new(self) -> None:
        now = self.clocked_front()
        self.front.set_client_serial(serial_of(self.good))
        self.assertEqual(self.talk("good"), RESPONSE)
        self.assertEqual(self.upstream.connections, 1)
        self.front.set_client_serial(serial_of(self.rotated))
        before = self.upstream.connections
        self.assertEqual(self.talk("good"), RESPONSE, "inside the grace the old serial still passes")
        now[0] += tls_front.CLIENT_SERIAL_GRACE_SECONDS + 1
        self.assertEqual(self.talk("good"), b"")
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:wrong_serial", 0) == 1))
        self.assertEqual(self.upstream.connections, before + 1)
        self.upstream.received = b""
        self.assertEqual(self.talk("rotated"), RESPONSE)
        self.assertEqual(self.upstream.received, REQUEST)

    def test_the_active_and_the_staged_serial_both_pass_and_a_third_is_refused(self) -> None:
        self.front.set_client_serials(serial_of(self.good), serial_of(self.rotated))
        self.assertEqual((serial_of(self.good), serial_of(self.rotated)), self.front.client_serials)
        self.assertEqual(self.talk("good"), RESPONSE)
        self.assertEqual(self.talk("rotated"), RESPONSE)
        self.upstream.received = b""
        self.assert_refused_third()

    def clocked_front(self) -> list[float]:
        """Replace the running front with one on a clock the test moves; returns the clock's one cell."""
        now = [1000.0]
        self.front.close()
        self.front = self.make_front(clock=lambda: now[0], port=self.upstream.port)
        self.addCleanup(self.front.close)
        self.front.start()
        return now

    def assert_refused_third(self) -> None:
        before, connections = self.front.stats().get("refused:wrong_serial", 0), self.upstream.connections
        self.assertEqual(self.talk("third"), b"")
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:wrong_serial", 0) == before + 1), self.front.stats())
        self.assertEqual(self.upstream.connections, connections)

    def test_the_removed_serial_passes_for_the_grace_and_not_after(self) -> None:
        now = self.clocked_front()
        front = self.front
        front.set_client_serials(serial_of(self.good), serial_of(self.rotated))
        front.set_client_serials(serial_of(self.rotated), None)                   # activation: the old serial is removed
        self.assertEqual((serial_of(self.rotated),), front.client_serials, "the grace serial is not reported as applied")
        now[0] += tls_front.CLIENT_SERIAL_GRACE_SECONDS - 1
        self.assertEqual(self.talk("good"), RESPONSE)
        now[0] += 2
        self.assertEqual(self.talk("good"), b"")
        self.assertTrue(wait_for(lambda: front.stats().get("refused:wrong_serial", 0) == 1), front.stats())
        self.assertEqual(self.talk("rotated"), RESPONSE)

    def test_no_active_serial_drops_the_grace_and_refuses_everything(self) -> None:
        self.front.set_client_serials(serial_of(self.good), None)
        self.front.set_client_serials(serial_of(self.rotated), None)
        self.front.set_client_serials(None, serial_of(self.good))
        self.assertEqual((), self.front.client_serials)
        self.assert_refused("good", tls_front.NO_SERIAL_KNOWN)
        self.front.set_client_serials(serial_of(self.rotated), None)              # (the dropped grace does not come back)
        self.assertEqual(self.talk("good"), b"")

    def test_only_one_previous_serial_is_kept(self) -> None:
        self.front.set_client_serials(serial_of(self.good), serial_of(self.rotated))
        self.front.set_client_serials(serial_of(self.third), None)
        self.assertEqual((serial_of(self.third),), self.front.client_serials)
        self.assertEqual(1, int(self.front._grace is not None))

    def test_a_serial_may_be_given_in_the_controllers_spellings(self) -> None:
        number = self.good.certificate.serial_number
        for spelling in (format(number, "x"), format(number, "X"), "0x" + format(number, "x"), "  " + format(number, "x").rjust(len(format(number, "x")) + 4, "0") + "\n"):
            self.front.set_client_serial(spelling)
            self.assertEqual(self.front.client_serial, format(number, "x"))
        for bad in ("", "zz", "0", 12, "0x", "1" * 90):
            with self.assertRaises(ConfigurationError):
                self.front.set_client_serial(bad)                               # type: ignore[arg-type]
        self.assertEqual(self.front.client_serial, format(number, "x"))      # a bad value changed nothing

    def test_no_serial_known_refuses_everything(self) -> None:
        self.assertIsNone(self.front.client_serial)
        self.assert_refused("good", tls_front.NO_SERIAL_KNOWN)
        self.front.set_client_serial(serial_of(self.good))
        self.assertEqual(self.talk("good"), RESPONSE)
        self.front.set_client_serial(None)
        self.upstream.received = b""
        before = self.upstream.connections
        self.assertEqual(self.talk("good"), b"")
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:no_serial_known", 0) == 2))
        self.assertEqual((self.upstream.connections, self.upstream.received), (before, b""))

    def test_no_client_certificate_is_refused(self) -> None:
        self.front.set_client_serial(serial_of(self.good))
        self.assertEqual(self.talk(None), b"")
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:handshake_failed", 0) == 1), self.front.stats())
        self.assertTrue(self.upstream.seen_nothing())

    def test_a_certificate_from_another_authority_is_refused(self) -> None:
        self.front.set_client_serial(serial_of(self.from_other_ca))
        self.assertEqual(self.talk("from_other_ca"), b"")
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:handshake_failed", 0) == 1), self.front.stats())
        self.assertTrue(self.upstream.seen_nothing())

    def test_an_expired_certificate_is_refused(self) -> None:
        self.front.set_client_serial(serial_of(self.expired))
        self.assertEqual(self.talk("expired"), b"")
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:handshake_failed", 0) == 1), self.front.stats())
        self.assertTrue(self.upstream.seen_nothing())

    def test_tls_1_2_is_refused(self) -> None:
        self.front.set_client_serial(serial_of(self.good))
        self.assertEqual(self.talk("good", maximum=ssl.TLSVersion.TLSv1_2), b"")
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:handshake_failed", 0) == 1), self.front.stats())
        self.assertTrue(self.upstream.seen_nothing())

    def test_plain_bytes_are_refused(self) -> None:
        self.front.set_client_serial(serial_of(self.good))
        with socket.create_connection((FRONT_ADDRESS, self.front.port), timeout=5) as raw:
            raw.sendall(REQUEST)
            raw.settimeout(5)
            try:
                self.assertEqual(raw.recv(100)[:1] in (b"", b"\x15"), True)         # closed, or a TLS alert; never the model server's answer
            except OSError:
                pass
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:handshake_failed", 0) == 1), self.front.stats())
        self.assertTrue(self.upstream.seen_nothing())

    def test_an_unreachable_model_server_closes_the_client(self) -> None:
        self.front.close()
        self.front = self.make_front(upstream_port=self.free_port())
        self.addCleanup(self.front.close)
        self.front.start()
        self.front.set_client_serial(serial_of(self.good))
        self.assertEqual(self.talk("good"), b"")
        self.assertTrue(wait_for(lambda: self.front.stats().get("refused:upstream_unavailable", 0) == 1), self.front.stats())

    @staticmethod
    def free_port() -> int:
        with socket.socket() as probe:
            probe.bind((UPSTREAM_ADDRESS, 0))
            return probe.getsockname()[1]

    # -- FC-CERTWD W1r3 (S2): an accept during close() is refused
    def run_accept_during_close(self, moment: str) -> None:
        front = self.front
        front.set_client_serial(serial_of(self.good))
        spy = _SnapshotSpy()
        front._live = spy                                                          # noqa: SLF001
        gate = _GatedListener(front._listener, lambda: gate.release.set() if moment == "after_stop" else None)  # type: ignore[arg-type,has-type]  # noqa: SLF001
        if moment == "after_snapshot":
            spy.after_snapshot = gate.release.set
        old_thread = front._thread  # noqa: SLF001 - the test pauses or inspects the front's private steps - the accept loop keeps the listener of its own start: retire it and run a gated loop beside the same Event
        front._stop.set()                                                          # noqa: SLF001
        old_thread.join(5)                                                         # type: ignore[union-attr]
        front._stop = threading.Event()                                            # noqa: SLF001
        front._listener = gate                                                     # type: ignore[assignment]  # noqa: SLF001
        front._thread = threading.Thread(target=front._accept_loop, args=(front._stop, gate), daemon=True)  # noqa: SLF001
        front._thread.start()                                                      # noqa: SLF001
        self.assertTrue(gate.entered.wait(5), "the accept thread picked up the gated listener")
        received: list[bytes] = []
        client = threading.Thread(target=lambda: received.append(self.talk("good")))
        client.start()
        self.addCleanup(client.join, 10)
        self.assertTrue(gate.got.wait(5), "accept() holds the client's connection")
        self.addCleanup(gate.release.set)
        front.close()
        client.join(10)
        self.assertFalse(client.is_alive())
        self.assertEqual([b""], received, "the client got nothing: no handshake finished, nothing came back from the model server")
        self.assertEqual(0, self.upstream.connections, "nothing reached the model server")
        self.assertEqual(0, front.live_connections)
        self.assertEqual(set(), set(spy))
        self.assertGreaterEqual(front.stats().get("refused:" + tls_front.FRONT_CLOSED, 0), 1, "the connection is counted as a refusal")
        self.assertEqual(0, front.stats()["accepted"])

    def test_a_connection_accepted_after_close_took_its_snapshot_is_refused(self) -> None:
        """The window the old code left open: accept() returns after close() read `_live`, so abort never reached the new connection."""
        self.run_accept_during_close("after_snapshot")

    def test_a_connection_accepted_between_the_stop_and_the_snapshot_is_refused(self) -> None:
        self.run_accept_during_close("after_stop")

    def test_an_accept_thread_that_outlives_close_does_not_run_again_after_a_restart(self) -> None:
        old_stop, old_listener = self.front._stop, self.front._listener            # noqa: SLF001
        self.front.close()
        self.assertTrue(old_stop.is_set())
        self.front.start()
        self.assertIsNot(old_stop, self.front._stop, "each start has its own Event")  # noqa: SLF001
        self.assertFalse(self.front._stop.is_set())                                # noqa: SLF001
        self.assertTrue(old_stop.is_set(), "starting again does not clear the old start's Event")
        late = threading.Thread(target=self.front._accept_loop, args=(old_stop, old_listener), daemon=True)  # noqa: SLF001
        late.start()
        late.join(3)
        self.assertFalse(late.is_alive(), "the old thread stopped at once instead of accepting on the new listener")
        self.front.set_client_serial(serial_of(self.good))
        self.assertTrue(self.talk("good").endswith(b"hello world"), "the new start still serves")

    def test_an_old_accept_thread_paused_after_its_check_does_not_take_the_new_listeners_first_connection(self) -> None:
        """S2 (W1r4): the old thread passed its `while` check, close()+start() ran, then it resumes: it must use its own (closed) listener, never self._listener."""
        front = self.front
        paused, resume = threading.Event(), threading.Event()
        threads: list[threading.Thread] = []

        class PausingEvent(threading.Event):
            armed = True

            def is_set(self) -> bool:
                value = super().is_set()
                if PausingEvent.armed and threading.current_thread().name.startswith("tls-front-") and threading.current_thread() not in threads:
                    PausingEvent.armed = False
                    threads.append(threading.current_thread())
                    paused.set()                                                   # the check said "keep going"; the thread now sleeps before using a listener
                    resume.wait(10)
                return value

        front.close()
        with unittest.mock.patch.object(threading, "Event", PausingEvent):
            front.start()                                                          # the first accept thread of this start gets the pausing Event
        self.addCleanup(resume.set)
        old_thread = front._thread                                                 # noqa: SLF001
        self.assertTrue(paused.wait(5))
        closer = threading.Thread(target=front.close)                              # close() joins the paused thread for up to 3 s: run it aside
        closer.start()
        self.assertTrue(wait_for(lambda: front._listener is None))                 # noqa: SLF001
        front.set_client_serial(serial_of(self.good))
        reads: list[str] = []

        class Spy:
            """Stands in for the new start's listener on `self._listener` only: the old code reads it, the fixed code never does."""

            def __init__(self, real: socket.socket) -> None:
                self.real = real

            def accept(self) -> tuple[socket.socket, object]:
                reads.append("accept")
                return self.real.accept()

            def __getattr__(self, name: str) -> object:
                return getattr(self.real, name)

        closer.join(10)
        front.start()
        front._listener = Spy(front._listener)                                     # type: ignore[arg-type,assignment]  # noqa: SLF001
        resume.set()
        old_thread.join(5)                                                         # type: ignore[union-attr]
        self.assertFalse(old_thread.is_alive())                                    # type: ignore[union-attr]
        self.assertEqual([], reads, "the old accept thread never accepted on the new start's listener")
        self.assertTrue(self.talk("good").endswith(b"hello world"), "the new listener's first connection was served, not refused")
        self.assertEqual(0, front.stats().get("refused:" + tls_front.FRONT_CLOSED, 0))

    # -- FC-CERTWD W1r4 (S1): the upstream socket is published under the lock before connect
    def run_client_in_thread(self) -> list[bytes]:
        received: list[bytes] = []
        client = threading.Thread(target=lambda: received.append(self.talk("good")))
        client.start()
        self.addCleanup(client.join, 15)
        return received

    def test_an_abort_before_the_upstream_socket_exists_sends_nothing_to_the_model_server(self) -> None:
        front = self.front
        front.set_client_serial(serial_of(self.good))
        judged, go = threading.Event(), threading.Event()
        original = front._judge  # noqa: SLF001 - the test pauses or inspects the front's private steps

        def paused_judge(der: bytes | None) -> str | None:
            result = original(der)
            judged.set()                                                           # judged, upstream connect not yet started
            go.wait(10)
            return result

        front._judge = paused_judge  # type: ignore[method-assign]  # noqa: SLF001 - the test pauses or inspects the front's private steps
        self.addCleanup(go.set)
        self.run_client_in_thread()
        self.assertTrue(judged.wait(5))
        with front._lock:                                                          # noqa: SLF001
            live = list(front._live)                                               # noqa: SLF001
        self.assertEqual(1, len(live))
        live[0].abort()
        go.set()
        self.assertTrue(wait_for(lambda: front.live_connections == 0), "the connection ended")
        front.close()
        self.assertEqual(0, self.upstream.connections, "no connection, not even an empty one, reached the model server")
        self.assertEqual(b"", self.upstream.received)
        self.assertEqual(0, front.stats().get("forwarded", 0))

    def pause_connection_step(self, name: str) -> tuple[threading.Event, threading.Event]:
        """Pause every _Connection at its seam `name` until the test releases it."""
        reached, go = threading.Event(), threading.Event()
        original = getattr(tls_front._Connection, name)  # noqa: SLF001 - the test pauses or inspects the front's private steps

        def paused(*args: object) -> None:
            reached.set()
            go.wait(10)
            return original(*args)

        patcher = unittest.mock.patch.object(tls_front._Connection, name, paused)  # noqa: SLF001 - the test pauses or inspects the front's private steps
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(go.set)
        return reached, go

    def abort_the_only_connection(self) -> None:
        with self.front._lock:                                                     # noqa: SLF001
            live = list(self.front._live)                                          # noqa: SLF001
        self.assertEqual(1, len(live))
        live[0].abort()

    def test_an_abort_while_the_connect_is_in_progress_forwards_nothing_and_ends_the_connection(self) -> None:
        """The connect has started under the lock (SYN sent) before abort() can take it; abort's shutdown tears the half-open connect down."""
        front = self.front
        front.set_client_serial(serial_of(self.good))
        reached, go = self.pause_connection_step("_wait_connected")
        received = self.run_client_in_thread()
        self.assertTrue(reached.wait(5))
        self.abort_the_only_connection()
        go.set()
        self.assertTrue(wait_for(lambda: front.live_connections == 0), "the connection ended")
        front.close()
        self.assertEqual(b"", self.upstream.received, "no request byte reached the model server")
        self.assertEqual(0, front.stats().get("forwarded", 0), "nothing was forwarded")
        self.assertEqual([b""], received if received else [b""])

    def test_an_abort_after_the_socket_is_created_and_before_the_connect_starts_sends_no_syn(self) -> None:
        front = self.front
        front.set_client_serial(serial_of(self.good))
        reached, go = self.pause_connection_step("_socket_created")
        self.run_client_in_thread()
        self.assertTrue(reached.wait(5))
        self.abort_the_only_connection()
        go.set()
        self.assertTrue(wait_for(lambda: front.live_connections == 0), "the connection ended")
        front.close()
        self.assertEqual(0, self.upstream.connections, "not even an empty connection reached the model server")
        self.assertEqual(b"", self.upstream.received)
        self.assertEqual(0, front.stats().get("forwarded", 0))

    def test_a_connection_aborted_before_its_thread_runs_stops_before_any_handshake_or_upstream_connect(self) -> None:
        mine, peer = socket.socketpair()
        self.addCleanup(mine.close)
        self.addCleanup(peer.close)
        connection = tls_front._Connection(self.front, mine)                       # noqa: SLF001
        self.front._live.add(connection)                                           # noqa: SLF001
        connection.abort()
        peer.settimeout(2)
        connection.run()
        self.assertEqual(b"", peer.recv(10), "the peer sees the connection end with no byte sent")
        self.assertIsNone(connection.tls)
        self.assertIsNone(connection.upstream)
        self.assertEqual(0, self.upstream.connections)
        self.assertEqual(0, self.front.live_connections)


class LayoutTests(unittest.TestCase):
    """B3: the exact (address, port) pair is what collides; the front refuses to start on a wildcard or on the model server's own pair."""

    def front(self, bind: str, port: int, **keywords: object) -> TlsFront:
        return TlsFront(bind, port, "unused.crt", "unused.key", MACHINE, ca_data="unused", **keywords)             # type: ignore[arg-type]

    def test_wildcards_are_refused(self) -> None:
        for wildcard in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0"):
            with self.assertRaises(ConfigurationError) as caught:
                self.front(wildcard, 8000)
            self.assertIn("every address", str(caught.exception))

    def test_the_model_servers_own_pair_is_refused(self) -> None:
        with self.assertRaises(ConfigurationError) as caught:
            self.front("127.0.0.1", 8000)
        self.assertIn("127.0.0.1 port 8000", str(caught.exception))
        with self.assertRaises(ConfigurationError):
            self.front("192.0.2.10", 8000, upstream_address="192.0.2.10", upstream_port=8000)
        with self.assertRaises(ConfigurationError):
            self.front("::1", 8000, upstream_address="::1")

    def test_a_different_address_or_port_is_not_a_collision(self) -> None:
        for arguments in (("127.0.0.2", 8000, {}), ("192.0.2.10", 8000, {}), ("127.0.0.1", 8000, {"upstream_port": 8001}), ("127.0.0.1", 8000, {"upstream_address": "127.0.0.2"})):
            with self.assertRaises(ConfigurationError) as caught:           # past the layout, the unused certificate files are what stops it
                self.front(arguments[0], arguments[1], **arguments[2])
            self.assertIn("server certificate", str(caught.exception))

    def test_names_and_odd_inputs_are_refused(self) -> None:
        for bind in ("localhost", "example.test", "", "127.0.0.1.1"):
            with self.assertRaises(ConfigurationError) as caught:
                self.front(bind, 8000)
            self.assertIn("literal IP", str(caught.exception))
        with self.assertRaises(ConfigurationError):
            self.front("127.0.0.2", 70000)
        with self.assertRaises(ConfigurationError):
            self.front("127.0.0.2", 8000, upstream_address="localhost")
        for machine in ("Bad_ID", "local", ""):
            with self.assertRaises(MachineAuthorityError):
                TlsFront("127.0.0.2", 8000, "a", "b", machine, ca_data="x")

    def test_exactly_one_trust_anchor_is_needed(self) -> None:
        with self.assertRaises(ConfigurationError):
            TlsFront("127.0.0.2", 8000, "a", "b", MACHINE)
        with self.assertRaises(ConfigurationError):
            TlsFront("127.0.0.2", 8000, "a", "b", MACHINE, ca_file="x", ca_data="y")

    def test_a_port_already_listened_on_is_refused_at_start(self) -> None:
        taken = socket.socket()
        self.addCleanup(taken.close)
        taken.bind((FRONT_ADDRESS, 0))
        taken.listen(1)
        directory = Path(tempfile.mkdtemp(prefix="tls-front-"))
        self.addCleanup(shutil.rmtree, directory, True)
        authority = Authority("example machine authority")
        certificate, key = authority.issue("front", ips=(FRONT_ADDRESS,), usage="server").write(directory, "server")
        ca = directory / "ca.crt"
        ca.write_bytes(pem_of(authority))
        front = TlsFront(FRONT_ADDRESS, taken.getsockname()[1], certificate, key, MACHINE, ca_file=ca, upstream_port=1)
        with self.assertRaises(ConfigurationError) as caught:
            front.start()
        self.assertIn("already use that address and port", str(caught.exception))


class CertificateReaderTests(unittest.TestCase):
    def test_the_reader_agrees_with_the_certificate_and_refuses_junk(self) -> None:
        authority = Authority("example machine authority")
        leaf = authority.issue("controller", uris=(inference_client_uri(MACHINE),), usage="client")
        der = der_of(leaf)
        facts = tls_front.peer_facts(der)
        self.assertEqual((facts.serial, facts.uris, facts.client_auth), (serial_of(leaf), (inference_client_uri(MACHINE),), True))
        server = authority.issue("front", ips=("127.0.0.2",), usage="server")
        self.assertFalse(tls_front.peer_facts(der_of(server)).client_auth)
        for junk in (b"", b"\x30", b"\x30\x00", der[:-1], der + b"\x00", b"not a certificate", bytes(100)):
            with self.assertRaises(ValueError):
                tls_front.peer_facts(junk)


if __name__ == "__main__":
    unittest.main()
