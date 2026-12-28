"""FC-PX-11 G1 / test 27f, the worker's half: an input download never reads ahead (ECO-D-105's residual is at most one chunk, <= 1 MiB).

Real sockets, real TLS 1.3 with a scratch certificate, real frames over real pipes; nothing of the transport is mocked.  The one hook is the file write: a download's target file is wrapped so the
test can park the worker after its first write ("the receiver is paused") and count what it has written.  The scratch HTTPS server listens on an ephemeral port of 127.0.0.1 (never 8765 or 8000).

What the sender "accepts" is what its transport took: the sum of the ``send()`` returns on the TLS side, the DATA payload of each frame whose pipe write returned on the stdio side.  The
sender here plays the controller's half only as far as the contract needs (one emission mutex per pair, held until the emission is accepted, a revoke that stops all release); the real
``emit_chunk``, the real per-pair mutex and the real controller ``Window`` credit are Lane B's, and the joint run (27f proper) needs them.  The stdio senders open their window with the credit the
worker's hello asked for, exactly as the controller must once it honours ``download_window_bytes`` (the seam: ssh_sessions.py ``_send_input`` still opens ``Window()`` at 4 MiB).

ECO-D-114: there is no worker-wide download cap any more; the bound is the aggregate over one (machine, repository) pair, reserved before a download opens its connection or stream.  The tests here that
used to saturate "every slot" now run six downloads of one pair and see exactly as many hold the transport as the pair's 1 MiB budget fits; the pair-budget behaviour proper (independence of pairs,
waiting, giving up, no stall) is tests/test_px11_worker_pair_budget.py.
"""
from __future__ import annotations

import hashlib
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest.mock import patch

from forgecommand.worker import client as client_module
from forgecommand.worker import stdio
from forgecommand.worker.client import ControllerClient, ControllerUnreachable
from forgecommand.worker.download_budget import PAIRS
from forgecommand.worker.stdio import ABORT, ACK, CHUNK_BYTES, DATA, HEADER, HELLO, REQUEST, RESPONSE, Channel, ChannelClosed, StdioClient

MIB = 1 << 20
EMIT_UNIT = 16 * 1024                  # (one TLS record: the unit the TLS sender emits)
SERVER_SNDBUF = 32 * 1024              # (named: the scratch server's own SO_SNDBUF, set small so the sender's kernel buffer is not what hides the worker's read-ahead)
FORBIDDEN_PORTS = (8765, 8000)
_REAL_FDOPEN = os.fdopen
CERT_DIR: tempfile.TemporaryDirectory[str] | None = None


def setUpModule() -> None:
    global CERT_DIR
    CERT_DIR = tempfile.TemporaryDirectory(prefix="fc-px11-cert-")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{CERT_DIR.name}/key.pem", "-out", f"{CERT_DIR.name}/cert.pem", "-days", "2", "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)


def tearDownModule() -> None:
    if CERT_DIR is not None:
        CERT_DIR.cleanup()


def measured(label: str, **values: Any) -> None:
    sys.stderr.write("PX11-MEASURE " + label + " " + " ".join(f"{key}={value}" for key, value in values.items()) + "\n")


def wait_for(condition: Callable[[], bool], what: str, limit: float = 30.0) -> None:
    deadline = time.monotonic() + limit
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.01)


def settle(read: Callable[[], int], quiet: float = 0.7, limit: float = 30.0) -> int:
    """The value of ``read`` once it has not changed for ``quiet`` seconds (the sender has run into whatever holds it)."""
    deadline, last, since = time.monotonic() + limit, read(), time.monotonic()
    while time.monotonic() - since < quiet:
        if time.monotonic() > deadline:
            raise AssertionError("the sender never settled")
        time.sleep(0.02)
        current = read()
        if current != last:
            last, since = current, time.monotonic()
    return last


class Sink:
    """Wraps the files a download opens for writing: counts what is written and parks a writer from its second write on until ``release`` is set (the receiver is paused)."""

    def __init__(self, *, pause_after_bytes: int = 1) -> None:
        self.release = threading.Event()
        self.pause_after_bytes = pause_after_bytes
        self.written = 0
        self.parked = 0
        self._lock = threading.Lock()

    def fdopen(self, fd: int, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = _REAL_FDOPEN(fd, mode, *args, **kwargs)
        return _Gated(handle, self) if "w" in mode else handle

    def total(self) -> int:
        with self._lock:
            return self.written

    def park(self) -> None:
        with self._lock:
            self.parked += 1
        self.release.wait(120)
        with self._lock:
            self.parked -= 1

    def add(self, count: int) -> None:
        with self._lock:
            self.written += count


class _Gated:
    def __init__(self, handle: Any, sink: Sink) -> None:
        self._handle, self._sink, self._own = handle, sink, 0

    def write(self, data: bytes) -> int:
        if self._own >= self._sink.pause_after_bytes and not self._sink.release.is_set():
            self._sink.park()
        count = self._handle.write(data)
        self._own += len(data)
        self._sink.add(len(data))
        return count

    def __enter__(self) -> "_Gated":
        return self

    def __exit__(self, *exc: Any) -> None:
        self._handle.__exit__(*exc)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._handle, name)


def sha(data: bytes | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()


# ===================================================================================================== TLS
class TlsSource:
    """A scratch HTTPS server streaming one payload to every GET, 16 KiB per ``send()``, under one emission gate (the per-pair mutex's stand-in); ``revoke`` stops all release."""

    def __init__(self, payload: bytes, *, sndbuf: int | None = SERVER_SNDBUF) -> None:
        assert CERT_DIR is not None
        self.payload, self.sndbuf = memoryview(payload), sndbuf
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(f"{CERT_DIR.name}/cert.pem", f"{CERT_DIR.name}/key.pem")
        self.context = context
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if sndbuf is not None:
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, sndbuf)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        assert self.port not in FORBIDDEN_PORTS
        self.sndbuf_effective = self.listener.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        self.accepted = 0
        self.connections = 0
        self.revoked = threading.Event()
        self._lock = threading.Lock()
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def total(self) -> int:
        with self._lock:
            return self.accepted

    def _serve(self, connection: socket.socket) -> None:
        tls = None
        try:
            if self.sndbuf is not None:
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, self.sndbuf)
            tls = self.context.wrap_socket(connection, server_side=True)
            request = b""
            while b"\r\n\r\n" not in request:
                piece = tls.recv(4096)
                if not piece:
                    return
                request += piece
            with self._lock:
                self.connections += 1
            tls.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(self.payload)}\r\nContent-Type: application/octet-stream\r\n\r\n".encode())
            offset = 0
            while offset < len(self.payload) and not self.revoked.is_set():
                sent = tls.send(self.payload[offset:offset + EMIT_UNIT])
                with self._lock:
                    self.accepted += sent
                offset += sent
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                if tls is not None:
                    tls.close()
            except OSError:
                pass
            try:
                connection.close()
            except OSError:
                pass

    def close(self) -> None:
        self.revoked.set()
        self.listener.close()


class TlsBoundTests(unittest.TestCase):
    PAYLOAD = os.urandom(32 * MIB)

    def client(self, source: TlsSource, *, timeout: float = 30.0) -> ControllerClient:
        assert CERT_DIR is not None
        return ControllerClient("127.0.0.1", source.port, authority_path=Path(CERT_DIR.name) / "cert.pem", server_name="127.0.0.1", timeout=timeout)

    def run_paused(self, source: TlsSource, directory: Path, name: str = "input") -> tuple[ControllerClient, threading.Thread, dict[str, Any]]:
        client = self.client(source)
        outcome: dict[str, Any] = {}

        def work() -> None:
            try:
                client.download("/input", directory / name, expected_sha256=sha(self.PAYLOAD), expected_bytes=len(self.PAYLOAD), max_bytes=64 * MIB)
                outcome["ok"] = True
            except ControllerUnreachable as exc:
                outcome["error"] = str(exc)
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        return client, thread, outcome

    def test_a_paused_download_leaves_at_most_one_chunk_between_the_transport_and_the_file(self) -> None:
        source, sink = TlsSource(self.PAYLOAD), Sink()
        self.addCleanup(source.close)
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            client, thread, outcome = self.run_paused(source, Path(raw))
            wait_for(lambda: sink.parked == 1, "the receiver to be paused")
            accepted = settle(source.total)
            ahead = accepted - sink.total()
            measured("tls-with-fix", server_sndbuf_effective=source.sndbuf_effective, worker_rcvbuf_set=client_module.DOWNLOAD_RCVBUF_BYTES, worker_rcvbuf_effective=client.last_receive_buffer,
                     accepted=accepted, written=sink.total(), accepted_ahead=ahead)
            self.assertLessEqual(ahead, MIB, "the transport accepted more than one chunk ahead of the worker's file")
            self.assertIsNotNone(client.last_receive_buffer)
            sink.release.set()
            thread.join(120)
            self.assertEqual({"ok": True}, outcome)
            self.assertEqual(sha(self.PAYLOAD), sha((Path(raw) / "input").read_bytes()))

    def test_control_without_the_receive_buffer_setting_the_worker_reads_ahead(self) -> None:
        """The test has teeth, and where the read-ahead really lives.  Three connections, the receiver paused after 16 MiB: (1) kernel defaults on both ends: the transport accepts MiBs ahead (asserted);
        (2) the worker's receive buffer left to the kernel but the sender's send buffer small: a few hundred KiB (loopback autotuning of the receive buffer barely grows, so the worker's own setting is
        not what this shows); (3) the worker's fixed receive buffer but the sender's send buffer at the kernel default: still MiBs, because the SENDER's autotuned send buffer is what holds them.  The
        numbers go to the log; (3) is the seam for the controller's side (its TLS download sockets need a small SO_SNDBUF, as this test's scratch server has)."""
        with tempfile.TemporaryDirectory() as raw:
            numbers: dict[str, int] = {}
            for label, rcvbuf, sndbuf in (("default-rcvbuf-small-sndbuf", None, SERVER_SNDBUF), ("default-rcvbuf-default-sndbuf", None, None), ("fixed-rcvbuf-default-sndbuf", client_module.DOWNLOAD_RCVBUF_BYTES, None)):
                source, sink = TlsSource(self.PAYLOAD, sndbuf=sndbuf), Sink(pause_after_bytes=16 * MIB)
                try:
                    with patch.object(os, "fdopen", sink.fdopen), patch.object(client_module, "DOWNLOAD_RCVBUF_BYTES", rcvbuf):
                        client, thread, outcome = self.run_paused(source, Path(raw), label)
                        wait_for(lambda: sink.parked == 1, "the receiver to be paused")
                        accepted = settle(source.total)
                        numbers[label] = accepted - sink.total()
                        measured("tls-control-" + label, worker_rcvbuf_effective=client.last_receive_buffer, server_sndbuf_effective=source.sndbuf_effective, accepted=accepted, written=sink.total(),
                                 accepted_ahead=numbers[label])
                        sink.release.set()
                        thread.join(120)
                        self.assertEqual({"ok": True}, outcome)
                finally:
                    source.close()
        self.assertGreater(numbers["default-rcvbuf-default-sndbuf"], MIB, "left to the kernel, the connection does read ahead: the test would catch it")

    def test_27f_worker_half_six_downloads_on_one_pair_paused_then_revoked(self) -> None:
        total = 6
        fit = MIB // client_module.tls_download_hold(client_module.DOWNLOAD_RCVBUF_BYTES)          # (the downloads of one pair the 1 MiB budget lets hold a connection at once)
        self.assertGreaterEqual(fit, 2)
        self.assertLess(fit, total)
        payload = self.PAYLOAD[:8 * MIB]
        source, sink = TlsSource(payload), Sink()
        self.addCleanup(source.close)
        outcomes: list[dict[str, Any]] = []
        threads = []
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            for index in range(total):
                client = self.client(source, timeout=3.0)
                outcome: dict[str, Any] = {}
                outcomes.append(outcome)

                def work(client: ControllerClient = client, outcome: dict[str, Any] = outcome, index: int = index) -> None:
                    try:
                        client.download("/input", Path(raw) / f"in{index}", expected_sha256=sha(payload), expected_bytes=len(payload), max_bytes=64 * MIB, pair="repo-a")
                        outcome["ok"] = True
                    except ControllerUnreachable as exc:
                        outcome["error"] = str(exc)
                thread = threading.Thread(target=work, daemon=True)
                threads.append(thread)
                thread.start()
            wait_for(lambda: sink.parked == fit, "every permitted download's receiver to be paused")
            accepted = settle(source.total)
            self.assertEqual(fit, source.connections, "a download the budget could not fit opened a connection")
            self.assertEqual(total - fit, PAIRS.state("repo-a")[1], "the rest wait on their pair")
            # the revoke instant: the sender stops releasing; what the transport accepted up to here is all the worker may ever receive
            source.revoked.set()
            written_at_revoke, accepted_at_revoke = sink.total(), accepted
            sink.release.set()
            for thread in threads:
                thread.join(60)
            arrived_after = sink.total() - written_at_revoke
            beyond_released = sink.total() - accepted_at_revoke
            measured("tls-27f", downloads=total, fit=fit, hold_each=client_module.tls_download_hold(client_module.DOWNLOAD_RCVBUF_BYTES), accepted_at_revoke=accepted_at_revoke, written_at_revoke=written_at_revoke,
                     aggregate_arriving_after_revoke=arrived_after, received_beyond_released=beyond_released, worker_rcvbuf_effective=client.last_receive_buffer)
            self.assertLessEqual(arrived_after, MIB, "aggregate bytes arriving after the revoke instant exceed one chunk's 1 MiB")
            self.assertLessEqual(beyond_released, total * EMIT_UNIT, "bytes arrived that the sender never released (beyond the emissions in progress)")
            self.assertTrue(all("error" in outcome for outcome in outcomes), "the revoked streams were cut short, so none completes")
            self.assertTrue(all("waiting" not in outcome["error"] and "unreachable" not in outcome["error"] for outcome in outcomes))

    def test_more_downloads_than_the_pair_holds_at_once_all_complete(self) -> None:
        payload = self.PAYLOAD[:2 * MIB]
        source = TlsSource(payload)
        self.addCleanup(source.close)
        results: list[bool] = []
        with tempfile.TemporaryDirectory() as raw:
            def work(index: int) -> None:
                self.client(source).download("/input", Path(raw) / f"in{index}", expected_sha256=sha(payload), expected_bytes=len(payload), max_bytes=64 * MIB, pair="repo-a")
                results.append(True)
            threads = [threading.Thread(target=work, args=(index,), daemon=True) for index in range(7)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(120)
        self.assertEqual(len(threads), len(results))


# ===================================================================================================== stdio
class CountingWriter:
    """The controller side's writer: a real pipe, with a count of the DATA payload of each frame whose write has returned (what the transport accepted)."""

    def __init__(self, inner: Any) -> None:
        self.inner, self.accepted, self.frames = inner, 0, 0
        self.lock = threading.Lock()

    def write(self, data: bytes) -> int:
        result = self.inner.write(data)
        kind, _stream, length = HEADER.unpack(data[:HEADER.size])
        with self.lock:
            self.frames += 1
            if kind == DATA:
                self.accepted += length
        return result if result is not None else len(data)

    def flush(self) -> None:
        self.inner.flush()

    def close(self) -> None:
        self.inner.close()

    def total(self) -> int:
        with self.lock:
            return self.accepted


class StdioSource:
    """The controller's side over two real pipes: answers hello (confirming ``confirm`` as the download window, or nothing), serves ``/ping`` and any other GET as the payload; each DATA frame
    is emitted under one gate (the per-pair mutex's stand-in: held until the pipe write has returned) after the stream's window credit (``credit``) has been taken."""

    def __init__(self, payload: bytes, *, confirm: int | None, credit: int) -> None:
        up_r, up_w = os.pipe()          # worker -> controller
        down_r, down_w = os.pipe()      # controller -> worker
        self.payload, self.confirm, self.credit = payload, confirm, credit
        self.counter = CountingWriter(_REAL_FDOPEN(down_w, "wb", buffering=0))
        self.controller = Channel(_REAL_FDOPEN(up_r, "rb", buffering=1 << 16), self.counter)       # type: ignore[arg-type]
        self.worker_channel = Channel(_REAL_FDOPEN(down_r, "rb", buffering=1 << 16), _REAL_FDOPEN(up_w, "wb", buffering=0))
        self.gate = threading.Lock()
        self.revoked = threading.Event()
        self.aborted: set[int] = set()
        self.requested = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def client(self, *, timeout: float = 30.0) -> StdioClient:
        client = StdioClient(self.worker_channel, timeout=timeout)
        client.start("test")
        return client

    def revoke(self) -> int:
        with self.gate:
            self.revoked.set()
            return self.counter.total()

    def _serve(self) -> None:
        try:
            while True:
                frame = self.controller.read_frame()
                if frame is None:
                    return
                kind, stream, payload = frame
                if kind == HELLO:
                    reply: dict[str, Any] = {"protocol": stdio.PROTOCOL, "role": "controller"}
                    if self.confirm is not None:
                        reply["download_window_bytes"] = self.confirm
                    self.controller.send_json(HELLO, 0, reply)
                elif kind == ACK:
                    self.controller.acknowledged(stream, payload)
                elif kind == ABORT:
                    self.aborted.add(stream)
                    self.controller.close_window(stream)
                elif kind == REQUEST:
                    head = self.controller.parse_head(payload)
                    if head["path"] == "/ping":
                        self.controller.send_json(RESPONSE, stream, {"status": 200, "headers": {}, "body_bytes": 2})
                        self.controller.send_body(stream, b"{}")
                    else:
                        self.requested += 1
                        threading.Thread(target=self._send_input, args=(stream,), daemon=True).start()
        except ChannelClosed:
            return

    def _emit(self, stream: int, chunk: bytes) -> bool:
        with self.gate:
            if self.revoked.is_set():
                return False
            before = self.counter.frames
            self.controller.send(DATA, stream, chunk, bulk=True)
            wait_for(lambda: self.counter.frames > before, "the frame to be accepted by the pipe", 10.0)
            return True

    def _send_input(self, stream: int) -> None:
        window = self.controller.open_window(stream, self.credit)
        try:
            self.controller.send_json(RESPONSE, stream, {"status": 200, "headers": {}, "body_bytes": len(self.payload)})
            offset = 0
            while offset < len(self.payload):
                chunk = self.payload[offset:offset + CHUNK_BYTES]
                window.take(len(chunk))
                if not self._emit(stream, chunk):
                    return
                offset += len(chunk)
        except ChannelClosed:
            return

    def close(self) -> None:
        self.revoked.set()
        self.controller.close()
        self.worker_channel.close()


class StdioBoundTests(unittest.TestCase):
    PAYLOAD = os.urandom(16 * MIB)

    def download_thread(self, client: StdioClient, directory: Path, name: str, payload: bytes, pair: str | None = None) -> tuple[threading.Thread, dict[str, Any]]:
        outcome: dict[str, Any] = {}

        def work() -> None:
            try:
                client.download("/input", directory / name, expected_sha256=sha(payload), expected_bytes=len(payload), max_bytes=64 * MIB, pair=pair)
                outcome["ok"] = True
            except ControllerUnreachable as exc:
                outcome["error"] = str(exc)
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        return thread, outcome

    def test_a_paused_receiver_holds_the_sender_to_its_window_and_small_frames_still_pass(self) -> None:
        source = StdioSource(self.PAYLOAD, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.DOWNLOAD_WINDOW_BYTES)
        self.addCleanup(source.close)
        client, sink = source.client(), Sink()
        self.assertEqual(stdio.DOWNLOAD_WINDOW_BYTES, client.download_window)
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            thread, outcome = self.download_thread(client, Path(raw), "input", self.PAYLOAD)
            wait_for(lambda: sink.parked == 1, "the receiver to be paused")
            accepted = settle(source.counter.total)
            ahead = accepted - sink.total()
            started = time.monotonic()
            self.assertEqual(200, client.get_json("/ping").status)            # (a small frame passes while the bulk stream is held)
            ping_seconds = time.monotonic() - started
            measured("stdio-with-fix", download_window=stdio.DOWNLOAD_WINDOW_BYTES, accepted=accepted, written=sink.total(), accepted_ahead=ahead, ping_seconds=round(ping_seconds, 3))
            self.assertLessEqual(ahead, MIB)
            self.assertLessEqual(ahead, stdio.DOWNLOAD_WINDOW_BYTES + CHUNK_BYTES)
            sink.release.set()
            thread.join(120)
            self.assertEqual({"ok": True}, outcome)
            self.assertEqual(sha(self.PAYLOAD), sha((Path(raw) / "input").read_bytes()))

    def test_control_a_controller_that_keeps_the_bulk_window_is_not_held_to_a_chunk(self) -> None:
        """The seam: a controller that does not confirm the download window keeps its 4 MiB credit, and the sender runs that far ahead of the paused worker (the transfer still works)."""
        source = StdioSource(self.PAYLOAD, confirm=None, credit=stdio.WINDOW_BYTES)
        self.addCleanup(source.close)
        client, sink = source.client(), Sink()
        self.assertIsNone(client.download_window)
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            thread, outcome = self.download_thread(client, Path(raw), "input", self.PAYLOAD)
            wait_for(lambda: sink.parked == 1, "the receiver to be paused")
            accepted = settle(source.counter.total)
            ahead = accepted - sink.total()
            measured("stdio-control-bulk-window", accepted=accepted, written=sink.total(), accepted_ahead=ahead)
            self.assertGreater(ahead, MIB)
            sink.release.set()
            thread.join(120)
            self.assertEqual({"ok": True}, outcome)
            self.assertEqual(sha(self.PAYLOAD), sha((Path(raw) / "input").read_bytes()))

    def test_a_sender_that_overruns_the_confirmed_window_is_cut_off(self) -> None:
        source = StdioSource(self.PAYLOAD, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.WINDOW_BYTES)        # (confirms a small window, sends against a large one)
        self.addCleanup(source.close)
        client, sink = source.client(), Sink()
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            thread, outcome = self.download_thread(client, Path(raw), "input", self.PAYLOAD)
            wait_for(lambda: sink.parked == 1, "the receiver to be paused")
            wait_for(lambda: bool(source.aborted), "the worker to cut the stream off")
            sink.release.set()
            thread.join(60)
            self.assertIn("more than the window", outcome.get("error", ""))
            self.assertFalse((Path(raw) / "input").exists())
            self.assertEqual(200, client.get_json("/ping").status)            # (the session itself is fine)

    def test_27f_worker_half_six_downloads_on_one_pair_paused_then_revoked(self) -> None:
        total = 6
        fit = MIB // (stdio.DOWNLOAD_WINDOW_BYTES + stdio.MAX_FRAME_BYTES)
        self.assertGreaterEqual(fit, 2)
        self.assertLess(fit, total)
        payload = self.PAYLOAD[:8 * MIB]
        source = StdioSource(payload, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.DOWNLOAD_WINDOW_BYTES)
        self.addCleanup(source.close)
        client, sink = source.client(timeout=3.0), Sink()
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            started = [self.download_thread(client, Path(raw), f"in{index}", payload, pair="repo-a") for index in range(total)]
            wait_for(lambda: sink.parked == fit, "every permitted download's receiver to be paused")
            settle(source.counter.total)
            self.assertEqual(fit, source.requested, "a download the budget could not fit sent its request")
            self.assertEqual(total - fit, PAIRS.state("repo-a")[1])
            written_at_revoke = sink.total()
            accepted_at_revoke = source.revoke()         # (the sender stops releasing; an emission in progress has returned: the gate is held until it has)
            sink.release.set()
            for thread, _outcome in started:
                thread.join(60)
            arrived_after = sink.total() - written_at_revoke
            beyond_released = sink.total() - accepted_at_revoke
            measured("stdio-27f", downloads=total, fit=fit, hold_each=stdio.DOWNLOAD_WINDOW_BYTES + stdio.MAX_FRAME_BYTES, download_window=stdio.DOWNLOAD_WINDOW_BYTES, accepted_at_revoke=accepted_at_revoke,
                     written_at_revoke=written_at_revoke, aggregate_arriving_after_revoke=arrived_after, received_beyond_released=beyond_released)
            self.assertLessEqual(arrived_after, MIB)
            self.assertLessEqual(arrived_after, fit * stdio.DOWNLOAD_WINDOW_BYTES + fit * CHUNK_BYTES)
            self.assertEqual(0, beyond_released, "bytes arrived that were never released")
            self.assertTrue(all("error" in outcome for _thread, outcome in started))
            self.assertEqual(200, client.get_json("/ping").status)

    def test_more_downloads_than_the_pair_holds_at_once_all_complete_over_one_session(self) -> None:
        payload = self.PAYLOAD[:2 * MIB]
        source = StdioSource(payload, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.DOWNLOAD_WINDOW_BYTES)
        self.addCleanup(source.close)
        client = source.client()
        with tempfile.TemporaryDirectory() as raw:
            started = [self.download_thread(client, Path(raw), f"in{index}", payload) for index in range(7)]
            for thread, _ in started:
                thread.join(120)
            self.assertTrue(all(outcome == {"ok": True} for _thread, outcome in started), [outcome for _t, outcome in started])


if __name__ == "__main__":
    unittest.main()
