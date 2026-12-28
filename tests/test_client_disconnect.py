"""A client that goes away mid-response is one quiet debug line: no traceback, no "request failed" error, and no second write to the dead socket."""
from __future__ import annotations

import logging
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

from forgecommand import service as service_module
from forgecommand.service import BackgroundServer, make_handler
from tests import fast_fixtures
from tests.intent_world import IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ClientGoneTests(IntentWorld):
    def test_a_client_that_closes_mid_response_is_one_debug_line_and_no_second_write(self) -> None:
        closed = threading.Event()
        sends: list[int] = []
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        base = make_handler(str(self.db.path), host="127.0.0.1", port=port)

        class Slow(base):  # type: ignore[misc, valid-type]
            def end_headers(self) -> None:
                closed.wait(5)                 # the client has closed its end before anything is written
                super().end_headers()          # the head reaches the closed socket; the peer answers with a reset
                time.sleep(0.3)                # the reset arrives before the body is written

            def _send(self, *args: object, **kwargs: object) -> None:
                sends.append(1)
                super()._send(*args, **kwargs)  # type: ignore[arg-type]

        server = ThreadingHTTPServer(("127.0.0.1", port), Slow)
        background = BackgroundServer(server, "client-gone").start()
        self.addCleanup(background.stop)
        with self.assertLogs("forgecommand", level=logging.DEBUG) as logs:
            client = socket.create_connection(("127.0.0.1", port), timeout=5)
            client.sendall(f"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"))
            client.close()
            closed.set()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not any("went away" in record.getMessage() for record in logs.records):
                time.sleep(0.05)
            logging.getLogger("forgecommand").debug("probe")   # assertLogs needs one record even when the fix is missing
        failed = [record for record in logs.records if record.levelno >= logging.WARNING or record.exc_info]
        self.assertEqual([], [record.getMessage() for record in failed])
        gone = [record for record in logs.records if "went away" in record.getMessage()]
        self.assertEqual(1, len(gone), [record.getMessage() for record in logs.records])
        self.assertEqual(logging.DEBUG, gone[0].levelno)
        self.assertEqual(1, len(sends), "a failed send is never followed by a second write to the dead socket")


class _State:
    def __init__(self, context: ssl.SSLContext) -> None:
        self._context = context

    def context(self) -> ssl.SSLContext:
        return self._context


class TlsClientGoneTests(IntentWorld):
    """Over the controller's own TLS a client that closes mid-response surfaces as ssl.SSLEOFError, not BrokenPipeError: the same quiet line.  A failed handshake keeps its own
    handling (closed with no answer, nothing logged as a client that went away)."""

    def setUp(self) -> None:
        super().setUp()
        work = Path(tempfile.mkdtemp(prefix="tls-gone-", dir=os.environ.get("TMPDIR")))
        self.addCleanup(shutil.rmtree, work, True)
        self.cert, key = work / "cert.pem", work / "key.pem"
        made = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(key), "-out", str(self.cert),
                               "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                              capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"}, check=False)
        self.assertEqual(0, made.returncode, made.stderr)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, key)
        self.state = _State(context)

    def _server(self, closed: threading.Event, sends: list[int]) -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        base = make_handler(str(self.db.path), host="127.0.0.1", port=port, tls_listener=True)

        class Slow(base):  # type: ignore[misc, valid-type]
            def end_headers(self) -> None:
                closed.wait(5)                 # the client has closed its end before anything is written
                super().end_headers()

            def _send(self, *args: object, **kwargs: object) -> None:
                sends.append(1)
                super()._send(*args, **kwargs)  # type: ignore[arg-type]

        class Server(getattr(service_module, "_TLSMixin"), ThreadingHTTPServer):  # type: ignore[misc]
            tls_state = self.state

        server = Server(("127.0.0.1", port), Slow)
        self.addCleanup(BackgroundServer(server, "tls-client-gone").start().stop)
        return port

    def test_a_tls_client_that_closes_mid_response_is_one_debug_line_and_no_second_write(self) -> None:
        closed, sends = threading.Event(), []
        port = self._server(closed, sends)
        client_context = ssl.create_default_context(cafile=str(self.cert))
        with self.assertLogs("forgecommand", level=logging.DEBUG) as logs:
            raw = socket.create_connection(("127.0.0.1", port), timeout=5)
            client = client_context.wrap_socket(raw, server_hostname="localhost")
            client.sendall(f"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"))
            time.sleep(0.3)                    # the request is read before the client goes
            client.close()
            closed.set()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not any("went away" in record.getMessage() or record.exc_info for record in logs.records):
                time.sleep(0.05)
            time.sleep(0.2)
            logging.getLogger("forgecommand").debug("probe")
        failed = [record.getMessage() for record in logs.records if record.levelno >= logging.WARNING or record.exc_info]
        self.assertEqual([], failed)
        gone = [record for record in logs.records if "went away" in record.getMessage()]
        self.assertEqual(1, len(gone), [record.getMessage() for record in logs.records])
        self.assertEqual(logging.DEBUG, gone[0].levelno)
        self.assertEqual(1, len(sends), "a failed send is never followed by a second write to the dead socket")

    def test_a_failed_handshake_keeps_its_own_handling(self) -> None:
        closed, sends = threading.Event(), []
        closed.set()
        port = self._server(closed, sends)
        with self.assertLogs("forgecommand", level=logging.DEBUG) as logs:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:      # plain HTTP to the TLS listener
                raw.sendall(b"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                self.assertIn(raw.recv(4096)[:1], (b"", b"\x15"))     # nothing, or at most a TLS alert: never an HTTP answer
            refusing = ssl.create_default_context()                  # a client that does not trust the certificate
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw, self.assertRaises(ssl.SSLCertVerificationError):
                refusing.wrap_socket(raw, server_hostname="localhost")
            time.sleep(0.5)
            logging.getLogger("forgecommand").debug("probe")
        self.assertEqual([], sends, "no request was ever handled")
        self.assertEqual([], [record.getMessage() for record in logs.records if "went away" in record.getMessage() or record.exc_info or record.levelno >= logging.WARNING])

    def test_peer_gone_is_only_the_peer_gone_errors(self) -> None:
        from forgecommand.service import PEER_GONE_ERRORS
        for gone in (BrokenPipeError(), ConnectionResetError(), ConnectionAbortedError(), ssl.SSLEOFError(), ssl.SSLZeroReturnError()):
            self.assertIsInstance(gone, PEER_GONE_ERRORS)
        for other in (ssl.SSLCertVerificationError(), ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number"), TimeoutError(), OSError()):
            self.assertNotIsInstance(other, PEER_GONE_ERRORS)


if __name__ == "__main__":
    import unittest
    unittest.main()
