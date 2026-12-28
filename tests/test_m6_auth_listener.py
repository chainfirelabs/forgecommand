"""M6-AUTH: the listeners' boundaries.  The loopback answer once accounts exist, the Host header without a port, one client's share of the connections, and one credential's share of
the request slots.  Every listener here binds a scratch port on 127.0.0.1; a test that needs a second client address connects from 127.0.0.2 or 127.0.0.3 (all on this machine)."""
from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from unittest.mock import patch

from forgecommand import __version__, service
from forgecommand.intents import IntentInvalid
from forgecommand.queries import QueryService
from forgecommand.service import make_handler, validate_allowed_hosts
from tests import fast_fixtures
from tests.account_world import LevelWorld
from tests.test_intent_transports import TransportWorld
from tests.test_loopback_admin_feeds import _Loopback


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class LoopbackWithAccountsTests(LevelWorld):
    def test_the_loopback_answer_names_no_work_and_no_sign_in_once_accounts_exist(self) -> None:
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="session:abcd", event_type="SIGN_IN", reason="a person signed in with a password", controller_version=__version__, policy_version="test",
                          details={"account_name": "Sam", "device_label": "sam-laptop", "address": "192.0.2.44"})
        lo = _Loopback()
        lo.start(self)
        status, timeline = lo.get("/api/v1/timeline")
        self.assertEqual(200, status, timeline)
        self.assertNotIn("signin", {item.get("kind") for item in timeline["data"]["events"]}, timeline)
        self.assertNotIn("Sam signed in", json.dumps(timeline))
        status, repositories = lo.get("/api/v1/repositories")
        self.assertEqual((200, []), (status, repositories["data"]), repositories)
        status, dashboard = lo.get("/api/v1/dashboard")
        self.assertEqual(200, status, dashboard)
        text = json.dumps(dashboard)
        for name in (self.tasks[0], "acme/second"):
            self.assertNotIn(name, text)


def _fake_request(handler: type, host_header: str, bound: tuple[str, int], *, tls: bool = False, origin: str | None = None):
    """A handler instance with only what the Host and Origin checks read: its headers, the server's bound address and the TLS fact."""
    request = handler.__new__(handler)
    request.headers = {"Host": host_header, **({"Origin": origin} if origin else {})}
    request.server = type("Bound", (), {"server_address": bound})()
    request.transport_tls = tls
    return request

def _host_check(handler: type, request: object) -> None:
    """The listener's Host check, called on a fake request (one reach into the handler for the whole module)."""
    handler._host_check(request)


def _origin_check(handler: type, request: object) -> None:
    """The listener's Origin check, called on a fake request."""
    handler._origin_check(request)


class HostWithoutPortTests(TransportWorld):
    def handler(self, **kwargs: object) -> type:
        return make_handler(str(self.db.path), check_host=True, boundary="private-network", **kwargs)  # type: ignore[arg-type]

    def test_a_host_without_a_port_is_the_https_default_on_the_tls_listener(self) -> None:
        handler = self.handler(tls_listener=True, tls_names=("ops.example.test",), host="192.0.2.10", port=443)
        request = _fake_request(handler, "ops.example.test", ("192.0.2.10", 443), tls=True, origin="https://ops.example.test")
        _host_check(handler, request)        # (no exception: accepted)
        _origin_check(handler, request)      # the browser's https://ops.example.test is the same origin as Host ops.example.test
        explicit = _fake_request(handler, "ops.example.test:443", ("192.0.2.10", 443), tls=True, origin="https://ops.example.test")
        _host_check(handler, explicit)
        _origin_check(handler, explicit)     # a proxy that adds :443 still matches the origin the browser sends

    def test_allow_host_accepts_a_bare_name_and_a_refusal_names_the_host_received(self) -> None:
        self.assertEqual(("ops.example.test",), validate_allowed_hosts(["ops.example.test"]))
        handler = self.handler(allowed_hosts=("ops.example.test",), host="127.0.0.1", port=8766, trusted_proxies=("127.0.0.1",))
        _host_check(handler, _fake_request(handler, "ops.example.test", ("127.0.0.1", 8766)))
        _host_check(handler, _fake_request(handler, "ops.example.test:443", ("127.0.0.1", 8766)))
        with self.assertRaises(IntentInvalid) as refused:
            _host_check(handler, _fake_request(handler, "other.example.test", ("127.0.0.1", 8766)))
        self.assertIn("other.example.test", str(refused.exception))


def _raw_get(port: int, source: str, path: str = "/api/v1/session", token: str | None = None) -> int:
    with socket.create_connection(("127.0.0.1", port), timeout=10, source_address=(source, 0)) as connection:
        auth = f"Authorization: Bearer {token}\r\n" if token else ""
        connection.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Connection: close\r\n\r\n".encode())
        data = b""
        while chunk := connection.recv(65536):
            data += chunk
    return int(data.split(b" ", 2)[1]) if data else 0


class ConnectionShareTests(TransportWorld):
    def test_one_client_cannot_hold_more_than_its_share_of_the_connections(self) -> None:
        token, _principal = self.token_principal("reader", "human", "read")
        port = self.api()
        held = []
        try:
            for _ in range(service.MAX_CONNECTIONS_PER_LISTENER):
                held.append(socket.create_connection(("127.0.0.1", port), timeout=10, source_address=("127.0.0.2", 0)))
            time.sleep(0.3)
            self.assertEqual(200, _raw_get(port, "127.0.0.3", token=token))      # another client still gets in while the first holds every socket it opened
        finally:
            for item in held:
                item.close()

    def test_a_connection_that_sends_nothing_is_closed_after_the_idle_deadline(self) -> None:
        self.token_principal("reader", "human", "read")
        with patch.object(service, "HEADER_IDLE_SECONDS", 0.5):
            port = self.api()
            with socket.create_connection(("127.0.0.1", port), timeout=5, source_address=("127.0.0.2", 0)) as idle:
                started = time.monotonic()
                self.assertEqual(b"", idle.recv(1024))
                self.assertLess(time.monotonic() - started, 3.0)


class RequestSlotShareTests(TransportWorld):
    def test_a_flooding_token_cannot_starve_another_principals_session_read(self) -> None:
        flood, _f = self.token_principal("flooder", "automation", "read")
        victim, _v = self.token_principal("victim", "human", "read")
        port = self.api()
        original = QueryService.project
        inside = [0]
        lock = threading.Lock()

        def slow(self_, name, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
            if name == "dashboard":
                with lock:
                    inside[0] += 1
                time.sleep(2.0)
            return original(self_, name, *args, **kwargs)

        with patch.object(QueryService, "project", slow):
            threads = [threading.Thread(target=_raw_get, args=(port, "127.0.0.2", "/api/v1/dashboard", flood), daemon=True) for _ in range(service.REQUEST_SLOTS_PER_LISTENER + 8)]
            for thread in threads:
                thread.start()
            deadline = time.monotonic() + 5
            while inside[0] < 4 and time.monotonic() < deadline:
                time.sleep(0.02)
            time.sleep(0.3)
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10, source_address=("127.0.0.3", 0))
            connection.request("GET", "/api/v1/session", headers={"Authorization": f"Bearer {victim}", "Host": f"127.0.0.1:{port}"})
            status = connection.getresponse().status
            connection.close()
            for thread in threads:
                thread.join(15)
        self.assertEqual(200, status)
        self.assertLessEqual(inside[0], service.REQUEST_SLOTS_PER_LISTENER + 8)
