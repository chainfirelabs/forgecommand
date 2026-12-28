"""Stage 12A: CLI, Unix control socket, and authenticated API produce the same intents; the loopback API stays read-only."""
from __future__ import annotations

import http.client
import io
import json
import os
import shutil
import socket
import stat
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.cli import main
from forgecommand.errors import ConductorError
from forgecommand.intents import MAX_NETWORK_BODY_BYTES
from forgecommand.service import (
    BackgroundServer, HANDLER_TIMEOUT_SECONDS, REQUEST_SLOTS_PER_LISTENER, build_api_server, build_control_socket_server, make_handler,
    parse_listen_address, peer_credentials, serve, validate_allowed_origins, validate_published_port,
)
from tests.script_rules import page_script
from tests.intent_world import IntentWorld
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("localhost", timeout=10)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(self._path)


def call(connection: http.client.HTTPConnection, method: str, path: str, *, headers: dict[str, str] | None = None, body: object = None) -> tuple[int, dict[str, str], dict | bytes]:
    payload = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    merged = dict(headers or {})
    if payload is not None:
        merged.setdefault("Content-Type", "application/json")
    connection.request(method, path, body=payload, headers=merged)
    response = connection.getresponse()
    raw = response.read()
    connection.close()
    try:
        decoded: dict | bytes = json.loads(raw)
    except ValueError:
        decoded = raw
    return response.status, {key.lower(): value for key, value in response.getheaders()}, decoded


class TransportWorld(IntentWorld):
    servers: list[ThreadingHTTPServer]

    def start(self, server: ThreadingHTTPServer, name: str) -> BackgroundServer:
        self.__dict__.setdefault("servers", []).append(server)
        background = BackgroundServer(server, name).start()
        self.addCleanup(background.stop)
        return background

    def api(self, **kwargs: object) -> int:
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens, **kwargs)
        self.start(server, "test-api")
        return server.server_address[1]

    def socket_path(self) -> str:
        directory = tempfile.mkdtemp(dir="/tmp", prefix="fc-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        return f"{directory}/c.sock"

    def control_socket(self, **kwargs: object) -> str:
        path = self.socket_path()
        self.start(build_control_socket_server(path, database_path=str(self.db.path), safe_settings=None, intents=self.service, state_dir=self.state_dir, **kwargs), "test-socket")
        return path

    def bearer(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def api_post(self, port: int, token: str | None, envelope: object, **headers: str) -> tuple[int, dict[str, str], dict | bytes]:
        merged = {**(self.bearer(token) if token else {}), **headers}
        return call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "POST", "/api/v1/intents", headers=merged, body=envelope)


class AuthenticatedApiTests(TransportWorld):
    def test_listen_address_must_be_a_literal_ip_with_a_port(self) -> None:
        self.assertEqual(("192.168.1.20", 8766), parse_listen_address("192.168.1.20:8766"))
        self.assertEqual(("::1", 9000), parse_listen_address("[::1]:9000"))
        for bad in ("localhost:8766", "192.168.1.20", "1.2.3.4:99999", ":80", "1.2.3.4:x", "example.com:80"):
            with self.subTest(bad), self.assertRaises(ConductorError):
                parse_listen_address(bad)

    def test_listener_refuses_to_start_without_an_active_token(self) -> None:
        with self.assertRaisesRegex(ConductorError, "no active access token"):
            build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens)
        issued = self.tokens.issue(principal_id="gone", kind="human", scopes=["read"], expires_in_seconds=3600, actor="a")
        self.tokens.revoke(issued["token_id"], actor="a", reason="r")
        with self.assertRaisesRegex(ConductorError, "no active access token"):
            build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens)
        self.token_principal("alive", "human", "read")
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens)
        server.server_close()

    def test_build_api_server_can_wait_for_the_first_token_and_binds_nothing_until_then(self) -> None:
        self.assertIsNone(build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens, wait_for_token=True))
        with self.assertRaisesRegex(ConductorError, "every network interface"):   # the address is still validated while waiting
            build_api_server("0.0.0.0:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens, wait_for_token=True)
        self.token_principal("alive", "human", "read")
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens, wait_for_token=True)
        self.assertIsNotNone(server)
        server.server_close()

    def test_serve_refuses_a_bad_control_socket_and_a_wide_default_listener(self) -> None:
        with self.assertRaisesRegex(ConductorError, "absolute"):
            serve(self.controller, "127.0.0.1", 0, control_socket="relative.sock")
        with self.assertRaisesRegex(ConductorError, "loopback"):
            serve(self.controller, "0.0.0.0", 0)  # the default listener is still loopback-only

    def test_reads_need_a_token_with_the_read_scope(self) -> None:
        reader, _ = self.token_principal("reader", "human", "read")
        writer, _ = self.token_principal("writer", "human", "control:switch")
        port = self.api()
        for path in ("/health", "/api/v1/status", "/api/v1/tasks", "/api/v1/dashboard", "/api/v1/events"):
            with self.subTest(path):
                status, headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", path)
                self.assertEqual(401, status)
                self.assertEqual("Bearer", headers["www-authenticate"])
                self.assertEqual("unauthenticated", body["error"])
                self.assertEqual(401, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", path, headers=self.bearer("fct1." + "0" * 16 + "." + "0" * 64))[0])
                self.assertEqual(403, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", path, headers=self.bearer(writer))[0])
        status, headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers=self.bearer(reader))
        self.assertEqual(200, status)
        self.assertEqual({"T1", "T2", "T3", "T4"}, {item["task_id"] for item in body["data"]})
        self.assertEqual("private-network", headers["x-forgecommand-data-boundary"])
        self.assertNotIn("set-cookie", headers)
        self.assertEqual(200, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/health", headers=self.bearer(reader))[0])

    def test_the_dashboard_shell_loads_without_a_token_because_it_holds_no_data(self) -> None:
        self.token_principal("reader", "human", "read")
        port = self.api()
        for path in ("/", "/dashboard", "/assets/dashboard.css", "/assets/dashboard.js"):
            self.assertEqual(200, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", path)[0], path)
        script = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "dashboard.js").read_text()
        self.assertIn("Authorization", script)
        self.assertIn("sessionStorage", script)
        self.assertIn("credentials:'omit'", script)
        self.assertNotIn("localStorage", page_script(script))
        self.assertNotIn("document.cookie", script)

    def test_expired_and_revoked_tokens_are_refused_on_reads_and_intents(self) -> None:
        short, _ = self.token_principal("short", "human", "read", "control:switch", seconds=120)
        revoked, _ = self.token_principal("temp", "human", "read", "control:switch")
        port = self.api()
        envelope = self.envelope("controller.pause", "controller")
        self.assertEqual(200, self.api_post(port, short, envelope)[0])
        self.tokens.revoke(revoked.split(".")[1], actor="a", reason="r")
        self.assertEqual(401, self.api_post(port, revoked, self.envelope("controller.resume", "controller"))[0])
        self.assertEqual(401, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers=self.bearer(revoked))[0])
        self.clock.advance(seconds=300)
        self.assertEqual(401, self.api_post(port, short, self.envelope("controller.resume", "controller"))[0])
        self.assertTrue(self.flag("paused"))

    def test_post_intents_pipeline_over_http(self) -> None:
        human, _ = self.token_principal("person", "human", "read", "control:switch", "task:review", "task:cancel", "publication:approve")
        robot, _ = self.token_principal("robot", "automation", "read", "control:switch", "task:review", "publication:approve")
        port = self.api()
        status, _headers, body = self.api_post(port, human, self.envelope("controller.drain", "controller", idempotency_key="http-1"))
        self.assertEqual((200, "SUCCEEDED", {"workers_drain": True}), (status, body["outcome"], body["result"]))
        self.assertTrue(self.flag("workers_drain"))
        (row,) = self.intent_rows()
        self.assertEqual(("person", "human", "token"), (row["principal_id"], row["principal_kind"], row["auth_method"]))
        # replay returns the stored result; a different request with the same key conflicts
        status, _h, again = self.api_post(port, human, self.envelope("controller.drain", "controller", idempotency_key="http-1"))
        self.assertEqual((200, True, body["intent_id"]), (status, again["idempotent_replay"], again["intent_id"]))
        status, _h, conflict = self.api_post(port, human, self.envelope("controller.undrain", "controller", idempotency_key="http-1"))
        self.assertEqual((409, "conflict"), (status, conflict["error"]))
        # wrong scope, automation approving, expiry, precondition, controller refusal
        reader, _ = self.token_principal("reader", "human", "read")
        self.assertEqual(403, self.api_post(port, reader, self.envelope("controller.pause", "controller"))[0])
        status, _h, refused = self.api_post(port, robot, self.envelope("task.approve", "T1", {"reason": "auto"}))
        self.assertEqual(403, status)
        self.assertIn("human", refused["message"])
        self.assertEqual([], self.audit("TASK_APPROVED"))
        stale = self.envelope("controller.pause", "controller", lifetime_seconds=60)
        self.clock.advance(seconds=120)
        status, _h, expired = self.api_post(port, human, stale)
        self.assertEqual((410, "expired"), (status, expired["error"]))
        digest = self.service.precondition_digest("task.cancel", "T1")
        self.controller.transition("T1", "CANCEL_REQUESTED", actor="test", reason="moved")
        status, _h, moved = self.api_post(port, human, self.envelope("task.cancel", "T1", {"reason": "Canceled in the test"}, precondition_digest=digest))
        self.assertEqual((412, "precondition_failed"), (status, moved["error"]))
        status, _h, failed = self.api_post(port, human, self.envelope("task.cancel", "NOPE", {"reason": "Canceled in the test"}))
        self.assertEqual((422, "FAILED"), (status, failed["outcome"]))
        self.assertIn("There is no task NOPE", failed["error"]["message"])
        status, _h, invalid = self.api_post(port, human, {**self.envelope("controller.pause", "controller"), "sneaky": True})
        self.assertEqual((400, "invalid_intent"), (status, invalid["error"]))
        status, _h, unauthenticated = self.api_post(port, None, self.envelope("controller.pause", "controller"))
        self.assertEqual((401, "unauthenticated"), (status, unauthenticated["error"]))
        self.assertFalse(self.flag("paused"))

    def test_malformed_requests_are_refused_and_never_reach_the_controller(self) -> None:
        token, _ = self.token_principal("person", "human", "control:switch")
        port = self.api()
        url = ("127.0.0.1", port)
        good = self.envelope("controller.pause", "controller")
        cases = [
            ("wrong type", {"Authorization": f"Bearer {token}", "Content-Type": "text/plain"}, json.dumps(good).encode(), 400),
            ("not json", {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, b"{nope", 400),
            ("array", {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, b"[]", 400),
            ("too large", {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, b'{"x":"' + b"a" * MAX_NETWORK_BODY_BYTES + b'"}', 413),
            ("no body", {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, b"", 400),
        ]
        for label, headers, body, expected in cases:
            with self.subTest(label):
                connection = http.client.HTTPConnection(*url, timeout=10)
                connection.request("POST", "/api/v1/intents", body=body, headers=headers)
                response = connection.getresponse(); response.read(); connection.close()
                self.assertEqual(expected, response.status)
        self.assertEqual(404, call(http.client.HTTPConnection(*url, timeout=10), "POST", "/api/v1/other", headers=self.bearer(token), body=good)[0])
        for method in ("PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"):
            self.assertEqual(405, call(http.client.HTTPConnection(*url, timeout=10), method, "/api/v1/intents", headers=self.bearer(token))[0], method)
        self.assertEqual([], self.intent_rows())
        self.assertFalse(self.flag("paused"))

    def test_origin_is_checked_and_no_cors_or_cookies_are_offered(self) -> None:
        token, _ = self.token_principal("person", "human", "read", "control:switch")
        port = self.api(allowed_origins=("https://dash.example.test",))
        def envelope():
            return self.envelope("controller.pause", "controller")
        status, _h, body = self.api_post(port, token, envelope(), Origin="https://evil.example.test")
        self.assertEqual((403, "forbidden"), (status, body["error"]))
        self.assertFalse(self.flag("paused"))
        self.assertEqual(403, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers={**self.bearer(token), "Origin": "https://evil.example.test"})[0])
        status, headers, _b = self.api_post(port, token, envelope(), Origin=f"http://127.0.0.1:{port}")
        self.assertEqual(200, status)
        self.assertNotIn("set-cookie", headers)
        self.assertNotIn("access-control-allow-origin", headers)
        status, headers, _b = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers={**self.bearer(token), "Origin": "https://dash.example.test"})
        self.assertEqual(200, status)
        self.assertNotIn("access-control-allow-origin", headers)


class LoopbackListenerTests(TransportWorld):
    def test_default_loopback_listener_is_still_read_only(self) -> None:
        token, _ = self.token_principal("person", "human", "read", "control:switch")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        for extra in ({}, {"intents": self.service}):  # even handed a service, no authenticator means no writes
            server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port, **extra))
            background = BackgroundServer(server, "test-loopback").start()
            try:
                self.assertEqual(200, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/health")[0])
                for headers in ({}, self.bearer(token)):
                    status, response_headers, _body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "POST", "/api/v1/intents", headers=headers, body=self.envelope("controller.pause", "controller"))
                    self.assertEqual((405, "GET, HEAD"), (status, response_headers["allow"]))
                self.assertEqual("loopback", call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/health")[1]["x-forgecommand-data-boundary"])
            finally:
                background.stop()
        self.assertEqual([], self.intent_rows())
        self.assertFalse(self.flag("paused"))


class ControlSocketTests(TransportWorld):
    def test_socket_is_0600_serves_intents_as_the_local_uid_and_is_removed_on_close(self) -> None:
        path = self.control_socket()
        self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
        status, headers, body = call(UnixConnection(path), "POST", "/api/v1/intents", body=self.envelope("controller.drain", "controller"))
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        (row,) = self.intent_rows()
        self.assertEqual((f"local:uid:{os.geteuid()}", "human", "socket"), (row["principal_id"], row["principal_kind"], row["auth_method"]))
        self.assertEqual("local-socket", headers["x-forgecommand-data-boundary"])
        self.assertEqual(200, call(UnixConnection(path), "GET", "/api/v1/tasks")[0])
        self.assertEqual(404, call(UnixConnection(path), "POST", "/api/v1/nothing", body={})[0])
        # replay works the same way over the socket
        _s, _h, again = call(UnixConnection(path), "POST", "/api/v1/intents", body=self.envelope("controller.drain", "controller", idempotency_key=row["idempotency_key"]))
        self.assertTrue(again["idempotent_replay"])

    def test_peer_uid_mismatch_is_refused_before_anything_runs(self) -> None:
        path = self.control_socket(credentials=lambda _connection: (1234, os.geteuid() + 1, 1))
        for method, route in (("POST", "/api/v1/intents"), ("GET", "/api/v1/tasks")):
            status, _h, body = call(UnixConnection(path), method, route, body=self.envelope("controller.pause", "controller") if method == "POST" else None)
            self.assertEqual((401, "unauthenticated"), (status, body["error"]))
        self.assertEqual([], self.intent_rows())
        self.assertFalse(self.flag("paused"))

    def test_real_peer_credentials_report_this_process_uid(self) -> None:
        left, right = socket.socketpair()
        try:
            self.assertEqual(os.geteuid(), peer_credentials(left)[1])
        finally:
            left.close(); right.close()

    def test_state_directory_owned_by_someone_else_makes_the_socket_refuse(self) -> None:
        path = self.control_socket()
        with patch("forgecommand.intents.os.geteuid", return_value=os.geteuid() + 1):
            status, _h, _b = call(UnixConnection(path), "POST", "/api/v1/intents", body=self.envelope("controller.pause", "controller"))
        self.assertEqual(401, status)
        self.assertEqual([], self.intent_rows())

    def test_unsafe_socket_locations_are_refused(self) -> None:
        directory = tempfile.mkdtemp(dir="/tmp", prefix="fc-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        def build(path: str) -> ThreadingHTTPServer:
            return build_control_socket_server(path, database_path=str(self.db.path), safe_settings=None, intents=self.service, state_dir=self.state_dir)
        with self.assertRaisesRegex(ConductorError, "absolute"):
            build("relative.sock")
        with self.assertRaisesRegex(ConductorError, "shorter than 100"):
            build("/tmp/" + "x" * 120)
        with self.assertRaisesRegex(ConductorError, "does not exist"):
            build(f"{directory}/missing/c.sock")
        regular = Path(directory) / "regular"
        regular.write_text("not a socket")
        with self.assertRaisesRegex(ConductorError, "not a socket"):
            build(str(regular))
        self.assertEqual("not a socket", regular.read_text())
        os.chmod(directory, 0o777)
        with self.assertRaisesRegex(ConductorError, "not writable by others"):
            build(f"{directory}/c.sock")
        os.chmod(directory, 0o700)
        # a stale socket file is replaced; a live one is not
        stale = f"{directory}/stale.sock"
        left = socket.socket(socket.AF_UNIX); left.bind(stale); left.close()
        server = build(stale)
        server.server_close()
        self.assertFalse(os.path.exists(stale))
        live = f"{directory}/live.sock"
        listener = socket.socket(socket.AF_UNIX); listener.bind(live); listener.listen(1)
        self.addCleanup(listener.close)
        with self.assertRaisesRegex(ConductorError, "already listening"):
            build(live)
        self.assertTrue(os.path.exists(live))


class InterfaceConsistencyTests(TransportWorld):
    def cli(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with patch("forgecommand.controller.endpoint_healthy", return_value=False), redirect_stdout(out), redirect_stderr(err):
            code = main(["--root", str(self.root), *args])
        return code, out.getvalue(), err.getvalue()

    def test_cli_socket_and_api_produce_the_same_intent_rows_and_controller_effects(self) -> None:
        human, _ = self.token_principal("person", "human", "task:review", "control:switch")
        path = self.control_socket()
        port = self.api()
        self.ready_for_review("T1", "T2", "T3")  # an approval is only accepted where a human decision is pending
        code, out, err = self.cli("task", "approve", "T1", "--reason", "same reason")
        self.assertEqual((0, {"approve": "T1"}), (code, json.loads(out)))
        self.assertRegex(err, r"intent intent-[0-9a-f]{32} succeeded")
        self.assertEqual(200, call(UnixConnection(path), "POST", "/api/v1/intents", body=self.bound("task.approve", "T2", {"reason": "same reason"}))[0])
        self.assertEqual(200, self.api_post(port, human, self.bound("task.approve", "T3", {"reason": "same reason"}))[0])
        rows = {row["target"]: row for row in self.intent_rows()}
        self.assertEqual({"T1", "T2", "T3"}, set(rows))
        self.assertEqual({"local", "socket", "token"}, {row["auth_method"] for row in rows.values()})
        self.assertEqual(1, len({(row["intent_type"], row["outcome"], row["principal_kind"], row["result_json"].replace(row["target"], "T")) for row in rows.values()}))
        audits = {row["task_id"]: row for row in self.audit("TASK_APPROVED")}
        self.assertEqual({"T1", "T2", "T3"}, set(audits))
        for task_id, audit in audits.items():
            self.assertEqual((rows[task_id]["intent_id"], "same reason"), (audit["intent_id"], audit["reason"]))
        # switches: drain by CLI, undrain over the socket, drain again over the API; the last write wins in the controller
        self.assertEqual(0, self.cli("workers-drain")[0])
        self.assertTrue(self.flag("workers_drain"))
        self.assertEqual(200, call(UnixConnection(path), "POST", "/api/v1/intents", body=self.envelope("controller.undrain", "controller"))[0])
        self.assertFalse(self.flag("workers_drain"))
        self.assertEqual(200, self.api_post(port, human, self.envelope("controller.drain", "controller"))[0])
        self.assertTrue(self.flag("workers_drain"))
        self.assertEqual(3, len(self.audit("KILL_SWITCH_CHANGED")))
        self.assertTrue(all(row["intent_id"] for row in self.audit("KILL_SWITCH_CHANGED")))

    def test_cli_write_commands_route_through_intents_with_the_old_outputs(self) -> None:
        expected = {
            ("pause",): {"paused": True}, ("resume",): {"paused": False}, ("workers-drain",): {"workers_drain": True}, ("workers-resume",): {"workers_drain": False},
            ("emergency-stop",): {"emergency_stop": True},
            ("clear-emergency-stop", "--reason", "recovery verified"): {"emergency_stop": False, "reason": "recovery verified"},
            ("repo", "pause", "example/forgecommand"): {"paused": "example/forgecommand"},
            ("repo", "resume", "example/forgecommand"): {"resumed": "example/forgecommand"},
            ("task", "approve", "T1", "--reason", "ok"): {"approve": "T1"},
        }
        self.ready_for_review("T1")
        for args, output in expected.items():
            with self.subTest(args):
                code, out, _err = self.cli(*args)
                self.assertEqual((0, output), (code, json.loads(out)))
        cancelled = json.loads(self.cli("task", "cancel", "T4", "--reason", "Canceled in the test")[1])
        self.assertEqual("CANCELED", cancelled["state"])
        self.assertEqual(len(expected) + 1, len(self.intent_rows()))
        self.assertTrue(all(row["principal_id"] == f"local:uid:{os.geteuid()}" and row["auth_method"] == "local" for row in self.intent_rows()))
        # reject/retry reach the controller; its own refusal is reported as before and recorded as FAILED
        code, out, _err = self.cli("task", "retry", "T2", "--reason", "again")
        self.assertEqual(1, code)
        self.assertEqual("REFUSED", json.loads(out)["error"]["code"])
        self.assertEqual("FAILED", self.intent_rows()[-1]["outcome"])
        code, out, _err = self.cli("machine", "abandon", "--machine-id", "local", "--actor", "op", "--reason", "gone")
        self.assertEqual(1, code)
        self.assertIn("controller host cannot be abandoned", out)

    def test_cli_refuses_when_the_caller_does_not_own_the_state_directory(self) -> None:
        with patch("forgecommand.intents.os.geteuid", return_value=os.geteuid() + 1):
            code, out, _err = self.cli("pause")
        self.assertEqual(1, code)
        self.assertIn("owned by uid", json.loads(out)["error"]["message"])
        self.assertFalse(self.flag("paused"))
        self.assertEqual([], self.intent_rows())

    def test_cli_publish_stays_blocked_in_shadow_mode(self) -> None:
        code, out, _err = self.cli("publish", "T1")
        self.assertEqual(1, code)
        self.assertIn("never publishes for you", json.loads(out)["error"]["message"])
        self.assertEqual([], self.intent_rows())


class TokenCliTests(TransportWorld):
    def cli(self, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--root", str(self.root), *args])
        return code, json.loads(out.getvalue())

    def test_issue_list_and_revoke(self) -> None:
        code, issued = self.cli("token", "issue", "--principal", "dash", "--kind", "human", "--scope", "read", "--scope", "control:switch", "--expires-in", "12h")
        self.assertEqual(0, code)
        self.assertEqual((["control:switch", "read"], "human"), (issued["scopes"], issued["principal_kind"]))
        principal = self.tokens.authenticate("Bearer " + issued["token"])
        self.assertEqual("dash", principal.principal_id)
        code, listing = self.cli("token", "list")
        self.assertEqual(0, code)
        self.assertNotIn(issued["token"], json.dumps(listing))
        self.assertNotIn("token_sha256", json.dumps(listing))
        self.assertEqual("ACTIVE", listing["tokens"][0]["status"])
        self.assertEqual(f"local:uid:{os.geteuid()}", listing["tokens"][0]["issued_by"])
        code, revoked = self.cli("token", "revoke", issued["token_id"], "--reason", "rotated")
        self.assertEqual((0, "REVOKED"), (code, revoked["status"]))
        self.assertEqual("REVOKED", self.cli("token", "list")[1]["tokens"][0]["status"])

    def test_issue_refuses_bad_input_and_non_owners(self) -> None:
        code, body = self.cli("token", "issue", "--principal", "dash", "--kind", "human", "--scope", "root", "--expires-in", "1h")
        self.assertEqual(1, code)
        self.assertIn("Unknown", body["error"]["message"])
        self.assertEqual(1, self.cli("token", "issue", "--principal", "dash", "--kind", "human", "--scope", "read", "--expires-in", "soon")[0])
        with patch("forgecommand.intents.os.geteuid", return_value=os.geteuid() + 1):
            code, body = self.cli("token", "issue", "--principal", "dash", "--kind", "human", "--scope", "read", "--expires-in", "1h")
        self.assertEqual(1, code)
        self.assertIn("owned by uid", body["error"]["message"])
        self.assertEqual([], self.tokens.list())

    def test_serve_flags_are_parsed_and_default_serve_is_unchanged(self) -> None:
        from forgecommand.cli import build_parser
        args = build_parser().parse_args(["serve", "--control-socket", "/tmp/x.sock", "--api-listen", "10.0.0.5:8766", "--api-allow-origin", "https://a", "--api-allow-origin", "https://b"])
        self.assertEqual(("/tmp/x.sock", "10.0.0.5:8766", ["https://a", "https://b"]), (args.control_socket, args.api_listen, args.api_allow_origin))
        default = build_parser().parse_args(["serve"])
        self.assertEqual(("127.0.0.1", 8765, None, None), (default.host, default.port, default.control_socket, default.api_listen))


if __name__ == "__main__":
    unittest.main()


def raw_request(port: int, head: str, *, body: bytes = b"", timeout: float = 5.0) -> tuple[socket.socket, bytes]:
    """Send a request head (and optional partial body) and return the open socket with whatever has been read."""
    client = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    client.sendall(head.encode() + body)
    return client, b""


def read_status(client: socket.socket, timeout: float = 5.0) -> int:
    client.settimeout(timeout)
    data = b""
    while b"\r\n" not in data:
        chunk = client.recv(4096)
        if not chunk:
            break
        data += chunk
    return int(data.split(b" ", 2)[1])


class ListenerHardeningTests(TransportWorld):
    """FR-09: no listener lets a slow or silent client take the operator's control channel."""

    def post_head(self, port: int, token: str, length: int) -> str:
        return (f"POST /api/v1/intents HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n")

    def test_every_listener_has_a_finite_handler_timeout_and_its_own_request_slots(self) -> None:
        self.token_principal("reader", "human", "read")
        loopback = make_handler(str(self.db.path))
        authenticated = make_handler(str(self.db.path), resolve_principal=lambda _request: self.local, intents=self.service)
        self.assertEqual((HANDLER_TIMEOUT_SECONDS, HANDLER_TIMEOUT_SECONDS), (loopback.timeout, authenticated.timeout))
        self.assertTrue(0 < HANDLER_TIMEOUT_SECONDS <= 15)
        path, port = self.control_socket(), self.api()
        self.assertEqual(HANDLER_TIMEOUT_SECONDS, self.servers[0].RequestHandlerClass.timeout)
        self.assertEqual(HANDLER_TIMEOUT_SECONDS, self.servers[1].RequestHandlerClass.timeout)

    def test_sixteen_stalled_posts_on_the_api_do_not_starve_the_control_socket_or_the_loopback_api(self) -> None:
        writer, _ = self.token_principal("writer", "human", "control:switch", "read")
        path, port = self.control_socket(), self.api()
        clients = []
        try:
            for _ in range(REQUEST_SLOTS_PER_LISTENER):
                client, _ = raw_request(port, self.post_head(port, writer, 10000), body=b"{")
                clients.append(client)
            time.sleep(0.5)  # let every handler reach its body read
            self.assertEqual(200, call(UnixConnection(path), "GET", "/api/v1/status")[0])
            self.assertEqual(200, call(UnixConnection(path), "POST", "/api/v1/intents", body=self.envelope("controller.drain", "controller"))[0])
            # the stalled listener itself sheds load honestly instead of hanging
            self.assertEqual(503, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/status", headers=self.bearer(writer))[0])
        finally:
            for client in clients:
                client.close()

    def test_a_slow_body_is_cut_off_at_an_absolute_deadline_with_408_and_no_state_change(self) -> None:
        writer, _ = self.token_principal("writer", "human", "control:switch")
        port = self.api()
        with patch("forgecommand.service.RECEIVE_DEADLINE_SECONDS", 1.0):
            client, _ = raw_request(port, self.post_head(port, writer, 5000), body=b"{")
            started = time.monotonic()
            try:
                self.assertEqual(408, read_status(client))
            finally:
                client.close()
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertEqual([], self.intent_rows())
        self.assertFalse(self.flag("paused"))

    def test_a_credential_that_can_never_submit_is_refused_before_its_body_is_read(self) -> None:
        reader, _ = self.token_principal("reader", "human", "read")
        port = self.api()
        client, _ = raw_request(port, self.post_head(port, reader, 200000))  # head only: the body never arrives
        try:
            self.assertEqual(403, read_status(client, timeout=3.0))
        finally:
            client.close()
        self.assertEqual([], self.intent_rows())

    def test_a_silent_connection_is_closed_by_the_receive_deadline(self) -> None:
        self.token_principal("reader", "human", "read")
        port = self.api()
        with patch("forgecommand.service.RECEIVE_DEADLINE_SECONDS", 1.0):
            client = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                started = time.monotonic()
                self.assertEqual(b"", client.recv(10))  # the server hangs up without a request
                self.assertLess(time.monotonic() - started, 4.0)
            finally:
                client.close()

    def test_connections_beyond_the_per_listener_cap_are_shed_with_503(self) -> None:
        self.token_principal("reader", "human", "read")
        port = self.api()
        idle = []
        with patch("forgecommand.service.MAX_CONNECTIONS_PER_LISTENER", 3):
            try:
                for _ in range(3):
                    idle.append(socket.create_connection(("127.0.0.1", port), timeout=5))
                time.sleep(0.3)
                extra = socket.create_connection(("127.0.0.1", port), timeout=5)
                extra.sendall(b"GET /health HTTP/1.0\r\n\r\n")
                try:
                    self.assertEqual(503, read_status(extra))
                finally:
                    extra.close()
            finally:
                for client in idle:
                    client.close()
        time.sleep(0.3)  # capacity returns once the idle clients are gone
        reader, _ = self.token_principal("reader", "human", "read")
        self.assertEqual(200, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/status", headers=self.bearer(reader))[0])


class NetworkListenerBindingTests(TransportWorld):
    """FR-12: where the plain-HTTP listener may bind, and which Host and Origin it answers to."""

    def test_only_loopback_private_and_link_local_addresses_may_be_bound(self) -> None:
        for good in ("127.0.0.1:1", "[::1]:1", "192.168.1.20:8766", "10.1.2.3:1", "172.16.0.9:1", "[fd00::5]:8766", "[fe80::1]:1", "169.254.1.1:1", "100.64.0.9:1"):
            with self.subTest(good):
                parse_listen_address(good)
        for bad in ("0.0.0.0:1", "[::]:1", "8.8.8.8:1", "[2001:4860:4860::8888]:1", "224.0.0.1:1", "[ff02::1]:1", "[::ffff:8.8.8.8]:1", "240.0.0.1:1"):
            with self.subTest(bad), self.assertRaises(ConductorError):
                parse_listen_address(bad)
        with self.assertRaisesRegex(ConductorError, "every network interface"):
            parse_listen_address("0.0.0.0:1")

    def test_an_unspecified_address_needs_an_explicit_opt_in(self) -> None:
        self.assertEqual(("0.0.0.0", 8766), parse_listen_address("0.0.0.0:8766", allow_unspecified=True))
        self.assertEqual(("::", 8766), parse_listen_address("[::]:8766", allow_unspecified=True))
        # ECO-D-113: the variable is resolved once, by serve_config; the address rule itself reads no environment, so the variable alone allows nothing here.
        with patch.dict(os.environ, {"FORGECOMMAND_ALLOW_UNSPECIFIED_BIND": "1"}), self.assertRaises(ConductorError):
            parse_listen_address("[::]:8766")
        self.token_principal("alive", "human", "read")
        with self.assertRaises(ConductorError):
            build_api_server("0.0.0.0:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens)

    def test_allowed_origins_must_be_scheme_host_port_and_never_wildcards(self) -> None:
        self.assertEqual(("https://ops.example.internal", "http://10.0.0.5:8443", "http://[fd00::5]:8766"),
                         validate_allowed_origins(("https://ops.example.internal", "http://10.0.0.5:8443", "http://[fd00::5]:8766")))
        for bad in ("*", "null", "ops.example.internal", "https://ops.example.internal/path", "https://", "ftp://x.example", "https://a b", "https://x.example?q=1", ""):
            with self.subTest(bad), self.assertRaises(ConductorError):
                validate_allowed_origins((bad,))
        self.token_principal("alive", "human", "read")
        with self.assertRaises(ConductorError):
            build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens, allowed_origins=("*",))

    def test_a_mismatched_host_header_is_refused_before_authentication_on_reads_and_writes(self) -> None:
        token, _ = self.token_principal("person", "human", "read", "control:switch")
        port = self.api()
        for host in ("evil.example", "evil.example:80", f"evil.example:{port}", f"127.0.0.1:{port + 1}", ""):
            with self.subTest(host):
                read = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers={**self.bearer(token), "Host": host})
                self.assertEqual(400, read[0])
                client = socket.create_connection(("127.0.0.1", port), timeout=5)
                body = json.dumps(self.envelope("controller.pause", "controller")).encode()
                client.sendall(("POST /api/v1/intents HTTP/1.0\r\n" + (f"Host: {host}\r\n" if host else "") + f"Authorization: Bearer {token}\r\n"
                                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body)
                try:
                    self.assertEqual(400, read_status(client))
                finally:
                    client.close()
        self.assertEqual([], self.intent_rows())
        self.assertFalse(self.flag("paused"))
        self.assertEqual(200, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers=self.bearer(token))[0])
        self.assertEqual(200, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers={**self.bearer(token), "Host": f"localhost:{port}"})[0])
        # An Origin that merely repeats an unrecognised Host is no longer accepted as same-origin.
        status, _h, _b = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers={**self.bearer(token), "Host": "evil.example", "Origin": "http://evil.example"})
        self.assertEqual(400, status)

    def test_extra_hosts_are_allowed_only_when_listed_and_an_unspecified_bind_matches_on_port(self) -> None:
        token, _ = self.token_principal("person", "human", "read")
        port = self.api(allowed_hosts=("ops.example.internal:8766",))
        self.assertEqual(200, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers={**self.bearer(token), "Host": "ops.example.internal:8766"})[0])
        self.assertEqual(400, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers={**self.bearer(token), "Host": "other.example:8766"})[0])
        with self.assertRaises(ConductorError):
            build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens, allowed_hosts=("no-port:x",))      # (M6-AUTH: a bare name is now accepted; a malformed port is still refused)
        handler = make_handler(str(self.db.path), resolve_principal=lambda _r: self.local, intents=self.service, check_host=True)

        def check(host: str, bound: tuple[str, int]) -> bool:
            instance = handler.__new__(handler)
            instance.headers = {"Host": host}  # type: ignore[assignment]
            instance.server = SimpleNamespace(server_address=bound)  # type: ignore[assignment]
            try:
                instance._host_check()
            except ConductorError:
                return False
            return True

        self.assertFalse(check("svc.cluster.local:8766", ("0.0.0.0", 8766)))      # a name is never accepted by the any-Host fallback (DNS rebinding) ...
        self.assertTrue(check("10.0.0.7:8766", ("0.0.0.0", 8766)))                # ... an address on the bound port is
        self.assertFalse(check("svc.cluster.local:9999", ("0.0.0.0", 8766)))
        self.assertFalse(check("svc.cluster.local:8766", ("192.168.1.20", 8766)))
        self.assertTrue(check("192.168.1.20:8766", ("192.168.1.20", 8766)))
        self.assertTrue(check("[fd00::5]:8766", ("fd00::5", 8766)))

    def test_a_published_port_adds_only_the_loopback_names_on_that_port(self) -> None:
        def check(host: str, bound: tuple[str, int], published: int | None, extra: tuple[str, ...] = ()) -> bool:
            handler = make_handler(str(self.db.path), resolve_principal=lambda _r: self.local, intents=self.service, check_host=True, allowed_hosts=extra, published_port=published)
            instance = handler.__new__(handler)
            instance.headers = {"Host": host}  # type: ignore[assignment]
            instance.server = SimpleNamespace(server_address=bound)  # type: ignore[assignment]
            try:
                instance._host_check()
            except ConductorError:
                return False
            return True

        bound = ("0.0.0.0", 8766)
        for name in ("127.0.0.1:8793", "localhost:8793", "[::1]:8793"):
            self.assertTrue(check(name, bound, 8793), name)
            self.assertFalse(check(name, bound, None), name)
        self.assertFalse(check("evil.example.test:8793", bound, 8793))
        self.assertFalse(check("127.0.0.1:8794", bound, 8793))
        # Extra hosts still switch the any-address fallback off.
        self.assertFalse(check("svc.cluster.local:8766", bound, 8793))      # the bound port answers an address or localhost, never any name
        self.assertTrue(check("10.0.0.7:8766", bound, 8793))
        self.assertFalse(check("svc.cluster.local:8766", bound, 8793, ("ops.example.internal:8766",)))
        self.assertTrue(check("127.0.0.1:8793", bound, 8793, ("ops.example.internal:8766",)))
        self.assertFalse(check("evil.example.test:8793", bound, 8793, ("ops.example.internal:8766",)))
        self.assertFalse(check("svc.cluster.local:8766", ("192.168.1.20", 8766), 8793))

    def test_a_published_port_must_be_a_whole_port_number(self) -> None:
        self.assertIsNone(validate_published_port(None))
        self.assertEqual((1, 8793, 65535), (validate_published_port("1"), validate_published_port("8793"), validate_published_port(65535)))
        for bad in ("0", "65536", "-1", "abc", "", "87.9", "1e3", True):
            with self.assertRaises(ConductorError, msg=repr(bad)):
                validate_published_port(bad)
        with self.assertRaises(ConductorError):
            build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens, published_port="70000")  # type: ignore[arg-type]


class PreconditionEndpointTests(TransportWorld):
    """FR-08: the read-only way to bind a human decision to the state that was reviewed."""

    def test_precondition_is_served_to_readers_on_the_api_and_the_socket_and_matches_the_service(self) -> None:
        reader, _ = self.token_principal("reader", "human", "read")
        path, port = self.control_socket(), self.api()
        expected = self.service.precondition_digest("task.approve", "T1")
        for connection, headers in ((http.client.HTTPConnection("127.0.0.1", port, timeout=10), self.bearer(reader)), (UnixConnection(path), {})):
            status, _h, body = call(connection, "GET", "/api/v1/intents/precondition?type=task.approve&target=T1", headers=headers)
            self.assertEqual(200, status)
            self.assertEqual((expected, True, "task.approve", "T1"), (body["precondition_digest"], body["required"], body["intent_type"], body["target"]))
        status, _h, body = call(UnixConnection(path), "GET", "/api/v1/intents/precondition?type=task.cancel&target=T1")
        self.assertEqual((200, False), (status, body["required"]))
        # The digest it returns is the one the pipeline accepts.
        self.ready_for_review("T1")
        status, _h, body = call(UnixConnection(path), "GET", "/api/v1/intents/precondition?type=task.approve&target=T1")
        self.assertEqual(200, call(UnixConnection(path), "POST", "/api/v1/intents", body=self.envelope("task.approve", "T1", {"reason": "bound"}, precondition_digest=body["precondition_digest"]))[0])

    def test_the_read_needs_the_read_scope_rejects_bad_requests_and_writes_nothing(self) -> None:
        writer, _ = self.token_principal("writer", "human", "control:switch")
        path, port = self.control_socket(), self.api()
        route = "/api/v1/intents/precondition?type=task.approve&target=T1"
        self.assertEqual(401, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", route)[0])
        self.assertEqual(403, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", route, headers=self.bearer(writer))[0])
        reader, _ = self.token_principal("reader", "human", "read")
        def audited():
            return self.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type NOT IN ('AUTHENTICATION_FAILED','SIGN_IN')")[0][0]
        rows = audited()
        for bad in ("/api/v1/intents/precondition", "/api/v1/intents/precondition?type=task.approve", "/api/v1/intents/precondition?type=nothing.here&target=T1",
                    "/api/v1/intents/precondition?type=task.approve&target=T1&limit=5", "/api/v1/intents/precondition?type=task.approve&type=x&target=T1"):
            with self.subTest(bad):
                self.assertEqual(400, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", bad, headers=self.bearer(reader))[0])
        # Unknown targets still answer (a digest of "does not exist"), and a plan's task can be named for publication approvals.
        status, _h, body = call(UnixConnection(path), "GET", "/api/v1/intents/precondition?type=publication.approve_local&target=" + "a" * 64 + "&task_id=T1")
        self.assertEqual((200, "QUEUED"), (status, body["facts"]["task_state"]))
        self.assertEqual(rows, audited())

    def test_the_default_loopback_listener_does_not_offer_the_precondition_route(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port, intents=self.service))
        background = BackgroundServer(server, "test-loopback").start()
        try:
            status, _h, _b = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/intents/precondition?type=task.approve&target=T1")
        finally:
            background.stop()
        self.assertIn(status, (400, 404))


class AuthenticationFailureAuditTests(TransportWorld):
    def test_a_bad_token_leaves_one_bounded_audit_record_per_client_and_never_the_credential(self) -> None:
        self.token_principal("alive", "human", "read")
        port = self.api()
        bad = "fct1." + "1" * 16 + "." + "2" * 64
        for _ in range(5):
            self.assertEqual(401, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/tasks", headers=self.bearer(bad))[0])
        self.assertEqual(401, self.api_post(port, bad, self.envelope("controller.pause", "controller"))[0])
        rows = self.audit("AUTHENTICATION_FAILED")
        self.assertEqual(1, len(rows))
        self.assertEqual("unauthenticated:127.0.0.1", rows[0]["actor"])
        self.assertNotIn("1111", json.dumps([dict(row) for row in rows]))
