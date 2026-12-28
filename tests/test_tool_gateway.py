"""FC-20.4b2a: the tool gateway protocol server, on a real Unix socket, against a fake upstream and a fake admission (contract rules 2, 3, 6, 7 and 8).

Nothing here uses a network: the gateway listens on a 0600 Unix socket in a scratch directory and every test speaks raw HTTP to it.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import stat
import tempfile
import threading
import time
import unittest
from dataclasses import dataclass
from typing import Any, Callable

from forgecommand.runtime import tool_gateway as gw
from forgecommand.runtime.tool_gateway import Refused, ToolGateway, UpstreamError

CONN = "conn-1"
OTHER = "conn-2"


def text_result(text: str, *, error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": error}


def tool(name: str, description: str = "a tool", schema: Any = None) -> dict[str, Any]:
    return {"name": name, "description": description, "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}} if schema is None else schema}


def compact(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


class FakeUpstream:
    def __init__(self, tools: list[dict[str, Any]] | None = None, behaviour: Callable[[str, dict[str, Any], float], Any] | None = None) -> None:
        self.tools: Any = [tool("echo")] if tools is None else tools
        self.behaviour = behaviour or (lambda name, arguments, timeout: text_result("ok"))
        self.list_error: Exception | None = None
        self.list_calls = 0
        self.calls: list[tuple[str, dict[str, Any], float]] = []
        self.lock = threading.Lock()

    def list_tools(self) -> list[dict[str, Any]]:
        with self.lock:
            self.list_calls += 1
        if self.list_error is not None:
            raise self.list_error
        return self.tools

    def call(self, name: str, arguments: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        with self.lock:
            self.calls.append((name, arguments, timeout))
        return self.behaviour(name, arguments, timeout)


class FakeAdmitted:
    def __init__(self, allowed: Any) -> None:
        self.allowed_tools = frozenset(allowed)
        self.ended_calls: list[tuple[str, str | None, int]] = []

    def ended(self, outcome_code: str, result_sha256: str | None, result_size: int) -> None:
        self.ended_calls.append((outcome_code, result_sha256, result_size))


class FakeAdmission:
    def __init__(self, allowed: Any = ("echo",)) -> None:
        self.allowed: Any = allowed
        self.refuse_with: str | None = None
        self.error: Exception | None = None
        self.admits: list[tuple[str, str, str | None, str | None, int]] = []
        self.refusals: list[tuple[str, str, str | None, str]] = []
        self.call_admitted: list[FakeAdmitted] = []
        self.list_admitted: list[FakeAdmitted] = []
        self.lock = threading.Lock()

    def admit(self, connection_id: str, method: str, tool: str | None, args_sha256: str | None, args_size: int) -> Any:
        with self.lock:
            self.admits.append((connection_id, method, tool, args_sha256, args_size))
        if self.error is not None:
            raise self.error
        if self.refuse_with is not None:
            return Refused(self.refuse_with)
        admitted = FakeAdmitted(self.allowed)
        with self.lock:
            (self.call_admitted if method == "tools/call" else self.list_admitted).append(admitted)
        return admitted

    def refuse(self, connection_id: str, method: str, tool: str | None, reason_code: str) -> None:
        with self.lock:
            self.refusals.append((connection_id, method, tool, reason_code))

    def reasons(self) -> list[str]:
        return [row[3] for row in self.refusals]


@dataclass
class Reply:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


def exchange(path: str, raw: bytes, *, timeout: float = 10.0) -> Reply:
    """Send raw bytes on one connection and read until the server closes it."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(path)
        client.sendall(raw)
        data = b""
        while True:
            try:
                chunk = client.recv(65536)
            except ConnectionResetError:
                break
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1]) if lines[0] else 0
    headers = {line.partition(":")[0].lower(): line.partition(":")[2].strip() for line in lines[1:]}
    return Reply(status, headers, body)


def request_bytes(conn: str, body: bytes, *, headers: str = "", length: Any = None, verb: str = "POST", target: str | None = None) -> bytes:
    declared = len(body) if length is None else length
    path = target if target is not None else f"/mcp/{conn}"
    return f"{verb} {path} HTTP/1.1\r\nHost: gateway\r\n{headers}Content-Length: {declared}\r\n\r\n".encode("utf-8") + body


def message(method: str, params: Any = None, *, ident: Any = 1) -> bytes:
    body: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if ident is not None:
        body["id"] = ident
    if params is not None:
        body["params"] = params
    return json.dumps(body, ensure_ascii=False).encode("utf-8")


class GatewayCase(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.mkdtemp(prefix="tg")
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.path = os.path.join(self.directory, "g.sock")
        self.secrets: list[str] = []
        self.upstream = FakeUpstream()
        self.admission = FakeAdmission()
        self.gateway: ToolGateway | None = None

    def start(self, *, timeout: float = 5.0, read_deadline: float = 5.0, connections: dict[str, Any] | None = None) -> ToolGateway:
        mapping = connections if connections is not None else {CONN: (self.upstream, self.admission)}
        self.gateway = ToolGateway(socket_path=self.path, connections=mapping, secret_values=lambda: list(self.secrets), call_timeout=timeout, read_deadline=read_deadline).start()
        self.addCleanup(self.gateway.stop)
        return self.gateway

    def post(self, body: bytes, *, conn: str = CONN, **kwargs: Any) -> Reply:
        return exchange(self.path, request_bytes(conn, body, **kwargs))

    def rpc(self, method: str, params: Any = None, *, conn: str = CONN, ident: Any = 1) -> Any:
        reply = self.post(message(method, params, ident=ident), conn=conn)
        self.assertEqual(200, reply.status, reply.body)
        return reply.json()

    def call(self, name: Any, arguments: Any = None, *, conn: str = CONN, **extra: Any) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, **extra}
        if arguments is not None:
            params["arguments"] = arguments
        answer = self.rpc("tools/call", params, conn=conn)
        self.assertIn("result", answer, answer)
        return answer["result"]

    def assert_text(self, result: dict[str, Any], words: str, *, error: bool = True) -> None:
        self.assertEqual({"content": [{"type": "text", "text": words}], "isError": error}, result)

    def assert_nothing_sent(self) -> None:
        self.assertEqual([], self.upstream.calls)

    def assert_every_call_ended_once(self) -> None:
        for admitted in self.admission.call_admitted:
            self.assertEqual(1, len(admitted.ended_calls), admitted.ended_calls)


# ====================================================================================================================== rule 2
class ProtocolTests(GatewayCase):
    def test_initialize_echoes_each_supported_version(self) -> None:
        self.start()
        for version in ("2025-03-26", "2025-06-18", "2025-11-25"):
            result = self.rpc("initialize", {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}})["result"]
            self.assertEqual(version, result["protocolVersion"])

    def test_initialize_falls_back_to_the_first_revision(self) -> None:
        self.start()
        for params in ({"protocolVersion": "1999-01-01"}, {"protocolVersion": 20250618}, {"protocolVersion": None}, {"protocolVersion": ["2025-06-18"]}, {}, None):
            result = self.rpc("initialize", params)["result"]
            self.assertEqual("2025-03-26", result["protocolVersion"], params)

    def test_initialize_advertises_tools_only_with_list_changed_false(self) -> None:
        self.start()
        answer = self.rpc("initialize", {"protocolVersion": "2025-11-25"}, ident="abc")
        self.assertEqual("2.0", answer["jsonrpc"])
        self.assertEqual("abc", answer["id"])
        self.assertEqual({"tools": {"listChanged": False}}, answer["result"]["capabilities"])
        self.assertEqual(gw.SERVER_NAME, answer["result"]["serverInfo"]["name"])

    def test_ping_answers_an_empty_result_without_touching_the_upstream(self) -> None:
        self.start()
        self.assertEqual({}, self.rpc("ping")["result"])
        self.assertEqual(([], 0, []), (self.admission.admits, self.upstream.list_calls, self.upstream.calls))

    def test_the_initialized_notice_gets_202_and_no_body(self) -> None:
        self.start()
        reply = self.post(message("notifications/initialized", ident=None))
        self.assertEqual((202, b"", "0"), (reply.status, reply.body, reply.headers["content-length"]))

    def test_other_notifications_get_202_and_a_call_sent_as_a_notice_is_never_run(self) -> None:
        self.start()
        for method, params in (("notifications/cancelled", {"requestId": 1}), ("tools/call", {"name": "echo", "arguments": {}}), ("tools/list", {}), ("initialize", {})):
            reply = self.post(message(method, params, ident=None))
            self.assertEqual((202, b""), (reply.status, reply.body), method)
        self.assertEqual(([], []), (self.admission.admits, self.upstream.calls))

    def test_every_other_method_is_method_not_found_and_sends_nothing(self) -> None:
        self.start()
        for method in ("resources/list", "resources/read", "prompts/list", "prompts/get", "completion/complete", "logging/setLevel", "sampling/createMessage", "roots/list",
                       "elicitation/create", "tasks/get", "notifications/initialized", "tools/list ", "Tools/List", "tools", "", "initialize/", "ping2"):
            answer = self.rpc(method)
            self.assertEqual(gw.METHOD_NOT_FOUND, answer["error"]["code"], method)
            self.assertNotIn("result", answer)
        self.assert_nothing_sent()
        self.assertEqual(0, self.upstream.list_calls)
        self.assertEqual([], self.admission.admits)
        self.assertTrue(set(self.admission.reasons()) == {gw.REASON_METHOD})

    def test_get_is_405_and_delete_is_200(self) -> None:
        self.start()
        reply = exchange(self.path, request_bytes(CONN, b"", verb="GET"))
        self.assertEqual(405, reply.status)
        self.assertIn("POST", reply.headers["allow"])
        for verb in ("PUT", "PATCH", "OPTIONS", "HEAD"):
            self.assertEqual(405, exchange(self.path, request_bytes(CONN, b"", verb=verb)).status, verb)
        deleted = exchange(self.path, request_bytes(CONN, b"", verb="DELETE"))
        self.assertEqual((200, b""), (deleted.status, deleted.body))
        self.assertEqual(([], []), (self.admission.admits, self.upstream.calls))

    def test_any_other_connection_id_or_path_is_404(self) -> None:
        self.start()
        for target in ("/mcp/nope", "/mcp/", "/mcp", "/mcp/conn-1/", "/mcp/conn-1/x", "/mcp/conn-1?a=1", "/mcp/CONN-1", "/mcp/conn-1%20", "/mcp//conn-1", "/mcp/../mcp/conn-1", "/",
                       "/other/conn-1", "mcp/conn-1", "/mcp/conn-1#x", "/mcp/conn-1é"):
            for verb in ("POST", "GET", "DELETE"):
                reply = exchange(self.path, request_bytes(CONN, message("ping"), verb=verb, target=target))
                self.assertEqual(404, reply.status, (verb, target))
        self.assertEqual(([], []), (self.admission.admits, self.upstream.calls))

    def test_a_missing_connection_is_404_before_the_body_is_read(self) -> None:
        self.start()
        reply = exchange(self.path, f"POST /mcp/nope HTTP/1.1\r\nContent-Length: {gw.MAX_BODY_BYTES * 50}\r\n\r\n".encode("latin-1"), timeout=3)
        self.assertEqual(404, reply.status)

    def test_the_connection_list_is_frozen_when_built(self) -> None:
        mapping: dict[str, Any] = {CONN: (self.upstream, self.admission)}
        self.start(connections=mapping)
        mapping[OTHER] = (FakeUpstream(), FakeAdmission())
        self.assertEqual(404, self.post(message("ping"), conn=OTHER).status)
        self.assertEqual(200, self.post(message("ping")).status)

    def test_each_connection_reaches_only_its_own_upstream(self) -> None:
        other_upstream, other_admission = FakeUpstream([tool("other")], lambda name, arguments, timeout: text_result("from other")), FakeAdmission(("other",))
        self.start(connections={CONN: (self.upstream, self.admission), OTHER: (other_upstream, other_admission)})
        self.assert_text(self.call("other", {}, conn=OTHER), "from other", error=False)
        self.assertEqual(([], 1), (self.upstream.calls, len(other_upstream.calls)))
        self.assertEqual(OTHER, other_admission.admits[0][0])

    def test_a_bad_connection_id_is_refused_when_building(self) -> None:
        for bad in ("a/b", "", "a b", "a?b", "x" * 129):
            with self.assertRaises(gw.GatewayError):
                ToolGateway(socket_path=self.path, connections={bad: (self.upstream, self.admission)}, secret_values=list)

    def test_the_socket_is_0600_and_start_refuses_an_existing_path_or_open_directory(self) -> None:
        self.start()
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.path).st_mode))
        with self.assertRaises(gw.GatewayError):
            ToolGateway(socket_path=self.path, connections={}, secret_values=list).start()
        self.gateway.stop()                                                                                            # type: ignore[union-attr]
        self.assertFalse(os.path.lexists(self.path))
        os.chmod(self.directory, 0o770)
        with self.assertRaises(gw.GatewayError):
            ToolGateway(socket_path=self.path, connections={}, secret_values=list).start()
        os.chmod(self.directory, 0o700)
        with self.assertRaises(gw.GatewayError):
            ToolGateway(socket_path="relative.sock", connections={}, secret_values=list)


# ====================================================================================================================== rule 3
class ParsingTests(GatewayCase):
    def refused(self, reply: Reply, status: int, reason: str) -> None:
        self.assertEqual(status, reply.status, reply.body)
        self.assertIn("error", reply.json())
        self.assertIn(reason, self.admission.reasons())
        self.assert_nothing_sent()
        self.assertEqual([], self.admission.admits)

    def test_content_length_is_required(self) -> None:
        self.start()
        raw = b"POST /mcp/conn-1 HTTP/1.1\r\nHost: g\r\n\r\n" + message("ping")
        self.refused(exchange(self.path, raw), 411, gw.REASON_NO_LENGTH)

    def test_chunked_and_any_transfer_encoding_is_refused(self) -> None:
        self.start()
        body = message("tools/call", {"name": "echo", "arguments": {}})
        chunked = b"POST /mcp/conn-1 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" + f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
        self.refused(exchange(self.path, chunked), 400, gw.REASON_CHUNKED)
        both = b"POST /mcp/conn-1 HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        self.refused(exchange(self.path, both), 400, gw.REASON_CHUNKED)
        self.refused(exchange(self.path, request_bytes(CONN, body, headers="Transfer-Encoding: gzip\r\n")), 400, gw.REASON_CHUNKED)

    def test_a_malformed_or_repeated_content_length_is_refused(self) -> None:
        self.start()
        body = message("ping")
        for value in ("+5", "-1", "5 5", "0x10", "1_0", "٣", "", "1.0", "9999999999"):
            reply = exchange(self.path, request_bytes(CONN, body, length=value))
            self.assertIn(reply.status, (400, 413), value)
            self.assertEqual([], self.admission.admits)
        twice = f"POST /mcp/conn-1 HTTP/1.1\r\nContent-Length: {len(body)}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
        self.assertEqual(400, exchange(self.path, twice).status)

    def test_the_header_count_is_bounded(self) -> None:
        self.start()
        body = message("ping")

        def with_headers(count: int) -> Reply:
            extra = "".join(f"X-H{i}: v\r\n" for i in range(count - 2))                                # Host and Content-Length are two of the count
            return exchange(self.path, request_bytes(CONN, body, headers=extra))
        self.assertEqual(200, with_headers(gw.MAX_HEADER_LINES).status)
        self.refused(with_headers(gw.MAX_HEADER_LINES + 1), 431, gw.REASON_TOO_MANY_HEADERS)

    def test_line_length_is_bounded_at_the_limit(self) -> None:
        self.start()
        body = message("ping")
        exact = "X: " + "a" * (gw.MAX_LINE_BYTES - 2 - 3) + "\r\n"                                        # 8192 bytes with its CRLF
        self.assertEqual(gw.MAX_LINE_BYTES, len(exact))
        self.assertEqual(200, exchange(self.path, request_bytes(CONN, body, headers=exact)).status)
        self.refused(exchange(self.path, request_bytes(CONN, body, headers="X: " + "a" * (gw.MAX_LINE_BYTES - 2 - 3 + 1) + "\r\n")), 431, gw.REASON_LINE_TOO_LONG)
        for extra, status in ((0, 404), (1, 431)):
            line = "POST /x/" + "a" * (gw.MAX_LINE_BYTES - len("POST /x/ HTTP/1.1\r\n") + extra) + " HTTP/1.1\r\n"
            reply = exchange(self.path, line.encode() + b"Content-Length: 0\r\n\r\n")
            self.assertEqual(status, reply.status, extra)

    def test_a_malformed_request_line_or_header_is_refused(self) -> None:
        self.start()
        for raw in (b"POST /mcp/conn-1\r\n\r\n", b"POST /mcp/conn-1 HTTP/2.0\r\nContent-Length: 0\r\n\r\n", b"post /mcp/conn-1 HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
                    b"POST /mcp/conn-1 HTTP/1.1\nContent-Length: 0\n\n", b"POST /mcp/conn-1 HTTP/1.1\r\nno colon here\r\nContent-Length: 0\r\n\r\n",
                    b"POST /mcp/conn-1 HTTP/1.1\r\nContent-Length: 4\r\n folded\r\n\r\nabcd", b"POST /mcp/conn-1 HTTP/1.1\r\nContent-Length : 4\r\n\r\nabcd"):
            self.assertEqual(400, exchange(self.path, raw).status, raw)
        self.assert_nothing_sent()

    def test_the_body_bound_passes_at_the_limit_and_is_refused_one_over_before_reading(self) -> None:
        self.start()
        base = message("ping")
        exact = base + b" " * (gw.MAX_BODY_BYTES - len(base))
        self.assertEqual(gw.MAX_BODY_BYTES, len(exact))
        self.assertEqual(200, self.post(exact).status)
        over = exchange(self.path, f"POST /mcp/conn-1 HTTP/1.1\r\nContent-Length: {gw.MAX_BODY_BYTES + 1}\r\n\r\n".encode(), timeout=3)       # no body is ever sent
        self.refused(over, 413, gw.REASON_BODY_TOO_LARGE)

    def test_a_body_that_never_arrives_is_cut_off_at_the_read_deadline(self) -> None:
        self.start(read_deadline=0.4)
        began = time.monotonic()
        reply = exchange(self.path, b"POST /mcp/conn-1 HTTP/1.1\r\nContent-Len", timeout=5)
        self.assertLess(time.monotonic() - began, 3)
        self.assertIn(reply.status, (0, 400))
        short = exchange(self.path, "POST /mcp/conn-1 HTTP/1.1\r\nContent-Length: 100\r\n\r\n".encode() + b"{}", timeout=5)
        self.assertIn(short.status, (0, 400, 500))
        self.assert_nothing_sent()

    def test_strict_json_refuses_duplicates_batches_non_objects_and_non_finite_numbers(self) -> None:
        self.start()
        cases = {
            "duplicate top-level": (b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}', gw.REASON_BAD_JSON),
            "duplicate in params": (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","name":"other"}}', gw.REASON_BAD_JSON),
            "duplicate in arguments": (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":1,"a":2}}}', gw.REASON_BAD_JSON),
            "duplicate deep": (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":[{"b":1,"b":1}]}}}', gw.REASON_BAD_JSON),
            "batch": (b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]', gw.REASON_BATCH),
            "empty batch": (b"[]", gw.REASON_BATCH),
            "NaN": (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":NaN}}}', gw.REASON_BAD_JSON),
            "Infinity": (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":Infinity}}}', gw.REASON_BAD_JSON),
            "-Infinity": (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":-Infinity}}}', gw.REASON_BAD_JSON),
            "huge float": (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":1e999}}}', gw.REASON_BAD_JSON),
            "NaN elsewhere": (b'{"jsonrpc":"2.0","id":1,"method":"ping","x":NaN}', gw.REASON_BAD_JSON),
            "not json": (b"{nope", gw.REASON_BAD_JSON),
            "empty": (b"", gw.REASON_BAD_JSON),
            "invalid utf-8": (b'{"jsonrpc":"2.0","id":1,"method":"ping","x":"\xff"}', gw.REASON_BAD_JSON),
            "byte order mark": (b'\xef\xbb\xbf{"jsonrpc":"2.0","id":1,"method":"ping"}', gw.REASON_BAD_JSON),
            "utf-16": ('{"jsonrpc":"2.0","id":1,"method":"ping"}'.encode("utf-16"), gw.REASON_BAD_JSON),
            "deeply nested": (b'{"jsonrpc":"2.0","id":1,"method":"ping","x":' + b"[" * 100000 + b"]" * 100000 + b"}", gw.REASON_BAD_JSON),
            "a scalar": (b"7", gw.REASON_BAD_REQUEST),
            "no jsonrpc": (b'{"id":1,"method":"ping"}', gw.REASON_BAD_REQUEST),
            "wrong jsonrpc": (b'{"jsonrpc":"1.0","id":1,"method":"ping"}', gw.REASON_BAD_REQUEST),
            "method not a string": (b'{"jsonrpc":"2.0","id":1,"method":["ping"]}', gw.REASON_BAD_REQUEST),
            "id is a boolean": (b'{"jsonrpc":"2.0","id":true,"method":"ping"}', gw.REASON_BAD_REQUEST),
            "id is an object": (b'{"jsonrpc":"2.0","id":{},"method":"ping"}', gw.REASON_BAD_REQUEST),
            "params is a list": (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}', gw.REASON_BAD_PARAMS),
            "params is a string": (b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":"x"}', gw.REASON_BAD_PARAMS),
            "params is a number": (b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":3}', gw.REASON_BAD_PARAMS),
            "params is null": (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}', gw.REASON_BAD_PARAMS),
        }
        for label, (body, reason) in cases.items():
            reply = self.post(body)
            self.assertEqual(400, reply.status, label)
            self.assertIn("error", reply.json(), label)
            self.assertEqual(reason, self.admission.refusals[-1][3], label)
        self.assertEqual(len(cases), len(self.admission.refusals))
        self.assert_nothing_sent()
        self.assertEqual([], self.admission.admits)

    def test_arguments_that_are_not_a_plain_object_become_tool_errors_and_send_nothing(self) -> None:
        self.start()
        for arguments in ([], [1], "text", 5, None, True):
            answer = self.rpc("tools/call", {"name": "echo", "arguments": arguments})
            self.assert_text(answer["result"], gw.WORDS_BAD_ARGUMENTS)
        self.assertEqual([gw.REASON_BAD_ARGUMENTS] * 6, self.admission.reasons())
        self.assert_nothing_sent()
        self.assertEqual([], self.admission.admits)

    def test_a_lone_surrogate_is_not_plain_json_and_is_refused(self) -> None:
        self.start()
        body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":"\\ud800"}}}'
        self.assert_text(self.post(body).json()["result"], gw.WORDS_BAD_ARGUMENTS)
        self.assert_nothing_sent()

    def test_client_headers_are_ignored(self) -> None:
        self.start()
        headers = ("Mcp-Session-Id: abc\r\nAuthorization: Bearer topsecret\r\nOrigin: http://evil.example\r\nX-Forwarded-For: 10.0.0.9\r\nContent-Type: text/plain\r\n"
                   "Accept: text/html\r\nMcp-Protocol-Version: 2099-01-01\r\nHost: elsewhere\r\nCookie: a=b\r\nExpect: nothing\r\nUser-Agent: x\r\n")
        reply = self.post(message("tools/call", {"name": "echo", "arguments": {"q": "hi"}}), headers=headers)
        self.assertEqual(200, reply.status)
        self.assert_text(reply.json()["result"], "ok", error=False)
        self.assertEqual([("echo", {"q": "hi"}, 5.0)], self.upstream.calls)
        self.assertEqual("application/json", reply.headers["content-type"])
        self.assertNotIn("mcp-session-id", reply.headers)

    def test_the_forwarded_call_is_rebuilt_from_name_and_arguments_only(self) -> None:
        self.start()
        arguments = {"q": "hi", "nested": {"k": [1, 2.5, None, True, "x"]}}
        self.rpc("tools/call", {"name": "echo", "arguments": arguments, "_meta": {"progressToken": "t", "x": 1}, "task": {"ttl": 1}, "extra": "e"})
        self.assertEqual([("echo", arguments, 5.0)], self.upstream.calls)
        self.rpc("tools/call", {"name": "echo", "_meta": {"a": 1}})
        self.assertEqual({}, self.upstream.calls[1][1])
        sent = self.admission.admits[-1]
        self.assertEqual(("conn-1", "tools/call", "echo", hashlib.sha256(b"{}").hexdigest(), 2), sent)

    def test_admission_is_told_the_digest_and_size_of_the_compact_sorted_arguments(self) -> None:
        self.start()
        arguments = {"b": "é", "a": [1, {"d": 1, "c": 2}]}
        self.call("echo", arguments)
        raw = compact(arguments)
        self.assertEqual(("conn-1", "tools/call", "echo", hashlib.sha256(raw).hexdigest(), len(raw)), self.admission.admits[0])

    def test_one_request_per_connection(self) -> None:
        self.start()
        two = request_bytes(CONN, message("ping", ident=1)) + request_bytes(CONN, message("ping", ident=2))
        reply = exchange(self.path, two)
        self.assertEqual(1, reply.json()["id"])
        self.assertEqual("close", reply.headers["connection"])
        self.assertNotIn(b"HTTP/1.1", reply.body)

    def test_the_request_id_is_echoed(self) -> None:
        self.start()
        for ident in (0, 7, -3, "str-id", ""):
            self.assertEqual(ident, self.rpc("ping", ident=ident)["id"])


# ====================================================================================================================== rule 6
class ListTests(GatewayCase):
    def names(self, answer: Any) -> list[str]:
        self.assertIn("result", answer, answer)
        return [item["name"] for item in answer["result"]["tools"]]

    def test_the_list_is_the_sorted_intersection_with_only_three_fields_each(self) -> None:
        self.upstream.tools = [{**tool("zeta"), "title": "T", "annotations": {"readOnlyHint": True}, "outputSchema": {}, "_meta": {"a": 1}}, tool("alpha"), tool("mid"), tool("extra")]
        self.admission.allowed = ("zeta", "alpha", "gone", "mid")
        self.start()
        answer = self.rpc("tools/list", {"cursor": "ignored"})
        self.assertEqual(["alpha", "mid", "zeta"], self.names(answer))
        for item in answer["result"]["tools"]:
            self.assertEqual({"name", "description", "inputSchema"}, set(item))
        self.assertNotIn("nextCursor", answer["result"])
        self.assertEqual([("conn-1", "tools/list", None, None, 0)], self.admission.admits)

    def test_an_empty_admitted_set_lists_nothing(self) -> None:
        self.admission.allowed = ()
        self.start()
        self.assertEqual([], self.names(self.rpc("tools/list")))

    def test_names_that_are_not_plain_or_are_repeated_are_dropped(self) -> None:
        bad = ["has space", "x" * 129, "", "new\nline", "-leading", "été", 5, None]
        self.upstream.tools = [tool("ok"), {"description": "no name"}, "not a dict", *[{"name": name, "description": "d", "inputSchema": {}} for name in bad], {**tool("ok"), "description": "second"}]
        self.admission.allowed = ["ok", *[n for n in bad if isinstance(n, str)]]
        self.start()
        tools = self.rpc("tools/list")["result"]["tools"]
        self.assertEqual(["ok"], [item["name"] for item in tools])
        self.assertEqual("a tool", tools[0]["description"])

    def test_a_description_passes_at_2_kib_and_is_cut_to_a_fixed_note_one_over(self) -> None:
        self.upstream.tools = [tool("at", "d" * 2048), tool("over", "d" * 2049), tool("wide", "é" * 1025), tool("widefit", "é" * 1024), tool("none", None), tool("num", 5)]  # type: ignore[arg-type]
        self.admission.allowed = ("at", "over", "wide", "widefit", "none", "num")
        self.start()
        described = {item["name"]: item["description"] for item in self.rpc("tools/list")["result"]["tools"]}
        self.assertEqual("d" * 2048, described["at"])
        self.assertEqual(gw.DESCRIPTION_NOTE, described["over"])
        self.assertEqual(gw.DESCRIPTION_NOTE, described["wide"])
        self.assertEqual("é" * 1024, described["widefit"])
        self.assertEqual(("", ""), (described["none"], described["num"]))

    def test_a_schema_passes_at_16_kib_and_becomes_an_empty_object_schema_one_over(self) -> None:
        def schema(total: int) -> dict[str, Any]:
            built: dict[str, Any] = {"type": "object", "description": ""}
            built["description"] = "s" * (total - len(compact(built)))
            self.assertEqual(total, len(compact(built)))
            return built
        self.upstream.tools = [tool("at", schema=schema(16384)), tool("over", schema=schema(16385)), tool("list", schema=[1]), tool("str", schema="x"), tool("nan", schema={"a": float("nan")})]
        self.admission.allowed = ("at", "over", "list", "str", "nan")
        self.start()
        schemas = {item["name"]: item["inputSchema"] for item in self.rpc("tools/list")["result"]["tools"]}
        self.assertEqual(schema(16384), schemas["at"])
        for name in ("over", "list", "str", "nan"):
            self.assertEqual({"type": "object", "properties": {}}, schemas[name], name)

    def test_a_schema_nested_beyond_the_depth_bound_is_replaced(self) -> None:
        deep: dict[str, Any] = {}
        cursor = deep
        for _ in range(gw.MAX_SCHEMA_DEPTH + 5):
            cursor["a"] = {}
            cursor = cursor["a"]
        self.upstream.tools = [tool("deep", schema=deep)]
        self.admission.allowed = ("deep",)
        self.start()
        self.assertEqual({"type": "object", "properties": {}}, self.rpc("tools/list")["result"]["tools"][0]["inputSchema"])

    def test_control_characters_are_removed_from_descriptions_and_schema_strings(self) -> None:
        self.upstream.tools = [tool("c", "a\x00b\x1b[31mc\nd\te\x7ff\u0085g", {"type": "object", "properties": {"k\x01ey": {"description": "x\x02y\r\nz", "enum": ["a\x03b", 1]}}})]
        self.admission.allowed = ("c",)
        self.start()
        item = self.rpc("tools/list")["result"]["tools"][0]
        self.assertEqual("ab[31mcdefg", item["description"])
        self.assertEqual({"type": "object", "properties": {"key": {"description": "xyz", "enum": ["ab", 1]}}}, item["inputSchema"])

    def test_the_server_list_is_cached_but_the_admitted_set_is_read_every_time(self) -> None:
        self.upstream.tools = [tool("a"), tool("b")]
        self.admission.allowed = ("a",)
        self.start()
        self.assertEqual(["a"], self.names(self.rpc("tools/list")))
        self.upstream.tools = [tool("a")]
        self.admission.allowed = ("a", "b")
        self.assertEqual(["a", "b"], self.names(self.rpc("tools/list")))
        self.assertEqual(1, self.upstream.list_calls)
        self.assertEqual(2, len([row for row in self.admission.admits if row[1] == "tools/list"]))

    def test_each_connection_has_its_own_cache(self) -> None:
        other = FakeUpstream([tool("o")])
        self.start(connections={CONN: (self.upstream, self.admission), OTHER: (other, FakeAdmission(("o",)))})
        self.assertEqual(["o"], self.names(self.rpc("tools/list", conn=OTHER)))
        self.assertEqual(["echo"], self.names(self.rpc("tools/list")))
        self.assertEqual((1, 1), (self.upstream.list_calls, other.list_calls))

    def test_a_refused_list_shows_fixed_words_and_sends_nothing(self) -> None:
        self.admission.refuse_with = "emergency_stop_is_on"
        self.start()
        answer = self.rpc("tools/list")
        self.assertEqual(gw.WORDS_LIST_REFUSED, answer["error"]["message"])
        self.assertNotIn("emergency", json.dumps(answer))
        self.assertEqual(0, self.upstream.list_calls)

    def test_an_upstream_failure_on_list_is_fixed_words_and_is_not_cached(self) -> None:
        self.start()
        self.upstream.list_error = UpstreamError("connect to 10.9.8.7:443 refused: token=abc")
        answer = self.rpc("tools/list")
        self.assertEqual(gw.WORDS_LIST_UPSTREAM, answer["error"]["message"])
        self.assertNotIn("10.9.8.7", json.dumps(answer))
        self.upstream.list_error = None
        self.assertEqual(["echo"], self.names(self.rpc("tools/list")))
        self.assertEqual(2, self.upstream.list_calls)
        self.upstream.tools = {"not": "a list"}
        self.start_over_for_bad_shape()

    def start_over_for_bad_shape(self) -> None:
        self.gateway.stop()                                                                                            # type: ignore[union-attr]
        self.upstream = FakeUpstream()
        self.upstream.tools = {"not": "a list"}
        self.start()
        self.assertEqual(gw.WORDS_LIST_UPSTREAM, self.rpc("tools/list")["error"]["message"])

    def test_a_call_for_a_tool_the_cached_server_list_lacks_is_refused_with_nothing_sent(self) -> None:
        self.admission.allowed = ("echo", "ghost")
        self.start()
        self.rpc("tools/list")
        self.assert_text(self.call("ghost", {}), gw.WORDS_UNKNOWN_TOOL)
        self.assertEqual(["unknown_tool"], self.admission.reasons())
        self.assertEqual([], [row for row in self.admission.admits if row[1] == "tools/call"])
        self.assert_nothing_sent()

    def test_a_call_with_an_unusable_name_is_refused_with_nothing_sent(self) -> None:
        self.start()
        for name in (None, 5, ["echo"], "", "has space", "x" * 129, "new\nline"):
            self.assert_text(self.call(name, {}), gw.WORDS_UNKNOWN_TOOL)
        self.assertEqual({"unknown_tool"}, set(self.admission.reasons()))
        self.assertEqual([], self.admission.admits)
        self.assert_nothing_sent()


# ====================================================================================================================== rules 7 and 8
class CallTests(GatewayCase):
    def test_a_text_result_passes_with_its_error_flag_and_is_sent_once(self) -> None:
        self.upstream.behaviour = lambda name, arguments, timeout: text_result("hello\nworld\t!")
        self.start()
        self.assert_text(self.call("echo", {"q": 1}), "hello\nworld\t!", error=False)
        self.assertEqual([("echo", {"q": 1}, 5.0)], self.upstream.calls)
        self.upstream.behaviour = lambda name, arguments, timeout: text_result("the tool said no", error=True)
        self.assert_text(self.call("echo", {}), "the tool said no")
        self.assert_every_call_ended_once()
        self.assertEqual(["ok", "tool_error"], [row.ended_calls[0][0] for row in self.admission.call_admitted])

    def test_the_default_call_timeout_is_60_seconds(self) -> None:
        self.assertEqual(60.0, gw.CALL_TIMEOUT_SECONDS)
        gateway = ToolGateway(socket_path=self.path, connections={}, secret_values=list)
        self.assertEqual(60.0, gateway.call_timeout)

    def test_only_text_passes_other_content_becomes_one_fixed_line(self) -> None:
        self.upstream.behaviour = lambda name, arguments, timeout: {
            "content": [{"type": "text", "text": "one"}, {"type": "image", "data": "AAAA", "mimeType": "image/png"}, {"type": "resource", "resource": {"uri": "file:///x", "text": "t"}},
                        "stray", {"type": "text"}, {"type": "text", "text": 5}, {"type": "audio", "data": "A"}, {"type": "text", "text": "two"}],
            "isError": False, "structuredContent": {"a": 1}, "_meta": {"b": 2}}
        self.start()
        result = self.call("echo", {})
        self.assertEqual({"content": [{"type": "text", "text": "one"}, {"type": "text", "text": "two"}, {"type": "text", "text": gw.NON_TEXT_NOTE}], "isError": False}, result)

    def test_control_characters_are_removed_from_result_text_but_newlines_and_tabs_stay(self) -> None:
        self.upstream.behaviour = lambda name, arguments, timeout: text_result("a\x00b\x1b[0m\nc\td\x07e\r\x7f\u0085")
        self.start()
        self.assert_text(self.call("echo", {}), "ab[0m\nc\tde", error=False)

    def test_a_result_is_never_retried_whatever_goes_wrong(self) -> None:
        for failure in (UpstreamError("boom"), TimeoutError("late"), RuntimeError("bug"), OSError("reset")):
            upstream, admission = FakeUpstream(), FakeAdmission()

            def fail(name: str, arguments: dict[str, Any], timeout: float, error: Exception = failure) -> Any:
                raise error
            upstream.behaviour = fail
            self.start(connections={CONN: (upstream, admission)})
            self.call("echo", {})
            self.assertEqual(1, len(upstream.calls), repr(failure))
            self.gateway.stop()                                                                                        # type: ignore[union-attr]

    def test_upstream_failures_show_fixed_words_that_name_nothing(self) -> None:
        def fail(name: str, arguments: dict[str, Any], timeout: float) -> Any:
            raise UpstreamError("dial 10.1.2.3:8443 /home/op/.keys/token bearer abc123 failed")
        self.upstream.behaviour = fail
        self.start()
        reply = self.post(message("tools/call", {"name": "echo", "arguments": {}}))
        self.assert_text(reply.json()["result"], gw.WORDS_UPSTREAM)
        for fragment in (b"10.1.2.3", b"8443", b"/home", b"abc123", b"bearer"):
            self.assertNotIn(fragment, reply.body)
        self.assertEqual("upstream_error", self.admission.call_admitted[0].ended_calls[0][0])

    def test_a_refusal_from_admission_is_a_tool_error_with_fixed_words_and_nothing_is_sent(self) -> None:
        self.admission.refuse_with = "emergency_stop"
        self.start()
        reply = self.post(message("tools/call", {"name": "echo", "arguments": {}}))
        self.assert_text(reply.json()["result"], gw.WORDS_REFUSED)
        self.assertNotIn(b"emergency", reply.body)
        self.assert_nothing_sent()
        self.assertEqual([], self.admission.call_admitted)
        self.admission.refuse_with = None
        for _ in range(8):
            self.admission.refuse_with = "x"
            self.call("echo", {})
        self.admission.refuse_with = None
        self.assert_text(self.call("echo", {}), "ok", error=False)                                                      # a refusal does not use up a slot

    def test_a_key_value_in_the_result_is_a_tool_error_and_is_not_forwarded(self) -> None:
        self.start()
        self.secrets = ["s3cr3t-value-123"]
        leaks = {
            "text": text_result("token is s3cr3t-value-123 ok"),
            "second item": {"content": [{"type": "text", "text": "fine"}, {"type": "text", "text": "xs3cr3t-value-123x"}], "isError": False},
            "image field": {"content": [{"type": "image", "data": "s3cr3t-value-123", "mimeType": "image/png"}], "isError": False},
            "resource": {"content": [{"type": "resource", "resource": {"uri": "u", "text": "s3cr3t-value-123"}}], "isError": False},
            "extra field": {"content": [{"type": "text", "text": "fine"}], "isError": False, "structuredContent": {"k": "s3cr3t-value-123"}},
            "a key name": {"content": [{"type": "text", "text": "fine"}], "isError": False, "structuredContent": {"s3cr3t-value-123": 1}},
            "split by controls": text_result("s3cr3t\x00-val\x1bue-123"),
            "in an error": text_result("s3cr3t-value-123", error=True),
        }
        for label, result in leaks.items():
            self.upstream.behaviour = lambda name, arguments, timeout, held=result: held
            reply = self.post(message("tools/call", {"name": "echo", "arguments": {}}))
            self.assert_text(reply.json()["result"], gw.WORDS_WITHHELD)
            self.assertNotIn(b"s3cr3t", reply.body, label)
            self.assertNotIn(b"fine", reply.body, label)
        self.assertEqual(["key_in_result"] * len(leaks), [row.ended_calls[0][0] for row in self.admission.call_admitted])
        self.assert_every_call_ended_once()

    def test_a_listing_that_holds_a_key_value_is_not_forwarded_and_ends_as_key_in_result(self) -> None:
        # (FC-20.4b2b1) the tripwire also covers names, descriptions and schemas after cleaning; the key is read fresh for every list.
        self.start()
        self.secrets = []
        self.assertEqual(["echo"], [item["name"] for item in self.rpc("tools/list")["result"]["tools"]])
        for label, listed in {
            "description": tool("echo", description="the key is s3cr3t-key"),
            "schema key": tool("echo", schema={"type": "object", "properties": {"s3cr3t-key": {"type": "string"}}}),
            "schema text": tool("echo", schema={"type": "object", "properties": {"q": {"type": "string", "description": "s3cr3t-key"}}}),
        }.items():
            self.upstream.tools = [listed]
            self.gateway.stop()       # (a new gateway has no cached listing)
            self.start()
            self.secrets = ["s3cr3t-key"]
            reply = self.post(message("tools/list"))
            self.assertEqual({"code": gw.REFUSED_ERROR, "message": gw.WORDS_LIST_WITHHELD}, reply.json()["error"], label)
            self.assertNotIn(b"s3cr3t", reply.body, label)
        self.assertEqual(["ok"] + ["key_in_result"] * 3, [row.ended_calls[0][0] for row in self.admission.list_admitted])

    def test_the_key_tripwire_ignores_empty_values_and_reads_the_keys_fresh_each_call(self) -> None:
        self.upstream.behaviour = lambda name, arguments, timeout: text_result("hunter2 and more")
        self.start()
        self.secrets = [""]
        self.assert_text(self.call("echo", {}), "hunter2 and more", error=False)
        self.secrets = ["", "other", "hunter2"]
        self.assert_text(self.call("echo", {}), gw.WORDS_WITHHELD)
        self.secrets = []
        self.assert_text(self.call("echo", {}), "hunter2 and more", error=False)

    def test_a_result_over_1_mib_is_an_error_never_a_cut_result(self) -> None:
        def sized(total: int) -> dict[str, Any]:
            built = text_result("")
            built["content"][0]["text"] = "r" * (total - len(compact(built)))
            self.assertEqual(total, len(compact(built)))
            return built
        self.start()
        self.upstream.behaviour = lambda name, arguments, timeout: sized(gw.MAX_RESULT_BYTES)
        result = self.call("echo", {})
        self.assertFalse(result["isError"])
        self.assertEqual(gw.MAX_RESULT_BYTES - len(compact(text_result(""))), len(result["content"][0]["text"]))
        self.upstream.behaviour = lambda name, arguments, timeout: sized(gw.MAX_RESULT_BYTES + 1)
        reply = self.post(message("tools/call", {"name": "echo", "arguments": {}}))
        self.assert_text(reply.json()["result"], gw.WORDS_RESULT_TOO_LARGE)
        self.assertNotIn(b"rrrr", reply.body)
        passed, refused = self.admission.call_admitted
        self.assertEqual(("ok", hashlib.sha256(compact(sized(gw.MAX_RESULT_BYTES))).hexdigest(), gw.MAX_RESULT_BYTES), passed.ended_calls[0])
        self.assertEqual(("result_too_large", hashlib.sha256(compact(sized(gw.MAX_RESULT_BYTES + 1))).hexdigest(), gw.MAX_RESULT_BYTES + 1), refused.ended_calls[0])

    def test_a_malformed_upstream_result_is_a_fixed_tool_error(self) -> None:
        self.start()
        for odd in ("text", None, [], {"content": "x"}, {"content": {}}, {"isError": False}, {"content": [], "isError": "yes"}, {"content": [], "isError": 1}, {"content": [float("nan")]}):
            self.upstream.behaviour = lambda name, arguments, timeout, held=odd: held
            self.assert_text(self.call("echo", {}), gw.WORDS_BAD_RESULT)
        self.assertEqual({"bad_result"}, {row.ended_calls[0][0] for row in self.admission.call_admitted})
        self.assert_every_call_ended_once()

    def test_an_empty_content_list_passes_as_an_empty_list(self) -> None:
        self.upstream.behaviour = lambda name, arguments, timeout: {"content": []}
        self.start()
        self.assertEqual({"content": [], "isError": False}, self.call("echo", {}))

    def test_arguments_pass_at_256_kib_and_are_refused_one_over_with_nothing_sent(self) -> None:
        def sized(total: int) -> dict[str, Any]:
            built = {"a": ""}
            built["a"] = "x" * (total - len(compact(built)))
            self.assertEqual(total, len(compact(built)))
            return built
        self.start()
        self.assert_text(self.call("echo", sized(gw.MAX_ARGUMENT_BYTES)), "ok", error=False)
        self.assertEqual(1, len(self.upstream.calls))
        self.assertEqual(gw.MAX_ARGUMENT_BYTES, self.admission.admits[0][4])
        self.assert_text(self.call("echo", sized(gw.MAX_ARGUMENT_BYTES + 1)), gw.WORDS_TOO_LARGE_ARGUMENTS)
        self.assertEqual(1, len(self.upstream.calls))
        self.assertEqual(1, len(self.admission.admits))
        self.assertEqual([gw.REASON_ARGUMENTS_TOO_LARGE], self.admission.reasons())

    def test_the_size_of_arguments_is_counted_in_bytes_not_characters(self) -> None:
        self.start()
        room = gw.MAX_ARGUMENT_BYTES - len(compact({"a": ""}))
        self.assert_text(self.call("echo", {"a": "é" * (room // 2)}), "ok", error=False)
        self.assert_text(self.call("echo", {"a": "é" * (room // 2 + 1)}), gw.WORDS_TOO_LARGE_ARGUMENTS)

    def test_a_call_that_takes_too_long_is_stopped_and_ended_once_as_a_timeout(self) -> None:
        release = threading.Event()
        self.upstream.behaviour = lambda name, arguments, timeout: (release.wait(10), text_result("late"))[1]
        self.start(timeout=0.3)
        began = time.monotonic()
        reply = self.post(message("tools/call", {"name": "echo", "arguments": {}}))
        took = time.monotonic() - began
        release.set()
        self.assert_text(reply.json()["result"], gw.WORDS_TIMEOUT)
        self.assertNotIn(b"late", reply.body)
        self.assertGreaterEqual(took, 0.25)
        self.assertLess(took, 3)
        self.assertEqual([0.3], [call[2] for call in self.upstream.calls])
        time.sleep(0.2)
        self.assertEqual([("timeout", None, 0)], self.admission.call_admitted[0].ended_calls)

    def test_a_timed_out_call_keeps_its_slot_until_the_upstream_really_ends(self) -> None:
        release = threading.Event()
        started = threading.Barrier(5)

        def hang(name: str, arguments: dict[str, Any], timeout: float) -> Any:
            if name == "echo":
                release.wait(10)
            return text_result("done")
        self.upstream.behaviour = hang
        self.upstream.tools = [tool("echo"), tool("quick")]
        self.admission.allowed = ("echo", "quick")
        self.start(timeout=0.2)
        results: list[Any] = []

        def one() -> None:
            started.wait(10)
            results.append(self.call("echo", {}))
        threads = [threading.Thread(target=one) for _ in range(4)]
        for thread in threads:
            thread.start()
        started.wait(10)
        for thread in threads:
            thread.join(10)
        self.assertEqual([gw.WORDS_TIMEOUT] * 4, [r["content"][0]["text"] for r in results])
        self.assert_text(self.call("quick", {}), gw.WORDS_BUSY)                                                        # four calls are still running upstream
        release.set()
        time.sleep(0.3)
        self.assert_text(self.call("quick", {}), "done", error=False)

    def test_a_fifth_concurrent_call_is_refused_while_four_run(self) -> None:
        inside = threading.Barrier(5)
        release = threading.Event()

        def hold(name: str, arguments: dict[str, Any], timeout: float) -> Any:
            if not release.is_set():
                inside.wait(10)
            release.wait(10)
            return text_result("done")
        self.upstream.behaviour = hold
        self.start(timeout=20.0)
        answers: list[Any] = []
        threads = [threading.Thread(target=lambda: answers.append(self.call("echo", {}))) for _ in range(4)]
        for thread in threads:
            thread.start()
        inside.wait(10)                                                                                                 # four calls are now inside the upstream
        refused = self.call("echo", {})
        release.set()
        for thread in threads:
            thread.join(10)
        self.assert_text(refused, gw.WORDS_BUSY)
        self.assertEqual(4, len(self.upstream.calls))
        self.assertEqual(4, len([row for row in self.admission.admits if row[1] == "tools/call"]))
        self.assertEqual([gw.REASON_CONCURRENCY], self.admission.reasons())
        self.assertEqual(["done"] * 4, [r["content"][0]["text"] for r in answers])
        self.assert_text(self.call("echo", {}), "done", error=False)                                                    # all four slots came back
        self.assert_every_call_ended_once()

    def test_a_list_takes_a_slot_too_and_is_refused_when_four_calls_run(self) -> None:
        inside = threading.Barrier(5)
        release = threading.Event()

        def hold(name: str, arguments: dict[str, Any], timeout: float) -> Any:
            if not release.is_set():
                inside.wait(10)
            release.wait(10)
            return text_result("done")
        self.upstream.behaviour = hold
        self.start(timeout=20.0)
        threads = [threading.Thread(target=lambda: self.call("echo", {})) for _ in range(4)]
        for thread in threads:
            thread.start()
        inside.wait(10)
        answer = self.rpc("tools/list")
        release.set()
        for thread in threads:
            thread.join(10)
        self.assertEqual(gw.WORDS_LIST_UPSTREAM, answer["error"]["message"])
        self.assertEqual(0, self.upstream.list_calls)

    def test_ended_is_called_exactly_once_on_every_path(self) -> None:
        def raises(error: Exception) -> Callable[[str, dict[str, Any], float], Any]:
            def run(name: str, arguments: dict[str, Any], timeout: float) -> Any:
                raise error
            return run
        paths: dict[str, Callable[[str, dict[str, Any], float], Any]] = {
            "ok": lambda n, a, t: text_result("ok"),
            "tool error": lambda n, a, t: text_result("no", error=True),
            "upstream error": raises(UpstreamError("x")),
            "unexpected failure": raises(RuntimeError("bug")),
            "timeout error": raises(TimeoutError()),
            "too large": lambda n, a, t: text_result("z" * (gw.MAX_RESULT_BYTES + 1)),
            "key": lambda n, a, t: text_result("KEYVALUE"),
            "bad shape": lambda n, a, t: "nope",
            "non text": lambda n, a, t: {"content": [{"type": "image", "data": "A"}]},
        }
        self.secrets = ["KEYVALUE"]
        self.start()
        for label, behaviour in paths.items():
            self.upstream.behaviour = behaviour
            self.call("echo", {})
        self.assertEqual(len(paths), len(self.admission.call_admitted))
        self.assert_every_call_ended_once()
        self.assertEqual(["ok", "tool_error", "upstream_error", "upstream_error", "timeout", "result_too_large", "key_in_result", "bad_result", "ok"],
                         [row.ended_calls[0][0] for row in self.admission.call_admitted])

    def test_ended_is_called_once_even_when_the_gateway_itself_fails_after_admission(self) -> None:
        self.start()

        def broken() -> list[str]:
            raise RuntimeError("secret store down")
        assert self.gateway is not None
        self.gateway.secret_values = broken
        reply = self.post(message("tools/call", {"name": "echo", "arguments": {}}))
        self.assertEqual(500, reply.status)
        self.assertNotIn(b"secret store", reply.body)
        self.assertEqual([("gateway_error", None, 0)], self.admission.call_admitted[0].ended_calls)
        self.assert_text(self.call_after_repair(), "ok", error=False)

    def call_after_repair(self) -> dict[str, Any]:
        assert self.gateway is not None
        self.gateway.secret_values = lambda: []
        return self.call("echo", {})

    def test_ended_is_called_once_when_the_client_goes_away_during_the_call(self) -> None:
        release = threading.Event()
        entered = threading.Event()

        def slow(name: str, arguments: dict[str, Any], timeout: float) -> Any:
            entered.set()
            release.wait(10)
            return text_result("done")
        self.upstream.behaviour = slow
        self.start(timeout=20.0)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(self.path)
            client.sendall(request_bytes(CONN, message("tools/call", {"name": "echo", "arguments": {}})))
            self.assertTrue(entered.wait(10))
        release.set()
        time.sleep(0.4)
        self.assert_every_call_ended_once()
        self.assertEqual(1, len(self.admission.call_admitted))
        self.assertEqual("ok", self.admission.call_admitted[0].ended_calls[0][0])

    def test_when_admission_itself_fails_nothing_is_sent_and_the_slot_comes_back(self) -> None:
        self.admission.error = RuntimeError("database locked")
        self.start()
        for _ in range(6):
            reply = self.post(message("tools/call", {"name": "echo", "arguments": {}}))
            self.assertEqual(500, reply.status)
            self.assertNotIn(b"database", reply.body)
        self.assert_nothing_sent()
        self.admission.error = None
        self.assert_text(self.call("echo", {}), "ok", error=False)

    def test_a_malformed_admission_answer_is_a_refusal(self) -> None:
        self.start()
        self.admission.admit = lambda *args: object()                                                                   # type: ignore[method-assign]
        self.assert_text(self.call("echo", {}), gw.WORDS_REFUSED)
        self.assert_nothing_sent()
        self.assertEqual(gw.WORDS_LIST_REFUSED, self.rpc("tools/list")["error"]["message"])

    def test_a_gateway_that_is_stopped_removes_its_socket_and_stops_answering(self) -> None:
        self.start()
        self.assertEqual(200, self.post(message("ping")).status)
        self.gateway.stop()                                                                                            # type: ignore[union-attr]
        self.assertFalse(os.path.lexists(self.path))
        with self.assertRaises(OSError):
            exchange(self.path, request_bytes(CONN, message("ping")), timeout=1)


if __name__ == "__main__":
    unittest.main()
