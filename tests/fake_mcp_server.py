"""A stand-in for a streamable-HTTP tool server (no tests of its own; FC-20.5b).  Standard library only.

It listens on 127.0.0.1 only (``tls=True`` presents the test certificate for ``localhost``, made by the ``openssl`` command as in ``tests.oidc_world``) and answers the three protocol messages the
controller's probe sends: ``initialize``, the ``notifications/initialized`` notice and ``tools/list`` (with pages).  Every request it sees is kept in ``requests`` (method, path, lower-case
headers, decoded JSON body), so a test can say what was sent, and that nothing was.

* ``mode``: ``"json"`` answers with ``application/json``; ``"sse"`` with ``text/event-stream`` (a notification event first, then the response, then more events that must never be needed).
* ``session``: issues an ``Mcp-Session-Id`` on ``initialize`` and refuses later messages that do not carry it.
* ``token``: when set, a request without ``Authorization: Bearer <token>`` is answered 401 (``deny_status`` changes the status).
* ``tools``: the tools listed; ``page_size`` splits them into pages with cursors; ``endless_pages`` never ends the paging.
* ``fault``: ``"html"`` (a web page, not JSON-RPC), ``"bad_json"``, ``"redirect"``, ``"oversize"`` (a body over 1 MiB), ``"oversize_event"`` (an event over 64 KiB), ``"hang"`` (no answer in time),
  ``"no_tools"`` (an ``initialize`` answer without the tools capability), ``"wrong_id"``, ``"error"`` (a JSON-RPC error), ``"same_cursor"`` (paging that repeats a cursor), ``"tools_not_list"``,
  ``"status:NNN"``.
"""
from __future__ import annotations

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

SESSION = "session-0123456789"


def tool(name: str, *, description: str | None = "An example tool.", schema: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {"name": name}
    if description is not None:
        out["description"] = description
    if schema:
        out["inputSchema"] = {"type": "object", "properties": {}}
    return out


class FakeMcpServer:
    def __init__(self, *, mode: str = "json", tools: list[dict[str, Any]] | None = None, session: bool = False, token: str | None = None, page_size: int | None = None,
                 tls: bool = False, fault: str | None = None, deny_status: int = 401, endless_pages: bool = False, redirect_to: str = "") -> None:
        self.mode, self.session, self.token, self.page_size, self.fault = mode, session, token, page_size, fault
        self.deny_status, self.endless_pages, self.redirect_to = deny_status, endless_pages, redirect_to
        self.multiline = False
        self.session_id = SESSION
        self.before_answer: Any = None      # called with the number of requests seen so far, BEFORE the answer is sent (the client cannot make its next request until this has returned: no timing window)
        self.after_request: Any = None      # called with the number of requests seen so far, after each answer (a test can change something between two messages)
        self.tools = list(tools if tools is not None else [tool("read_file"), tool("write.file"), tool("search-text")])
        self.requests: list[dict[str, Any]] = []
        self.release = threading.Event()
        self._lock = threading.Lock()
        self.tls = tls
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args: Any) -> None:     # noqa: D401 - quiet
                return

            def do_POST(self) -> None:      # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else None
                except ValueError:
                    body = None
                headers = {name.lower(): value for name, value in self.headers.items()}
                with outer._lock:
                    outer.requests.append({"method": "POST", "path": self.path, "headers": headers, "body": body})
                if outer.before_answer is not None:
                    outer.before_answer(len(outer.requests))
                outer._answer(self, headers, body)
                if outer.after_request is not None:
                    outer.after_request(len(outer.requests))

            def do_GET(self) -> None:       # noqa: N802
                headers = {name.lower(): value for name, value in self.headers.items()}
                with outer._lock:
                    outer.requests.append({"method": "GET", "path": self.path, "headers": headers, "body": None})
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class Quiet(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None:       # noqa: D401 - a client that stopped reading is not an error worth a traceback
                return

        self.server = Quiet(("127.0.0.1", 0), Handler)
        if tls:
            from tests.oidc_world import certificates
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            certs = certificates()
            context.load_cert_chain(certs["server.pem"], certs["server.key"])
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True)
        self.thread.start()

    # ---- addresses and what was seen
    @property
    def port(self) -> int:
        return self.server.server_address[1]

    def url(self, host: str = "127.0.0.1", path: str = "/mcp") -> str:
        return f"{'https' if self.tls else 'http'}://{host}:{self.port}{path}"

    def stop(self) -> None:
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def methods(self) -> list[str]:
        """The protocol methods received, in order."""
        return [str((item["body"] or {}).get("method")) for item in self.requests if isinstance(item["body"], dict)]

    def headers_seen(self, name: str) -> list[str | None]:
        return [item["headers"].get(name.lower()) for item in self.requests]

    # ---- answering
    def _page(self, cursor: str | None) -> tuple[list[dict[str, Any]], str | None]:
        if self.fault == "same_cursor":
            return self.tools[:1], "x"
        if self.endless_pages:
            number = int(cursor or 0) + 1
            return self.tools[:1], str(number)
        if not self.page_size:
            return list(self.tools), None
        start = int(cursor or 0)
        end = start + self.page_size
        return self.tools[start:end], (str(end) if end < len(self.tools) else None)

    def _send(self, handler: BaseHTTPRequestHandler, status: int, payload: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(payload)))
        for name, value in (extra or {}).items():
            handler.send_header(name, value)
        handler.end_headers()
        handler.wfile.write(payload)

    def _reply(self, handler: BaseHTTPRequestHandler, message: dict[str, Any], extra: dict[str, str] | None = None) -> None:
        if self.mode == "json":
            self._send(handler, 200, json.dumps(message).encode("utf-8"), "application/json", extra)
            return
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        for name, value in (extra or {}).items():
            handler.send_header(name, value)
        handler.end_headers()
        try:
            handler.wfile.write(b": a comment line, never an event\n\n")
            handler.wfile.write(b"event: message\ndata: " + json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info"}}).encode() + b"\n\n")
            if self.fault == "oversize_event":
                handler.wfile.write(b"event: message\ndata: " + b"x" * (70 * 1024) + b"\n\n")
            if self.multiline:       # (one event whose data is several lines: the lines are joined with a line break, which JSON allows between tokens)
                lines = json.dumps(message, indent=1).encode("utf-8").split(b"\n")
                handler.wfile.write(b"id: 1\nevent: message\n" + b"".join(b"data: " + line + b"\n" for line in lines) + b"\n")
            else:
                handler.wfile.write(b"id: 1\nevent: message\ndata: " + json.dumps(message).encode("utf-8") + b"\n\n")
            handler.wfile.write(b"event: message\ndata: " + json.dumps({"jsonrpc": "2.0", "id": 999, "result": {}}).encode() + b"\n\n")
            handler.wfile.flush()
        except OSError:
            pass            # (the client stopped reading once it had the answer it wanted)

    def _answer(self, handler: BaseHTTPRequestHandler, headers: dict[str, str], body: Any) -> None:
        fault = self.fault or ""
        if fault == "hang":
            self.release.wait(60)
            return
        if fault == "redirect":
            handler.send_response(302)
            handler.send_header("Location", self.redirect_to or "http://127.0.0.1:9/elsewhere")
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        if fault.startswith("status:"):
            self._send(handler, int(fault.split(":", 1)[1]), b"{}", "application/json")
            return
        if self.token is not None and headers.get("authorization") != f"Bearer {self.token}":
            self._send(handler, self.deny_status, b'{"error":"refused"}', "application/json")
            return
        if fault == "html":
            self._send(handler, 200, b"<html><body>Welcome to a web page</body></html>", "text/html")
            return
        if fault == "bad_json":
            self._send(handler, 200, b"{not json", "application/json")
            return
        if fault == "oversize":
            self._send(handler, 200, b" " * (1024 * 1024 + 4096) + b"{}", "application/json")
            return
        if not isinstance(body, dict):
            self._send(handler, 400, b"{}", "application/json")
            return
        method, ident = body.get("method"), body.get("id")
        if self.session and method != "initialize" and headers.get("mcp-session-id") != self.session_id:
            self._send(handler, 400, b'{"error":"no session"}', "application/json")
            return
        if ident is None:       # a notice: accepted, no body
            handler.send_response(202)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        if fault == "wrong_id":
            ident = 4242
        if fault == "error":
            self._reply(handler, {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "no such method"}})
            return
        if method == "initialize":
            capabilities: dict[str, Any] = {} if fault == "no_tools" else {"tools": {"listChanged": False}}
            result = {"protocolVersion": "2025-03-26", "capabilities": capabilities, "serverInfo": {"name": "example-tool-server", "version": "1.0"}}
            self._reply(handler, {"jsonrpc": "2.0", "id": ident, "result": result}, {"Mcp-Session-Id": self.session_id} if self.session else None)
            return
        if method == "tools/list":
            cursor = (body.get("params") or {}).get("cursor")
            page, following = self._page(cursor)
            result = {"tools": "nope" if self.fault == "tools_not_list" else page}
            if following is not None:
                result["nextCursor"] = following
            self._reply(handler, {"jsonrpc": "2.0", "id": ident, "result": result})
            return
        self._reply(handler, {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "unknown"}})
