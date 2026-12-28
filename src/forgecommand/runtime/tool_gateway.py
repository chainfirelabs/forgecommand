"""The tool gateway: a tool-protocol (MCP streamable-HTTP) server on a Unix socket (FC-20.4b2a, contract FC-20.4b rules 2, 3, 6, 7 and 8).

An agent in its sandbox speaks the tool protocol to this server and to nothing else.  The gateway **ends** that protocol: it parses what the agent sends, decides, and then
asks an injected ``Upstream`` for the answer as a separate client.  It never splices bytes between the agent and a tool server, and it never forwards anything the agent sent
except the tool ``name`` and the ``arguments`` object, rebuilt after parsing.

This slice builds the protocol server against interfaces only.  It has no network upstream, no database and no launch wiring:

* ``Upstream`` (a ``typing.Protocol``) lists a tool server's tools and calls one.  Either may raise ``UpstreamError``.
* ``Admission`` (a ``typing.Protocol``) decides, before anything is sent, whether a list or a call may go ahead, and keeps the per-attempt counts (500 calls, 16 MiB sent, 100
  refusals) and the record.  The gateway only obeys its ``Refused`` and tells it, exactly once per admitted call, how the call ended.
* ``secret_values`` returns the resolved key values for the tripwire of rule 7.  An empty string means "no key".

Everything a server says is untrusted: only tool names that the administrator marked and the server also lists reach the agent, each with a bounded description and schema; only
text content passes; a result over 1 MiB, or one that holds a key value, becomes a tool error and is never cut or forwarded.  Errors the agent sees use fixed plain words that name
no internal detail.

The module uses the standard library only.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import socket
import socketserver
import stat
import threading
import unicodedata
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler
from types import MappingProxyType
from typing import Any, Callable, Collection, Mapping, Protocol, Sequence, runtime_checkable

from .. import __version__
from ..tool_names import TOOL_NAME
from .inference_relay import UNIX_PATH_LIMIT

SERVER_NAME = "forgecommand-tool-gateway"
SUPPORTED_VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")
DEFAULT_VERSION = "2025-03-26"
METHODS = ("initialize", "notifications/initialized", "ping", "tools/list", "tools/call")

# ----------------------------------------------------------------------------------------------------------- bounds (rules 3, 6, 8)
MAX_ARGUMENT_BYTES = 256 * 1024          # the arguments object, compact JSON as UTF-8
ENVELOPE_BYTES = 4096                    # the fixed allowance around the arguments in the request body
MAX_BODY_BYTES = MAX_ARGUMENT_BYTES + ENVELOPE_BYTES
MAX_RESULT_BYTES = 1024 * 1024           # the upstream result, compact JSON as UTF-8; over this is an error, never a cut result
MAX_DESCRIPTION_BYTES = 2 * 1024
MAX_SCHEMA_BYTES = 16 * 1024
MAX_SCHEMA_DEPTH = 32
MAX_HEADER_LINES = 64
MAX_LINE_BYTES = 8192                    # a request line or a header line, including its CRLF
MAX_CONCURRENT_CALLS = 4
MAX_CONNECTIONS = 32
CALL_TIMEOUT_SECONDS = 60.0
READ_DEADLINE_SECONDS = 15.0             # the whole request (line, headers and body) must arrive in this time
WRITE_TIMEOUT_SECONDS = 10.0
_CONNECTION_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_CONTENT_LENGTH = re.compile(r"^[0-9]{1,9}$", re.ASCII)

# ----------------------------------------------------------------------------------------------------------- fixed words (nothing here names an internal detail)
DESCRIPTION_NOTE = "[The description was removed: it was longer than 2 KiB.]"
NON_TEXT_NOTE = "[Content that is not text was removed.]"
EMPTY_SCHEMA: dict[str, Any] = {"type": "object", "properties": {}}
WORDS_REFUSED = "This tool call was refused, so nothing was sent to the tool server."
WORDS_TOO_LARGE_ARGUMENTS = "This tool call was refused: its arguments are larger than the allowed size. Nothing was sent to the tool server."
WORDS_BAD_ARGUMENTS = "This tool call was refused: its arguments are not a plain JSON object. Nothing was sent to the tool server."
WORDS_UNKNOWN_TOOL = "This tool call was refused: that tool is not one the tool server lists. Nothing was sent to the tool server."
WORDS_BUSY = "This tool call was refused: too many tool calls are running at once. Nothing was sent to the tool server."
WORDS_UPSTREAM = "The tool server could not complete the call. It was not retried."
WORDS_TIMEOUT = "The tool call took too long and was stopped. It was not retried."
WORDS_RESULT_TOO_LARGE = "The tool server's answer was larger than the allowed size, so it was not passed on."
WORDS_WITHHELD = "The tool server's answer was withheld by a safety check."
WORDS_BAD_RESULT = "The tool server's answer was not in a form the gateway passes on."
WORDS_LIST_REFUSED = "The tool list was refused. Nothing was sent to the tool server."
WORDS_LIST_UPSTREAM = "The tool server could not list its tools."
WORDS_LIST_WITHHELD = "The tool list was withheld because it held a value that must stay secret. Nothing from the tool server was passed on."

# The outcome codes the gateway reports to ``Admitted.ended`` (the record's outcome code).
OUTCOME_OK = "ok"
OUTCOME_TOOL_ERROR = "tool_error"              # the tool server answered with isError true
OUTCOME_UPSTREAM_ERROR = "upstream_error"
OUTCOME_TIMEOUT = "timeout"
OUTCOME_RESULT_TOO_LARGE = "result_too_large"
OUTCOME_KEY_IN_RESULT = "key_in_result"
OUTCOME_BAD_RESULT = "bad_result"
OUTCOME_GATEWAY_ERROR = "gateway_error"        # the gateway itself failed after admission; nothing was passed on

# The gateway's own refusal reason codes, given to ``Admission.refuse``.
REASON_BAD_REQUEST = "bad_request"
REASON_NO_LENGTH = "no_content_length"
REASON_CHUNKED = "chunked"
REASON_TOO_MANY_HEADERS = "too_many_headers"
REASON_LINE_TOO_LONG = "line_too_long"
REASON_BODY_TOO_LARGE = "body_too_large"
REASON_BAD_JSON = "bad_json"
REASON_BATCH = "batch"
REASON_BAD_PARAMS = "bad_params"
REASON_METHOD = "method_not_found"
REASON_UNKNOWN_TOOL = "unknown_tool"
REASON_ARGUMENTS_TOO_LARGE = "arguments_too_large"
REASON_BAD_ARGUMENTS = "bad_arguments"
REASON_CONCURRENCY = "concurrency"

# JSON-RPC error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
REFUSED_ERROR = -32000


class GatewayError(Exception):
    """A plain-language refusal to build or start the gateway."""


class UpstreamError(Exception):
    """The tool server could not be reached or did not answer properly.  The gateway shows the agent fixed words, never this text.

    ``code`` (optional) names the kind of failure for a caller that must tell them apart (a started program's upstream sets it); the words are never parsed."""

    def __init__(self, message: str = "", code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


# ----------------------------------------------------------------------------------------------------------- the interfaces
@runtime_checkable
class Admitted(Protocol):
    """What ``Admission.admit`` returns when the request may go ahead."""

    @property
    def allowed_tools(self) -> Collection[str]:
        """For ``tools/list``: the accepted-and-marked tool names.  (Empty for ``tools/call``.)"""
        ...

    def ended(self, outcome_code: str, result_sha256: str | None, result_size: int) -> None:
        """For ``tools/call``: tell the record how the call ended.  The gateway calls this exactly once for every admitted call."""
        ...


@dataclass(frozen=True)
class Refused:
    """``Admission.admit`` refuses.  The gateway sends nothing upstream and shows the agent fixed words that do not include ``reason_code``."""

    reason_code: str


@runtime_checkable
class Admission(Protocol):
    def admit(self, connection_id: str, method: str, tool: str | None, args_sha256: str | None, args_size: int) -> Admitted | Refused:
        """Decide (and record) whether a ``tools/list`` or ``tools/call`` may be sent.  For a list, ``tool`` and ``args_sha256`` are None and ``args_size`` is 0."""
        ...

    def refuse(self, connection_id: str, method: str, tool: str | None, reason_code: str) -> None:
        """Record one of the gateway's own refusals (parse, unknown tool, over-bound, concurrency)."""
        ...


@runtime_checkable
class Upstream(Protocol):
    def list_tools(self) -> list[dict[str, Any]]:
        """The tool server's tools: dicts with ``name``, ``description`` and ``inputSchema``."""
        ...

    def call(self, name: str, arguments: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        """Call one tool, once.  Returns an MCP result (``content`` list, ``isError``)."""
        ...


# ----------------------------------------------------------------------------------------------------------- pure helpers
def _end_list(admitted: Admitted, code: str) -> None:
    """Tell the record how a ``tools/list`` ended, once; a failure of the record never changes the answer."""
    ended = getattr(admitted, "ended", None)
    if callable(ended):
        try:
            ended(code, None, 0)
        except Exception:      # noqa: BLE001 - the record logs its own failures; the list is already decided
            return


def _canonical(value: Any) -> bytes | None:
    """Compact, sorted JSON as UTF-8, or None when the value is not plain JSON (non-finite numbers, lone surrogates, too deep, odd keys)."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        return None


def strip_controls(text: str, *, keep: str = "") -> str:
    """Remove control characters (Unicode category Cc), except the ones named in ``keep``."""
    return "".join(ch for ch in text if ch in keep or unicodedata.category(ch) != "Cc")


def _clean_json(value: Any, depth: int = 0) -> Any:
    """A copy of a schema with control characters removed from every string; raises ValueError when it is nested too deep or not plain JSON."""
    if depth > MAX_SCHEMA_DEPTH:
        raise ValueError("too deep")
    if isinstance(value, str):
        return strip_controls(value)
    if isinstance(value, dict):
        return {strip_controls(str(key)) if isinstance(key, str) else key: _clean_json(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean_json(item, depth + 1) for item in value]
    return value


def clean_description(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    if len(value.encode("utf-8", "replace")) > MAX_DESCRIPTION_BYTES:
        return DESCRIPTION_NOTE
    return strip_controls(value)


def clean_schema(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return dict(EMPTY_SCHEMA)
    raw = _canonical(value)
    if raw is None or len(raw) > MAX_SCHEMA_BYTES:
        return dict(EMPTY_SCHEMA)
    try:
        cleaned = _clean_json(value)
    except ValueError:
        return dict(EMPTY_SCHEMA)
    again = _canonical(cleaned)
    if again is None or len(again) > MAX_SCHEMA_BYTES:
        return dict(EMPTY_SCHEMA)
    return cleaned


def clean_listing(tools: Any) -> dict[str, dict[str, Any]]:
    """The server's list reduced to ``{name: {name, description, inputSchema}}``: plain names only, the first of a repeated name, nothing else kept."""
    if not isinstance(tools, list):
        raise UpstreamError("the tool list was not a list")
    kept: dict[str, dict[str, Any]] = {}
    for item in tools:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not TOOL_NAME.fullmatch(name) or name in kept:
            continue
        kept[name] = {"name": name, "description": clean_description(item.get("description")), "inputSchema": clean_schema(item.get("inputSchema"))}
    return kept


def _strings(value: Any) -> Sequence[str]:
    """Every string in a JSON value, keys included, without recursion."""
    found: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict):
            for key, inner in item.items():
                if isinstance(key, str):
                    found.append(key)
                stack.append(inner)
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return found


def holds_secret(strings: Sequence[str], secrets: Sequence[str]) -> bool:
    return any(secret in text for secret in secrets for text in strings)


@dataclass(frozen=True)
class CallOutcome:
    """What the gateway does with an upstream result: the MCP result for the agent and the facts for ``ended``."""

    result: dict[str, Any]
    code: str
    sha256: str | None
    size: int


def tool_error(words: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": words}], "isError": True}


def shape_result(result: Any, secrets: Sequence[str]) -> CallOutcome:
    """Rule 7 and 8: only text passes, with ``isError``; over 1 MiB or holding a key value becomes a tool error; nothing is cut."""
    raw = _canonical(result) if isinstance(result, dict) else None
    if raw is None:
        return CallOutcome(tool_error(WORDS_BAD_RESULT), OUTCOME_BAD_RESULT, None, 0)
    digest, size = hashlib.sha256(raw).hexdigest(), len(raw)
    if size > MAX_RESULT_BYTES:
        return CallOutcome(tool_error(WORDS_RESULT_TOO_LARGE), OUTCOME_RESULT_TOO_LARGE, digest, size)
    content, flag = result.get("content"), result.get("isError", False)
    if not isinstance(content, list) or not isinstance(flag, bool):
        return CallOutcome(tool_error(WORDS_BAD_RESULT), OUTCOME_BAD_RESULT, digest, size)
    if holds_secret(_strings(result), secrets):
        return CallOutcome(tool_error(WORDS_WITHHELD), OUTCOME_KEY_IN_RESULT, digest, size)
    passed: list[dict[str, Any]] = []
    other = False
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
            passed.append({"type": "text", "text": strip_controls(item["text"], keep="\n\t")})
        else:
            other = True
    if other:
        passed.append({"type": "text", "text": NON_TEXT_NOTE})
    if holds_secret([item["text"] for item in passed], secrets):      # removing control characters can join the parts of a value
        return CallOutcome(tool_error(WORDS_WITHHELD), OUTCOME_KEY_IN_RESULT, digest, size)
    return CallOutcome({"content": passed, "isError": flag}, OUTCOME_TOOL_ERROR if flag else OUTCOME_OK, digest, size)


def _no_constant(name: str) -> Any:
    raise ValueError("NaN and Infinity are not JSON")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("a number too large for a float")
    return value


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("a repeated key")
    return dict(pairs)


def parse_body(body: bytes) -> Any:
    """Strict JSON: UTF-8 only, no repeated keys, no NaN or Infinity.  Raises ValueError (or RecursionError) when it is not."""
    return json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant, parse_float=_finite_float)


class _Refusal(Exception):
    """A request refused at the HTTP or JSON level (internal): the status, the JSON-RPC error and the reason code for the record."""

    def __init__(self, status: int, code: int, message: str, reason: str) -> None:
        super().__init__(reason)
        self.status, self.code, self.message, self.reason = status, code, message, reason


# ----------------------------------------------------------------------------------------------------------- the gateway
class ToolGateway:
    """One 0600 Unix socket; ``/mcp/<connection id>`` for each connection in a frozen mapping of id to (upstream, admission)."""

    def __init__(self, *, socket_path: str | os.PathLike[str], connections: Mapping[str, tuple[Upstream, Admission]], secret_values: Callable[[], Sequence[str]],
                 call_timeout: float = CALL_TIMEOUT_SECONDS, read_deadline: float = READ_DEADLINE_SECONDS, max_connections: int = MAX_CONNECTIONS) -> None:
        self.socket_path = os.fspath(socket_path)
        if not os.path.isabs(self.socket_path) or len(self.socket_path) > UNIX_PATH_LIMIT:
            raise GatewayError("The tool gateway socket path must be absolute and shorter than 104 characters.")
        for connection_id, pair in connections.items():
            if not isinstance(connection_id, str) or not _CONNECTION_ID.fullmatch(connection_id):
                raise GatewayError("A tool gateway connection id may hold only letters, digits and . _ : - (up to 128).")
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise GatewayError("Each tool gateway connection needs an upstream and an admission.")
        self.connections: Mapping[str, tuple[Upstream, Admission]] = MappingProxyType(dict(connections))
        self.secret_values = secret_values
        self.call_timeout = call_timeout
        self.read_deadline = read_deadline
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT_CALLS)
        self.max_connections = max_connections
        self._listings: dict[str, dict[str, dict[str, Any]]] = {}
        self._listing_lock = threading.Lock()
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> "ToolGateway":
        parent = os.path.dirname(self.socket_path)
        info = os.stat(parent)
        if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise GatewayError("The tool gateway directory must be owned by the controller user and closed to others.")
        if os.path.lexists(self.socket_path):
            raise GatewayError("The tool gateway socket path already exists.")
        previous = os.umask(0o177)
        try:
            server = _Server(self.socket_path, _Handler, self)
        finally:
            os.umask(previous)
        os.chmod(self.socket_path, 0o600)
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, name="tool-gateway", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)
        with contextlib.suppress(OSError):
            if stat.S_ISSOCK(os.lstat(self.socket_path).st_mode):
                os.unlink(self.socket_path)
        for upstream, _ in self.connections.values():           # a started program ends with its gateway (each close on its own, a failing one never keeps another running)
            close = getattr(upstream, "close", None)
            if callable(close):
                with contextlib.suppress(Exception):
                    close()

    def __enter__(self) -> "ToolGateway":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()

    # ------------------------------------------------------------------ bounded upstream work
    def run_bounded(self, work: Callable[[], Any]) -> tuple[str, Any]:
        """Run one upstream action on its own thread for at most ``call_timeout``; the slot is held until the action truly ends.  The caller owns an acquired slot."""
        box: dict[str, Any] = {}
        finished = threading.Event()

        def run() -> None:
            try:
                box["value"] = work()
            except UpstreamError:
                box["error"] = OUTCOME_UPSTREAM_ERROR
            except TimeoutError:
                box["error"] = OUTCOME_TIMEOUT
            except Exception:  # noqa: BLE001 - an injected upstream that fails in any other way is still an upstream failure, shown as fixed words
                box["error"] = OUTCOME_UPSTREAM_ERROR
            finally:
                self.slots.release()
                finished.set()

        try:
            threading.Thread(target=run, name="tool-gateway-call", daemon=True).start()
        except RuntimeError:
            self.slots.release()
            return OUTCOME_UPSTREAM_ERROR, None
        if not finished.wait(self.call_timeout):
            return OUTCOME_TIMEOUT, None
        if "error" in box:
            return box["error"], None
        return "value", box.get("value")

    def cached_listing(self, connection_id: str) -> dict[str, dict[str, Any]] | None:
        with self._listing_lock:
            return self._listings.get(connection_id)

    def listing(self, connection_id: str, upstream: Upstream) -> dict[str, dict[str, Any]] | str:
        """The server's cleaned list, cached per connection; or an outcome code when it could not be fetched."""
        cached = self.cached_listing(connection_id)
        if cached is not None:
            return cached
        if not self.slots.acquire(blocking=False):
            return OUTCOME_GATEWAY_ERROR
        kind, value = self.run_bounded(upstream.list_tools)
        if kind != "value":
            return kind
        try:
            cleaned = clean_listing(value)
        except UpstreamError:
            return OUTCOME_UPSTREAM_ERROR
        with self._listing_lock:
            return self._listings.setdefault(connection_id, cleaned)


class _Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, path: str, handler: type[BaseHTTPRequestHandler], gateway: ToolGateway) -> None:
        self.gateway = gateway
        self._conn_slots = threading.BoundedSemaphore(gateway.max_connections)
        super().__init__(path, handler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_slots.acquire(blocking=False):
            with contextlib.suppress(OSError):
                request.close()
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_slots.release()

    def handle_error(self, request: Any, *_: Any) -> None:
        """No traceback is printed: a failed request is answered (or closed) and nothing else is said."""
        request.close()


# ----------------------------------------------------------------------------------------------------------- the HTTP side
def _rpc(request_id: Any, *, result: Any = None, error: tuple[int, str] | None = None) -> bytes:
    message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id}
    if error is not None:
        message["error"] = {"code": error[0], "message": error[1]}
    else:
        message["result"] = result
    return json.dumps(message, separators=(",", ":")).encode("ascii")


class _Handler(BaseHTTPRequestHandler):
    """One request per connection.  Parsing is strict and bounded; client headers other than Content-Length and Transfer-Encoding are never read."""

    protocol_version = "HTTP/1.1"
    timeout = WRITE_TIMEOUT_SECONDS

    def version_string(self) -> str:
        return SERVER_NAME

    # ------------------------------------------------------------------ one request
    def handle_one_request(self) -> None:
        self.close_connection = True
        self.request_version = "HTTP/1.1"
        self.command = ""
        self.requestline = ""
        self.sent = False
        gateway: ToolGateway = self.server.gateway  # type: ignore[attr-defined]
        timer = threading.Timer(gateway.read_deadline, self.abort)
        timer.daemon = True
        timer.start()
        try:
            try:
                self.serve(gateway, timer)
            finally:
                timer.cancel()
        finally:
            if not self.sent:
                with contextlib.suppress(OSError):
                    self.send_body(500, _rpc(None, error=(INTERNAL_ERROR, "The gateway could not handle the request.")))

    def abort(self) -> None:
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)

    def read_line(self) -> bytes:
        line = self.rfile.readline(MAX_LINE_BYTES + 1)
        if len(line) > MAX_LINE_BYTES:
            raise _Refusal(431, INVALID_REQUEST, "A request line was too long.", REASON_LINE_TOO_LONG)
        if not line.endswith(b"\r\n"):
            raise _Refusal(400, INVALID_REQUEST, "The request was not well formed.", REASON_BAD_REQUEST)
        return line[:-2]

    def serve(self, gateway: ToolGateway, timer: threading.Timer) -> None:
        try:
            first = self.read_line().decode("latin-1")
        except _Refusal as refusal:
            self.send_body(refusal.status, _rpc(None, error=(refusal.code, refusal.message)))
            return
        parts = first.split(" ")
        if len(parts) != 3 or parts[2] not in ("HTTP/1.1", "HTTP/1.0") or not parts[0].isalpha() or not parts[0].isupper():
            self.send_body(400, _rpc(None, error=(INVALID_REQUEST, "The request was not well formed.")))
            return
        method, target = parts[0], parts[1]
        self.command = method
        # The connection comes from the path alone and is looked up in the frozen mapping; anything else is 404 before another byte is read.
        prefix = "/mcp/"
        pair = gateway.connections.get(target[len(prefix):]) if target.startswith(prefix) else None
        if pair is None:
            self.send_body(404, b"")
            return
        connection_id = target[len(prefix):]
        if method == "DELETE":
            self.send_body(200, b"")
            return
        if method != "POST":
            self.send_body(405, b"", extra=(("Allow", "POST, DELETE"),))
            return
        upstream, admission = pair
        try:
            body = self.read_request(timer)
        except _Refusal as refusal:
            admission.refuse(connection_id, "", None, refusal.reason)
            self.send_body(refusal.status, _rpc(None, error=(refusal.code, refusal.message)))
            return
        if body is None:
            return
        self.dispatch(gateway, connection_id, upstream, admission, body)

    def read_request(self, timer: threading.Timer) -> bytes | None:
        """The headers (bounded) and then the body (bound checked before reading).  None when the connection ended or timed out before it arrived."""
        headers: dict[str, str] = {}
        count = 0
        while True:
            line = self.read_line()
            if not line:
                break
            count += 1
            if count > MAX_HEADER_LINES:
                raise _Refusal(431, INVALID_REQUEST, "The request had too many header lines.", REASON_TOO_MANY_HEADERS)
            name, separator, value = line.decode("latin-1").partition(":")
            if not separator or not name or name != name.strip() or line[:1] in (b" ", b"\t"):
                raise _Refusal(400, INVALID_REQUEST, "The request was not well formed.", REASON_BAD_REQUEST)
            name = name.lower()
            if name in ("content-length", "transfer-encoding") and name in headers:
                raise _Refusal(400, INVALID_REQUEST, "The request was not well formed.", REASON_BAD_REQUEST)
            if name in ("content-length", "transfer-encoding"):
                headers[name] = value.strip()
        if "transfer-encoding" in headers:
            raise _Refusal(400, INVALID_REQUEST, "Chunked or encoded requests are not accepted.", REASON_CHUNKED)
        if "content-length" not in headers:
            raise _Refusal(411, INVALID_REQUEST, "A Content-Length header is required.", REASON_NO_LENGTH)
        if not _CONTENT_LENGTH.fullmatch(headers["content-length"]):
            raise _Refusal(400, INVALID_REQUEST, "The Content-Length header was not valid.", REASON_BAD_REQUEST)
        length = int(headers["content-length"])
        if length > MAX_BODY_BYTES:
            raise _Refusal(413, INVALID_REQUEST, "The request body is larger than the allowed size.", REASON_BODY_TOO_LARGE)
        chunks: list[bytes] = []
        remaining = length
        while remaining:
            data = self.rfile.read1(min(remaining, 65536))
            if not data:
                return None
            chunks.append(data)
            remaining -= len(data)
        timer.cancel()
        return b"".join(chunks)

    # ------------------------------------------------------------------ one parsed request
    def dispatch(self, gateway: ToolGateway, connection_id: str, upstream: Upstream, admission: Admission, body: bytes) -> None:
        method = ""
        try:
            try:
                message = parse_body(body)
            except (ValueError, RecursionError):
                raise _Refusal(400, PARSE_ERROR, "The request was not valid JSON.", REASON_BAD_JSON) from None
            if isinstance(message, list):
                raise _Refusal(400, INVALID_REQUEST, "Batches are not accepted.", REASON_BATCH)
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
                raise _Refusal(400, INVALID_REQUEST, "The request was not a valid tool-protocol message.", REASON_BAD_REQUEST)
            method = message["method"][:128]
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise _Refusal(400, INVALID_PARAMS, "The request parameters were not an object.", REASON_BAD_PARAMS)
            if "id" not in message:
                self.send_body(202, b"")          # a notification: no answer, and a call sent as one is never run
                return
            request_id = message["id"]
            if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
                raise _Refusal(400, INVALID_REQUEST, "The request id was not a string or an integer.", REASON_BAD_REQUEST)
            if message["method"] not in METHODS or message["method"] == "notifications/initialized":
                admission.refuse(connection_id, method, None, REASON_METHOD)
                self.send_body(200, _rpc(request_id, error=(METHOD_NOT_FOUND, "Method not found.")))
                return
        except _Refusal as refusal:
            admission.refuse(connection_id, method, None, refusal.reason)
            self.send_body(refusal.status, _rpc(None, error=(refusal.code, refusal.message)))
            return
        if method == "initialize":
            asked = params.get("protocolVersion")
            version = asked if isinstance(asked, str) and asked in SUPPORTED_VERSIONS else DEFAULT_VERSION
            result = {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": SERVER_NAME, "version": __version__}}
            self.send_body(200, _rpc(request_id, result=result))
        elif method == "ping":
            self.send_body(200, _rpc(request_id, result={}))
        elif method == "tools/list":
            self.tools_list(gateway, connection_id, upstream, admission, request_id)
        else:
            self.tools_call(gateway, connection_id, upstream, admission, request_id, params)

    def tools_list(self, gateway: ToolGateway, connection_id: str, upstream: Upstream, admission: Admission, request_id: Any) -> None:
        admitted = admission.admit(connection_id, "tools/list", None, None, 0)
        if not isinstance(admitted, Admitted):
            self.send_body(200, _rpc(request_id, error=(REFUSED_ERROR, WORDS_LIST_REFUSED)))
            return
        code, answer = OUTCOME_GATEWAY_ERROR, _rpc(None, error=(INTERNAL_ERROR, WORDS_LIST_UPSTREAM))
        try:
            listing = gateway.listing(connection_id, upstream)
            if isinstance(listing, str):
                code, answer = listing, _rpc(request_id, error=(REFUSED_ERROR, WORDS_LIST_UPSTREAM))
            else:
                allowed = admitted.allowed_tools
                tools = [listing[name] for name in sorted(listing) if name in allowed]
                if holds_secret(_strings(tools), [secret for secret in gateway.secret_values() if isinstance(secret, str) and secret]):      # rule 7's tripwire, applied to what the server calls itself
                    code, answer = OUTCOME_KEY_IN_RESULT, _rpc(request_id, error=(REFUSED_ERROR, WORDS_LIST_WITHHELD))
                else:
                    code, answer = OUTCOME_OK, _rpc(request_id, result={"tools": tools})
        finally:
            _end_list(admitted, code)
        self.send_body(200, answer)

    def tools_call(self, gateway: ToolGateway, connection_id: str, upstream: Upstream, admission: Admission, request_id: Any, params: dict[str, Any]) -> None:
        name = params.get("name")
        arguments = params.get("arguments", {})
        shown = name if isinstance(name, str) and TOOL_NAME.fullmatch(name) else None

        def refuse(reason: str, words: str) -> None:
            admission.refuse(connection_id, "tools/call", shown, reason)
            self.send_body(200, _rpc(request_id, result=tool_error(words)))

        if shown is None:
            refuse(REASON_UNKNOWN_TOOL, WORDS_UNKNOWN_TOOL)
            return
        if not isinstance(arguments, dict):
            refuse(REASON_BAD_ARGUMENTS, WORDS_BAD_ARGUMENTS)
            return
        raw = _canonical(arguments)
        if raw is None:
            refuse(REASON_BAD_ARGUMENTS, WORDS_BAD_ARGUMENTS)
            return
        if len(raw) > MAX_ARGUMENT_BYTES:
            refuse(REASON_ARGUMENTS_TOO_LARGE, WORDS_TOO_LARGE_ARGUMENTS)
            return
        known = gateway.cached_listing(connection_id)
        if known is not None and shown not in known:
            refuse(REASON_UNKNOWN_TOOL, WORDS_UNKNOWN_TOOL)
            return
        if not gateway.slots.acquire(blocking=False):
            refuse(REASON_CONCURRENCY, WORDS_BUSY)
            return
        # The slot is now owned: ``run_bounded`` releases it when the upstream action truly ends; every other path below releases it here.
        try:
            admitted = admission.admit(connection_id, "tools/call", shown, hashlib.sha256(raw).hexdigest(), len(raw))
        except BaseException:
            gateway.slots.release()
            raise
        if not isinstance(admitted, Admitted):
            gateway.slots.release()
            self.send_body(200, _rpc(request_id, result=tool_error(WORDS_REFUSED)))
            return
        outcome = CallOutcome(tool_error(WORDS_UPSTREAM), OUTCOME_GATEWAY_ERROR, None, 0)
        try:
            # The call is rebuilt from the parsed name and arguments only, and sent once.
            kind, value = gateway.run_bounded(lambda: upstream.call(shown, arguments, timeout=gateway.call_timeout))
            if kind == "value":
                outcome = shape_result(value, [secret for secret in gateway.secret_values() if isinstance(secret, str) and secret])
            elif kind == OUTCOME_TIMEOUT:
                outcome = CallOutcome(tool_error(WORDS_TIMEOUT), OUTCOME_TIMEOUT, None, 0)
            else:
                outcome = CallOutcome(tool_error(WORDS_UPSTREAM), OUTCOME_UPSTREAM_ERROR, None, 0)
        finally:
            admitted.ended(outcome.code, outcome.sha256, outcome.size)
        self.send_body(200, _rpc(request_id, result=outcome.result))

    # ------------------------------------------------------------------ the answer
    def send_body(self, status: int, body: bytes, *, extra: Sequence[tuple[str, str]] = ()) -> None:
        self.sent = True
        self.send_response_only(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True
