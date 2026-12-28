"""The controller's own probe of a registered tool-server connection and the health rows it keeps (FC-20.5b, D-056).

The controller asks an address-reached (``external-http``) connection which tools it lists and keeps the answer as evidence.  It sends exactly three protocol messages over one streamable HTTP
endpoint: ``initialize``, the ``notifications/initialized`` notice and ``tools/list`` (every page, up to a bound).  It never calls a tool, never reads a resource or a prompt, never loads a
connection into an agent.  A started (``managed-stdio``) connection is probed only by a prober built with ``start_programs=True`` (FC-20.4b4b): it is started through the one sandboxed launcher
(``runtime.tool_program``: no network, no files of the controller, a bare environment), asked for ``tools/list`` through the same standard-input/output upstream the gateway uses, and always
stopped again; its failures map onto the same outcomes and plain words as an address, and an entry that names a key is refused before anything starts (keys are not delivered to started
programs yet).  Without that setting a ``managed-stdio`` connection is refused ("not checked: this check does not start tool programs") and nothing is started.  The health rows of a started connection
are kept and found by the digest of its command (``skill_loading.target_digest``), the way an address's are by the digest of the address.

* **The controller is the only network actor, and it checks the cloud policy immediately before each request.**  A target is *local* only when every address its host name resolves to is loopback
  or inside the private ranges the inference policy allows (``inference_policy.ALLOWED_RANGES``); one public address among them, or a name that does not resolve to anything checked, makes it a
  *cloud* target.  A cloud target needs ``https`` and the repository's cloud decision (``CloudAccess.decision``, read fresh before every request, so a lock turned on mid-probe stops the next
  request): a project-scoped connection needs that project to be granted cloud access, a deployment-wide one needs cloud connections on and no air-gapped lock.  Nothing is sent otherwise.  The
  connection is made to the addresses that were checked (no second name lookup), so a changed DNS answer cannot move a checked name to an unchecked address.
* **Some addresses are never contacted.**  If any address a host resolves to (or a literal) is link-local (169.254.0.0/16, fe80::/10: where cloud metadata services live), unspecified, multicast,
  broadcast or reserved, the probe is refused with its own outcome before any connection is made and before any key is read, whatever the cloud settings are (``refused_address``).
* **The key stays inside the controller.**  The stored key an entry names is resolved just before each request, for that host only (the key store refuses a host the key is not bound to before it
  reads the value), and sent as a bearer header over ``https``, or over plain ``http`` to this machine only.  It is never logged, recorded, echoed or put in a result.
* **What the server says is untrusted.**  Bodies and events are size-bounded; at most ``MAX_PAGES`` pages and ``MAX_TOOLS`` tools are read; only tool *names* are kept, and only plain names
  that do not look like a secret (descriptions and schemas are counted, never stored); nothing the server said is shown except as those names and a fixed sentence.
* **A health row is evidence, not authority.**  It is appended to the immutable ``mcp_probe_results`` table; probing never changes a setting.  Only ``mcp accept-tools`` (an ``mcp.change``
  intent) copies the tools of the latest successful probe into the entry's ``declared_tools``.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import ssl
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from . import __version__
from . import address_rules
from . import https_client as http
from .cloud_access import CloudAccess
from .errors import ConductorError
from .inference_policy import ALLOWED_RANGES
from .key_store import KeyUnavailable
from .oidc import DNS_TIMEOUT_SECONDS, _resolve
from .runtime.tool_gateway import UpstreamError
from .runtime.tool_program import (FAIL_ENDED, FAIL_NOT_STARTED, FAIL_TIMEOUT, FAIL_TOO_LONG, StdioUpstream, ToolProgramRefused, command_digest, program_argv)  # noqa: F401 - command_digest is re-exported
from .skill_loading import target_digest
from .skill_store import MAX_CONNECTION_TOOLS, TOOL_NAME, looks_secret

PROTOCOL_VERSION = "2025-03-26"          # the revision of the protocol that has the streamable HTTP transport; the probe asks for exactly this one
MAX_PAGES = 10
MAX_TOOLS = MAX_CONNECTION_TOOLS         # (500)
TOTAL_SECONDS = 30.0
MAX_NAMES_BYTES = 32 * 1024
MAX_SESSION_ID_CHARS = 128
MAX_CURSOR_CHARS = 2048
SHOWN_TOOLS = 100                        # (the most names one result or one screen lists; the rest are counted)
NOT_CHECKED_STDIO = "not checked: the connection has no command to start and no address to reach"
NOT_STARTED_HERE = "not checked: this check does not start tool programs"
SESSION_HEADER = "mcp-session-id"
_SESSION_ID = re.compile(r"^[\x21-\x7e]{1,128}$")      # (visible ASCII, as the protocol asks)

# The outcomes.  Each has fixed plain words; nothing a server said is ever part of them.
OK = "ok"
UNREACHABLE = "unreachable"
CERTIFICATE = "certificate"
AUTH_REFUSED = "auth_refused"
NOT_A_TOOL_SERVER = "not_a_tool_server"
TIMED_OUT = "timed_out"
CLOUD_REFUSED = "cloud_refused"
TOO_LARGE = "too_large"
REDIRECTED = "redirected"
TOO_MANY = "too_many"
KEY_UNUSABLE = "key_unusable"
ADDRESS_REFUSED = "address_refused"
OUTCOMES = (OK, UNREACHABLE, CERTIFICATE, AUTH_REFUSED, NOT_A_TOOL_SERVER, TIMED_OUT, CLOUD_REFUSED, TOO_LARGE, REDIRECTED, TOO_MANY, KEY_UNUSABLE, ADDRESS_REFUSED)
WORDS = {
    UNREACHABLE: "could not reach: the address did not answer (the name did not resolve, or the connection was refused or reset)",
    CERTIFICATE: "could not reach: the server's certificate was not accepted",
    AUTH_REFUSED: "authentication refused: the server answered 401 or 403, so it did not accept the credentials the controller sent (or it needs a stored key that is not named)",
    NOT_A_TOOL_SERVER: "not a tool server: the address answered, but not the way a tool server does",
    TIMED_OUT: "timed out: the server did not finish answering in time",
    TOO_LARGE: "not a tool server: an answer was larger than the controller reads",
    REDIRECTED: "not a tool server: it answered with a redirect, which the controller never follows",
    TOO_MANY: "not a tool server: it lists more tools or pages than the controller reads",
}
LINK_LOCAL_WORDS = "refused: the address is link-local (such as a cloud metadata service), which the controller never contacts. Nothing was sent."
UNUSABLE_ADDRESS_WORDS = "refused: the address is unspecified, multicast, broadcast or reserved, which the controller never contacts. Nothing was sent."
STARTED_KEY_WORDS = "refused: keys for started tool programs are not delivered yet; remove the key or use an address-reached server. Nothing was started."
CHANGED_WORDS = "tool list changed since it was declared"


class NotProbeable(ConductorError):
    """The connection is not one the controller probes (a started server); the words say so plainly."""


class _Stop(Exception):
    """Ends a probe with an outcome and its words (internal)."""

    def __init__(self, outcome: str, words: str) -> None:
        super().__init__(outcome)
        self.outcome = outcome
        self.words = words


@dataclass(frozen=True)
class ProbeResult:
    outcome: str
    words: str
    url_digest: str
    tool_count: int = 0
    tool_names: tuple[str, ...] = ()
    tools_digest: str | None = None
    requests_sent: int = 0
    described: int = 0                   # tools that came with a description (counted; never stored)
    with_schema: int = 0                 # tools that came with an input schema (counted; never stored)
    local: bool | None = None            # whether the target was this machine or the private network (None: it was not worked out)

    @property
    def ok(self) -> bool:
        return self.outcome == OK


def url_digest(url: str) -> str:
    return hashlib.sha256(str(url).encode("utf-8")).hexdigest()


def tools_digest(names: Sequence[str]) -> str:
    """A digest of the plain tool names (sorted, each once): what ``declared_tools`` is compared with."""
    return hashlib.sha256(json.dumps(sorted(set(names)), separators=(",", ":")).encode("utf-8")).hexdigest()


# ===================================================================================================== local or cloud
@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    addresses: tuple[str, ...]
    local: bool
    loopback: bool


def _normalise(address: Any) -> Any:
    return address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None else address


def is_local_address(address: Any) -> bool:
    """Loopback, or inside one of the private ranges the inference policy allows (RFC 1918, link-local, CGNAT, IPv6 unique-local and link-local)."""
    address = _normalise(address)
    return bool(address.is_loopback or any(address in network for network in ALLOWED_RANGES))


# Addresses the probe never contacts, under any setting (FC-20.5b).  This is a deliberate exception to the inference policy's ranges, for this outbound path only: ``ALLOWED_RANGES`` counts
# link-local (169.254.0.0/16, fe80::/10) as private, but that is where cloud metadata services live, so a tool-server probe must not be an oracle for them.  Unspecified, multicast, broadcast and
# reserved addresses are not tool servers either.  Everything else in ``ALLOWED_RANGES`` (10/8, 172.16/12, 192.168/16, 100.64.0.0/10 shared address space, fc00::/7) stays local, as the
# inference policy has it.  IPv4-mapped IPv6 addresses are judged as the IPv4 address they carry.
def refused_address(address: Any) -> str | None:
    """The fixed words for an address the probe never contacts, or ``None``.  The rule is the shared one (``address_rules``): IPv4-mapped, SIIT, NAT64, IPv4-compatible, 6to4 and Teredo forms are
    judged as the IPv4 address they carry (D-076 closes the translated forms for this probe too)."""
    kind = address_rules.refusal_kind(address)
    if kind == address_rules.LINK_LOCAL:
        return LINK_LOCAL_WORDS
    return UNUSABLE_ADDRESS_WORDS if kind == address_rules.UNUSABLE else None


def _system_resolver(host: str, port: int, timeout: float) -> list[str]:
    return [str(info[4][0]) for info in _resolve(host, port, timeout)]


def classify(url: str, *, resolver: Callable[[str, int, float], Sequence[str]] | None = None, timeout: float = DNS_TIMEOUT_SECONDS) -> Target:
    """Where the address leads: every address its host resolves to is looked at, and the target is local only when all of them are loopback or private.  Raises ``_Stop`` for an address that
    does not resolve."""
    parts = urlsplit(url)
    host = str(parts.hostname or "").lower()
    scheme = parts.scheme.lower()
    port = parts.port or (443 if scheme == "https" else 80)
    try:
        literal = ipaddress.ip_address(host)
        found = [str(literal)]
    except ValueError:
        try:
            found = list(dict.fromkeys(str(item) for item in (resolver or _system_resolver)(host, port, timeout)))
        except TimeoutError:
            raise _Stop(TIMED_OUT, WORDS[TIMED_OUT]) from None
        except OSError:
            raise _Stop(UNREACHABLE, WORDS[UNREACHABLE]) from None
    addresses: list[Any] = []
    for text in found:
        try:
            addresses.append(_normalise(ipaddress.ip_address(text)))
        except ValueError:
            raise _Stop(UNREACHABLE, WORDS[UNREACHABLE]) from None
    if not addresses:
        raise _Stop(UNREACHABLE, WORDS[UNREACHABLE])
    for item in addresses:          # (any one such address refuses the whole target, before anything is connected to and before a key is read)
        words = refused_address(item)
        if words is not None:
            raise _Stop(ADDRESS_REFUSED, words)
    return Target(scheme, host, port, tuple(str(item) for item in addresses), all(is_local_address(item) for item in addresses), all(item.is_loopback for item in addresses))


# ===================================================================================================== the probe
def _is_response_to(wanted: int) -> Callable[[bytes], bool]:
    def accept(payload: bytes) -> bool:
        message = json.loads(payload.decode("utf-8"))
        return isinstance(message, dict) and type(message.get("id")) is int and message["id"] == wanted and ("result" in message or "error" in message)
    return accept


class McpProber:
    """Probes one connection entry.  ``keys`` is the key store (or a function that gives it); ``cloud`` the live cloud decision; ``resolver``, ``context`` and ``clock`` are seams for tests."""

    def __init__(self, database: Any, keys: Any, *, cloud: CloudAccess | None = None, resolver: Callable[[str, int, float], Sequence[str]] | None = None,
                 context: Any | None = None, clock: Callable[[], float] = time.monotonic, start_programs: bool = False,
                 program_seconds: float = TOTAL_SECONDS) -> None:
        self.db = database
        self._start_programs = start_programs
        self._program_seconds = program_seconds
        self._keys = keys
        self.cloud = cloud or CloudAccess(database)
        self._resolver = resolver
        self._context = context
        self._clock = clock

    # ---- helpers
    def _store(self) -> Any:
        return self._keys() if callable(self._keys) else self._keys

    def _gate(self, entry: Mapping[str, Any]) -> Any:
        """The cloud decision for this connection, read now."""
        scope = str(entry.get("scope") or "")
        if scope.startswith("project:"):
            return self.cloud.decision(scope[len("project:"):])
        return self.cloud.decision(None, chosen=True)

    def _tls(self) -> Any:
        if self._context is None:
            try:
                self._context = http.tls_context(None)
            except http.HttpsFailure:
                raise _Stop(CERTIFICATE, "could not reach: the certificate store could not be loaded") from None
        return self._context

    # ---- the probe
    def probe(self, entry: Mapping[str, Any]) -> ProbeResult:
        """Probe a connection entry.  Raises ``NotProbeable`` for one that is not reached at an address; every other failure is an outcome."""
        if entry.get("kind") == "managed-stdio" and self._start_programs and entry.get("command"):
            return self._probe_started(entry)
        if entry.get("kind") == "managed-stdio" and entry.get("command"):
            raise NotProbeable(NOT_STARTED_HERE[0].upper() + NOT_STARTED_HERE[1:] + ". Nothing was started.")
        if entry.get("kind") != "external-http" or not entry.get("url"):
            raise NotProbeable(NOT_CHECKED_STDIO[0].upper() + NOT_CHECKED_STDIO[1:] + ". Nothing was sent.")
        run = _Run(self, entry)
        try:
            return run.execute()
        except _Stop as stop:
            return ProbeResult(stop.outcome, stop.words, run.digest, requests_sent=run.sent, local=run.target.local if run.target is not None else None)


    def _probe_started(self, entry: Mapping[str, Any]) -> ProbeResult:
        """Start the program in its sandbox, list its tools, and stop it again whatever happened.  Every failure is an outcome with fixed words (nothing the program said is shown)."""
        command = [str(part) for part in entry.get("command") or []]
        digest = command_digest(command)
        if entry.get("auth_key"):
            return ProbeResult(KEY_UNUSABLE, STARTED_KEY_WORDS, digest)
        try:
            program_argv(command)
        except ToolProgramRefused as refused:
            return ProbeResult(UNREACHABLE, f"could not start: {refused}. Nothing was started. Correct the command, then check again.", digest)
        upstream = StdioUpstream(command, request_timeout=self._program_seconds)
        try:
            tools = upstream.list_tools()
        except UpstreamError as failed:
            outcome, words = _started_failure(failed)
            return ProbeResult(outcome, words, digest, requests_sent=2)
        finally:
            upstream.close()
        return _started_result(tools, digest)


def _started_failure(failed: UpstreamError) -> tuple[str, str]:
    """The probe outcome for an upstream failure, by the failure's ``code`` (never by the program's words).  An unrecognised failure is "not a tool server"."""
    code = failed.code
    if code == FAIL_TIMEOUT:
        return TIMED_OUT, "timed out: the started tool program did not finish answering in time, and it was stopped"
    if code == FAIL_TOO_LONG:
        return TOO_LARGE, "not a tool server: the started program sent a line larger than the controller reads, and it was stopped"
    if code in (FAIL_NOT_STARTED, FAIL_ENDED):
        return UNREACHABLE, "could not talk to it: the started tool program did not run, or ended before it answered. Check the command, then check again."
    return NOT_A_TOOL_SERVER, "not a tool server: the started program ran, but it did not answer the way a tool server does"


def _started_result(tools: Sequence[Any], digest: str) -> ProbeResult:
    if len(tools) > MAX_TOOLS:
        return ProbeResult(TOO_MANY, WORDS[TOO_MANY], digest, requests_sent=3)
    names: list[str] = []
    described = with_schema = 0
    for tool in tools:
        described += 1 if tool.get("description") not in (None, "") else 0
        with_schema += 1 if isinstance(tool.get("inputSchema"), dict) else 0
        name = tool.get("name")
        if isinstance(name, str) and TOOL_NAME.fullmatch(name) and not looks_secret(name) and name not in names:
            names.append(name)
    names.sort()
    if len(json.dumps(names, separators=(",", ":")).encode("utf-8")) > MAX_NAMES_BYTES:
        return ProbeResult(TOO_MANY, WORDS[TOO_MANY], digest, requests_sent=3)
    listed, dropped = len(tools), len(tools) - len(names)
    words = f"the started tool program answered and listed {listed} tool{'s' if listed != 1 else ''}" + (f"; {dropped} name{'s were' if dropped != 1 else ' was'} not kept (not a plain name, or listed twice)" if dropped else "")
    return ProbeResult(OK, words, digest, listed, tuple(names), tools_digest(names), 3, described, with_schema, None)


class _Run:
    """One probe of one entry: the state of its requests."""

    def __init__(self, prober: McpProber, entry: Mapping[str, Any]) -> None:
        self.prober = prober
        self.entry = entry
        self.url = str(entry["url"])
        self.digest = url_digest(self.url)
        self.key = entry.get("auth_key") or None
        self.deadline = prober._clock() + TOTAL_SECONDS
        self.target: Target | None = None
        self.session: str | None = None
        self.sent = 0
        self.next_id = 1

    # ---- one request
    def _remaining(self) -> float:
        left = self.deadline - self.prober._clock()
        if left <= 0:
            raise _Stop(TIMED_OUT, WORDS[TIMED_OUT])
        return left

    def _before_request(self) -> dict[str, str]:
        """Everything that must be true immediately before connecting: the time left, the cloud decision (read now), and the key (resolved now, for this host only).  Returns the headers."""
        target = self.target
        assert target is not None
        self._remaining()
        if not target.local:
            decision = self.prober._gate(self.entry)
            if not decision.allowed:
                after = "Nothing was sent." if self.sent == 0 else "The check stopped there."
                raise _Stop(CLOUD_REFUSED, f"refused by the cloud policy: this address is outside this machine and the private network, so it is a cloud target. {decision.words}. {after}")
            if target.scheme != "https":
                raise _Stop(CLOUD_REFUSED, "refused by the cloud policy: this address is outside this machine and the private network, so it is a cloud target and cloud targets need https. Nothing was sent.")
        headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        if self.session is not None:
            headers["Mcp-Session-Id"] = self.session
        if self.key:
            if target.scheme != "https" and not target.loopback:
                raise _Stop(KEY_UNUSABLE, f"the stored key `{self.key}` was not used: this address is not encrypted and not on this machine, so the key would cross the network unprotected. Use an https address. Nothing was sent.")
            try:
                resolved = self.prober._store().resolve(self.key, host=target.host)
            except KeyUnavailable:
                raise _Stop(KEY_UNUSABLE, f"the stored key `{self.key}` could not be used for this address: it may be bound to another host, or it could not be read. Nothing was sent. "
                                          f"Check it with: forgecommand secrets show {self.key}") from None
            headers["Authorization"] = "Bearer " + resolved.value.reveal()
        return headers

    def _post(self, payload: Mapping[str, Any], *, wanted: int | None) -> http.Response:
        headers = self._before_request()
        assert self.target is not None
        remaining = self._remaining()
        accept = _is_response_to(wanted) if wanted is not None else (lambda _payload: True)
        try:
            self.sent += 1
            response = http.request(self.url, method="POST", headers=headers, body=json.dumps(payload, separators=(",", ":")).encode("utf-8"), allowed_host=self.target.host,
                                    context=self.prober._tls() if self.target.scheme == "https" else _unused_context(), total_seconds=remaining,
                                    pinned=self.target.addresses, plain_http=self.target.scheme == "http", keep_headers=(SESSION_HEADER,), event_until=accept)
        except http.HttpsFailure as exc:
            raise _Stop(*_failure(exc.kind)) from None
        if response.status in (401, 403):
            raise _Stop(AUTH_REFUSED, WORDS[AUTH_REFUSED])
        if response.status >= 400:
            raise _Stop(NOT_A_TOOL_SERVER, f"not a tool server: the address answered with status {int(response.status)}")
        return response

    def _call(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        """A request with an ``id`` and its ``result``: the answer must be one JSON-RPC response with the same id and no error."""
        wanted = self.next_id
        self.next_id += 1
        response = self._post({"jsonrpc": "2.0", "id": wanted, "method": method, "params": dict(params)}, wanted=wanted)
        kind = response.headers.get("content-type", "").split(";")[0].strip().lower()
        if kind not in ("application/json", "text/event-stream") or not response.body:
            raise _Stop(NOT_A_TOOL_SERVER, WORDS[NOT_A_TOOL_SERVER])
        try:
            message = json.loads(response.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise _Stop(NOT_A_TOOL_SERVER, WORDS[NOT_A_TOOL_SERVER]) from None
        if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or type(message.get("id")) is not int or message["id"] != wanted or "error" in message
                or not isinstance(message.get("result"), dict)):
            raise _Stop(NOT_A_TOOL_SERVER, WORDS[NOT_A_TOOL_SERVER])
        if method == "initialize":
            session = response.headers.get(SESSION_HEADER)
            if session is not None:
                if not _SESSION_ID.fullmatch(session):
                    raise _Stop(NOT_A_TOOL_SERVER, WORDS[NOT_A_TOOL_SERVER])
                self.session = session
        return message["result"]

    # ---- the whole probe
    def execute(self) -> ProbeResult:
        self._remaining()
        parts = urlsplit(self.url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise _Stop(NOT_A_TOOL_SERVER, WORDS[NOT_A_TOOL_SERVER])
        self.target = classify(self.url, resolver=self.prober._resolver, timeout=min(DNS_TIMEOUT_SECONDS, max(self._remaining(), 0.05)))
        opened = self._call("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "forgecommand", "version": __version__}})
        capabilities = opened.get("capabilities")
        if not isinstance(opened.get("protocolVersion"), str) or not isinstance(capabilities, dict):
            raise _Stop(NOT_A_TOOL_SERVER, WORDS[NOT_A_TOOL_SERVER])
        if "tools" not in capabilities:
            raise _Stop(NOT_A_TOOL_SERVER, "not a tool server: the server answered, but it does not offer tools")
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"}, wanted=None)
        return self._list_tools()

    def _list_tools(self) -> ProbeResult:
        listed = described = with_schema = 0
        names: list[str] = []
        cursor: str | None = None
        seen: set[str] = set()
        for _page in range(MAX_PAGES):
            result = self._call("tools/list", {} if cursor is None else {"cursor": cursor})
            tools = result.get("tools")
            if not isinstance(tools, list):
                raise _Stop(NOT_A_TOOL_SERVER, WORDS[NOT_A_TOOL_SERVER])
            for tool in tools:
                listed += 1
                if listed > MAX_TOOLS:
                    raise _Stop(TOO_MANY, WORDS[TOO_MANY])
                if not isinstance(tool, dict):
                    continue
                described += 1 if tool.get("description") not in (None, "") else 0
                with_schema += 1 if isinstance(tool.get("inputSchema"), dict) else 0
                name = tool.get("name")
                if isinstance(name, str) and TOOL_NAME.fullmatch(name) and not looks_secret(name) and name not in names:
                    names.append(name)
            following = result.get("nextCursor")
            if following in (None, ""):
                break
            if not isinstance(following, str) or len(following) > MAX_CURSOR_CHARS or any(ord(char) < 32 or ord(char) == 127 for char in following) or following in seen:
                raise _Stop(TOO_MANY if following in seen else NOT_A_TOOL_SERVER, WORDS[TOO_MANY if following in seen else NOT_A_TOOL_SERVER])
            seen.add(following)
            cursor = following
        else:
            raise _Stop(TOO_MANY, WORDS[TOO_MANY])
        names.sort()
        if len(json.dumps(names, separators=(",", ":")).encode("utf-8")) > MAX_NAMES_BYTES:
            raise _Stop(TOO_MANY, WORDS[TOO_MANY])
        dropped = listed - len(names)
        words = f"the tool server answered and listed {listed} tool{'s' if listed != 1 else ''}" + (f"; {dropped} name{'s were' if dropped != 1 else ' was'} not kept (not a plain name, or listed twice)" if dropped else "")
        assert self.target is not None
        return ProbeResult(OK, words, self.digest, listed, tuple(names), tools_digest(names), self.sent, described, with_schema, self.target.local)


def _unused_context() -> ssl.SSLContext:
    """(A plain ``http`` request has no certificate to check; the client still wants a context object, and this one trusts nothing.)"""
    return ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def _failure(kind: str) -> tuple[str, str]:
    if kind == http.CERTIFICATE:
        return CERTIFICATE, WORDS[CERTIFICATE]
    if kind == http.TIMEOUT:
        return TIMED_OUT, WORDS[TIMED_OUT]
    if kind == http.TOO_LARGE:
        return TOO_LARGE, WORDS[TOO_LARGE]
    if kind == http.REDIRECT:
        return REDIRECTED, WORDS[REDIRECTED]
    return UNREACHABLE, WORDS[UNREACHABLE]


# ===================================================================================================== the health rows
def _row(row: Any) -> dict[str, Any]:
    names = json.loads(row["tool_names_json"])
    return {"sequence_id": int(row["sequence_id"]), "connection_id": str(row["connection_id"]), "url_digest": str(row["url_digest"]), "probed_at": str(row["probed_at"]),
            "probed_by": str(row["probed_by"]), "outcome": str(row["outcome"]), "words": str(row["words"]), "tool_count": int(row["tool_count"]), "tool_names": names,
            "tools_digest": row["tools_digest"]}


class ProbeResults:
    """The health rows: appended, never changed or removed.  A new probe is a new row."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))

    def record(self, connection_id: str, result: ProbeResult, *, actor: str) -> dict[str, Any]:
        names = json.dumps(list(result.tool_names), separators=(",", ":"))
        with self.db.transaction() as connection:
            cursor = connection.execute(
                "INSERT INTO mcp_probe_results(connection_id,url_digest,probed_at,probed_by,outcome,words,tool_count,tool_names_json,tools_digest) VALUES(?,?,?,?,?,?,?,?,?)",
                (connection_id, result.url_digest, self._clock().isoformat(timespec="seconds"), (actor or "controller")[:128], result.outcome, result.words[:600],
                 result.tool_count if result.ok else 0, names if result.ok else "[]", result.tools_digest if result.ok else None))
            sequence = cursor.lastrowid
        rows = self.db.query("SELECT * FROM mcp_probe_results WHERE sequence_id=?", (sequence,))
        if not rows:       # (cannot happen: the row was just kept)
            raise ConductorError("The check could not be recorded.")
        return _row(rows[0])

    def latest(self, connection_id: str, digest: str | None = None) -> dict[str, Any] | None:
        """The newest health row of the connection (of the given address, when a digest is named)."""
        sql, args = "SELECT * FROM mcp_probe_results WHERE connection_id=?", [connection_id]
        if digest is not None:
            sql, args = sql + " AND url_digest=?", [*args, digest]
        rows = self.db.query(sql + " ORDER BY sequence_id DESC LIMIT 1", tuple(args))
        return _row(rows[0]) if rows else None

    def latest_ok(self, connection_id: str, digest: str) -> dict[str, Any] | None:
        """The newest successful probe of the connection at this address."""
        rows = self.db.query("SELECT * FROM mcp_probe_results WHERE connection_id=? AND url_digest=? AND outcome='ok' ORDER BY sequence_id DESC LIMIT 1", (connection_id, digest))
        return _row(rows[0]) if rows else None

    def recent(self, connection_id: str, limit: int = 5) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM mcp_probe_results WHERE connection_id=? ORDER BY sequence_id DESC LIMIT ?", (connection_id, max(1, min(int(limit), 50))))
        return [_row(row) for row in rows]


def health_view(entry: Mapping[str, Any], results: ProbeResults | None) -> dict[str, Any]:
    """The health of a connection in plain words and as data, from the stored entry and the newest probe of its current address (reading only; nothing is contacted)."""
    base: dict[str, Any] = {"state": "not_checked", "words": "", "checked_at": None, "outcome": None, "tool_count": None, "tools": [], "tools_shown": 0, "tools_digest": None,
                            "declared_count": len(entry.get("declared_tools") or []), "changed_since_declared": False, "probed_by": None}
    started = entry.get("kind") == "managed-stdio"
    if (started and not entry.get("command")) or (not started and entry.get("kind") != "external-http"):
        return {**base, "state": "not_checked", "words": NOT_CHECKED_STDIO}
    try:
        latest = results.latest(str(entry["id"]), target_digest(entry)) if results is not None else None
        other = results.latest(str(entry["id"])) if results is not None and latest is None else None
    except Exception:       # noqa: BLE001 - a file that cannot be read has no health to show
        return {**base, "state": "unreadable", "words": "the earlier checks could not be read"}
    if latest is None:
        if other is not None:
            return {**base, "words": "not checked with this command yet: the last check was of an earlier command" if started
                    else "not checked at this address yet: the last check was of an earlier address"}
        return {**base, "words": "not checked yet"}
    out = {**base, "checked_at": latest["probed_at"], "outcome": latest["outcome"], "probed_by": latest["probed_by"]}
    if latest["outcome"] != OK:
        return {**out, "state": "failed", "words": latest["words"]}
    names = list(latest["tool_names"])
    declared = list(entry.get("declared_tools") or [])
    out.update(tool_count=latest["tool_count"], tools=names[:SHOWN_TOOLS], tools_shown=min(len(names), SHOWN_TOOLS), tools_digest=latest["tools_digest"])
    count = latest["tool_count"]
    if declared and tools_digest(declared) != latest["tools_digest"]:
        return {**out, "state": "changed", "changed_since_declared": True,
                "words": f"{CHANGED_WORDS}: it now lists {count} tool{'s' if count != 1 else ''} and {len(declared)} {'was' if len(declared) == 1 else 'were'} declared"}
    if declared:
        return {**out, "state": "ok", "words": f"reachable: it lists {count} tool{'s' if count != 1 else ''}, as declared"}
    return {**out, "state": "ok", "words": f"reachable: it lists {count} tool{'s' if count != 1 else ''}; none are declared yet"}
