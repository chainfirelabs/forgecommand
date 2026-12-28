"""The one strict HTTPS client for the places the controller sends a stored key (Stage 17b.2, D-027, D-040): hosted APIs and key stores.

It follows the identity-provider client (``oidc.fetch``) and is as strict:

* TLS with certificate checking and host-name checking always on; the system's certificate authorities, or only a private certificate authority file the caller has already checked;
* the request goes to exactly one host name, chosen by the caller (the connection's host or the key store's address): an address on any other host is refused before anything is sent;
* no proxy, and no redirect is ever followed (a redirect would carry the key to a host nobody allowed): a redirect is an error;
* a 10 second limit to connect and a total limit for the whole request, from the name lookup to the last byte, enforced by a watchdog that shuts the connection (a per-read timeout
  does not bound a slow trickle);
* the answer is read up to 1 MiB; a larger one is an error, and the body of an error status is never read or kept.

Three options exist for the controller's own probe of a tool server (FC-20.5b) and change nothing for a caller that does not pass them: ``pinned`` (connect to these already checked addresses and
never look the name up again), ``plain_http`` (an ``http`` address is accepted; the caller has decided it is a target that may be reached without TLS), ``keep_headers`` (also keep these answer
headers) and ``event_until`` (read a ``text/event-stream`` answer event by event, bounded, and stop at the first event the caller accepts).

Nothing here logs a request or an answer, and no failure message contains a header, a body or a value: ``HttpsFailure`` carries a fixed kind and fixed words, so what the provider said
(which may repeat what was sent) can never reach a log, an audit row, a screen or a test's output.
"""
from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import ssl
import stat
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import __version__
from .oidc import DNS_TIMEOUT_SECONDS, SYSTEM_CA_PREFIXES, _Deadline, _resolve

CONNECT_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 1024 * 1024
MAX_CA_BYTES = 1024 * 1024
MAX_EVENT_BYTES = 64 * 1024         # one event of a ``text/event-stream`` answer (see ``event_until``)
MAX_KEPT_HEADER_CHARS = 1024

# The kinds of failure; each has fixed words and nothing else.
CERTIFICATE = "certificate"       # the server's certificate was not accepted
UNREACHABLE = "unreachable"       # the name did not resolve, the connection was refused or reset
TIMEOUT = "timeout"               # a limit ran out
REDIRECT = "redirect"             # the server answered with a redirect, which is never followed
TOO_LARGE = "too_large"           # the answer was larger than the controller reads
ADDRESS = "address"               # the address is not one the controller sends a key to
_WORDS = {
    CERTIFICATE: "the server's certificate was not accepted",
    UNREACHABLE: "the server could not be reached",
    TIMEOUT: "the server did not answer in time",
    REDIRECT: "the server answered with a redirect, which is never followed",
    TOO_LARGE: "the server's answer was larger than the controller reads",
    ADDRESS: "the address is not one the controller sends a key to",
}


class HttpsFailure(Exception):
    """A request that did not complete.  ``kind`` is one of the constants above; ``words`` is fixed text (never a header, a body or a value)."""

    def __init__(self, kind: str) -> None:
        super().__init__(_WORDS[kind])
        self.kind = kind
        self.words = _WORDS[kind]


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)      # lower-case names; only a few are kept (see ``_KEPT_HEADERS``)
    body: bytes = b""

    def __repr__(self) -> str:      # (a response is never printed with its body)
        return f"Response(status={self.status})"


_KEPT_HEADERS = ("retry-after", "content-type")


def checked_url(value: Any, *, allow_query: bool = False, plain_http: bool = False) -> urllib.parse.SplitResult:
    """An address the controller may send a key to: ``https`` (``http`` too, only when the caller says ``plain_http``), a host name (not an address literal), no user name, no fragment, and no query
    unless allowed.  Raises ``HttpsFailure``."""
    if not isinstance(value, str) or not value or len(value) > 500 or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise HttpsFailure(ADDRESS)
    try:
        parts = urllib.parse.urlsplit(value)
        parts.port
    except ValueError:
        raise HttpsFailure(ADDRESS) from None
    if parts.scheme not in (("https", "http") if plain_http else ("https",)) or not parts.hostname or parts.username is not None or parts.password is not None or parts.fragment or (parts.query and not allow_query):
        raise HttpsFailure(ADDRESS)
    return parts


def host_of(url: str) -> str:
    """The lower-case host name of an address (``HttpsFailure`` for one that is not allowed)."""
    return str(checked_url(url, allow_query=True).hostname).lower()


def tls_context(ca_file: str | None, *, cadata: str | None = None) -> ssl.SSLContext:
    """Certificates verified and the host name checked; with the text of a (checked) private certificate authority file (``cadata``), that authority alone is trusted.  With no file, the
    process's own trust decides: the system's certificate authorities, or the files ``SSL_CERT_FILE`` and ``SSL_CERT_DIR`` name in the service's environment."""
    try:
        context = ssl.create_default_context(cadata=cadata) if cadata else ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    except (OSError, ssl.SSLError):
        raise HttpsFailure(CERTIFICATE) from None
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def read_ca_file(path: str, directory: Path | None) -> str:
    """The text of a certificate authority file the controller may trust: a regular file (not a link) owned by root or the controller's user that nobody else can write, directly inside the
    controller's private directory for keys (which must itself be private) or under a system certificate directory.  The checks are made on the file that is opened and the text is read from
    that same open file, so the file cannot be swapped between the check and the use.  Raises ``ValueError`` with plain words (the caller wraps them)."""
    inside = directory is not None and os.path.dirname(os.path.normpath(path)) == str(directory) and os.path.normpath(path) == path
    system = path.startswith(SYSTEM_CA_PREFIXES) and ".." not in path.split("/")
    if not (inside or system):
        raise ValueError(f"the certificate authority file {path} must be directly inside {directory} or under a system certificate directory ({', '.join(SYSTEM_CA_PREFIXES)})")
    if inside:
        try:
            folder = os.lstat(str(directory))
        except OSError:
            raise ValueError(f"the folder {directory} for certificate authority files does not exist (the workstation creates it with `forgecommand secrets store set --ca-file`)") from None
        if not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid() or folder.st_mode & 0o077:
            raise ValueError(f"the folder {directory} must be a private folder owned by the controller's user (mode 0700), because a file in it decides what the controller trusts")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise ValueError(f"the certificate authority file {path} cannot be opened ({exc.strerror or type(exc).__name__})") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_uid not in {0, os.geteuid()} or info.st_size > MAX_CA_BYTES:
            raise ValueError(f"the certificate authority file {path} must be a regular file of at most 1 MiB owned by root or the controller's user that nobody else can write")
        data = os.read(descriptor, MAX_CA_BYTES + 1)
    finally:
        os.close(descriptor)
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError(f"the certificate authority file {path} is not a PEM text file") from None


def _pinned_infos(addresses: Sequence[str], port: int) -> list[tuple[Any, ...]]:
    """``getaddrinfo``-shaped entries for addresses the caller has already checked."""
    infos: list[tuple[Any, ...]] = []
    for text in addresses:
        address = ipaddress.ip_address(text)
        if address.version == 6:
            infos.append((socket.AF_INET6, socket.SOCK_STREAM, 0, "", (str(address), port, 0, 0)))
        else:
            infos.append((socket.AF_INET, socket.SOCK_STREAM, 0, "", (str(address), port)))
    return infos


def _connect_raw(connection: Any) -> socket.socket:
    """Bounded name lookup (or, for a caller that checked the addresses itself, no lookup at all) and connect; every socket is registered with the request's deadline."""
    deadline = connection._deadline
    pinned = connection._pinned
    addresses = _pinned_infos(pinned, connection.port) if pinned else _resolve(connection.host, connection.port, min(DNS_TIMEOUT_SECONDS, max(deadline.remaining(), 0.01)))
    last: Exception | None = None
    raw: socket.socket | None = None
    for family, kind, proto, _name, address in addresses:
        remaining = deadline.remaining()
        if remaining <= 0:
            raise TimeoutError("the request took too long")
        candidate = socket.socket(family, kind, proto)
        candidate.settimeout(min(connection._connect_seconds, remaining))
        deadline.watch(candidate)
        try:
            candidate.connect(address)
            raw = candidate
            break
        except OSError as exc:
            last = exc
            candidate.close()
    if raw is None:
        raise last or OSError("no address to connect to")
    return raw


class _BoundedConnection(http.client.HTTPSConnection):
    """Bounded name lookup, connect and handshake; every socket is registered with the request's deadline."""
    _deadline: _Deadline
    _connect_seconds = CONNECT_TIMEOUT_SECONDS
    _pinned: Sequence[str] | None = None

    def connect(self) -> None:
        deadline = self._deadline
        raw = _connect_raw(self)
        try:
            wrapped = self._context.wrap_socket(raw, server_hostname=self.host, do_handshake_on_connect=False)
        except BaseException:
            raw.close()
            raise
        deadline.watch(wrapped)
        try:
            wrapped.settimeout(min(self._connect_seconds, max(deadline.remaining(), 0.01)))
            wrapped.do_handshake()
            wrapped.settimeout(self._connect_seconds)
        except BaseException:
            wrapped.close()          # a handshake that failed (an untrusted certificate, a timeout) leaves no socket behind
            raise
        self.sock = wrapped


class _PlainConnection(http.client.HTTPConnection):
    """The same bounds without TLS, only for a caller that said ``plain_http``."""
    _deadline: _Deadline
    _connect_seconds = CONNECT_TIMEOUT_SECONDS
    _pinned: Sequence[str] | None = None

    def connect(self) -> None:
        self.sock = _connect_raw(self)


class _Handler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, deadline: _Deadline, connect_seconds: float, pinned: Sequence[str] | None = None) -> None:
        super().__init__(context=context)
        self._connection = type("Connection", (_BoundedConnection,), {"_deadline": deadline, "_connect_seconds": connect_seconds, "_pinned": pinned})

    def https_open(self, req: Any) -> Any:
        return self.do_open(self._connection, req, context=self._context)


class _PlainHandler(urllib.request.HTTPHandler):
    def __init__(self, deadline: _Deadline, connect_seconds: float, pinned: Sequence[str] | None = None) -> None:
        super().__init__()
        self._connection = type("Connection", (_PlainConnection,), {"_deadline": deadline, "_connect_seconds": connect_seconds, "_pinned": pinned})

    def http_open(self, req: Any) -> Any:
        return self.do_open(self._connection, req)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:   # noqa: D401 - never follow
        return None


def _read_events(response: Any, deadline: _Deadline, max_bytes: int, max_event_bytes: int, accept: Callable[[bytes], bool]) -> bytes | None:
    """Read a ``text/event-stream`` answer event by event and return the data of the first event ``accept`` takes, or ``None`` when the stream ends without one.  One event is at most
    ``max_event_bytes`` and the whole stream at most ``max_bytes`` (a larger one is ``TOO_LARGE``); the deadline bounds the time."""
    total = 0
    data: list[bytes] = []
    size = 0

    def dispatch() -> bytes | None:
        nonlocal size
        if not data:
            return None
        payload = b"\n".join(data)
        data.clear()
        size = 0
        try:
            return payload if accept(payload) else None
        except Exception:        # noqa: BLE001 - what the caller's test makes of untrusted data never ends the read
            return None

    while True:
        if deadline.fired or deadline.remaining() <= 0:
            raise HttpsFailure(TIMEOUT)
        line = response.readline(max_event_bytes + 1)
        if not line:
            if deadline.fired:
                raise HttpsFailure(TIMEOUT)
            return dispatch()
        total += len(line)
        if total > max_bytes or len(line) > max_event_bytes:
            raise HttpsFailure(TOO_LARGE)
        text = line.rstrip(b"\r\n")
        if not text:
            matched = dispatch()
            if matched is not None:
                return matched
            continue
        if text.startswith(b":"):
            continue
        field, _, value = text.partition(b":")
        if field == b"data":
            value = value[1:] if value.startswith(b" ") else value
            size += len(value) + 1
            if size > max_event_bytes:
                raise HttpsFailure(TOO_LARGE)
            data.append(value)


def request(url: str, *, method: str = "GET", headers: Mapping[str, str] | None = None, body: bytes | None = None, allowed_host: str, context: ssl.SSLContext,
            total_seconds: float, connect_seconds: float = CONNECT_TIMEOUT_SECONDS, max_bytes: int = MAX_RESPONSE_BYTES, pinned: Sequence[str] | None = None, plain_http: bool = False,
            keep_headers: Sequence[str] = (), event_until: Callable[[bytes], bool] | None = None, max_event_bytes: int = MAX_EVENT_BYTES, error_body_bytes: int = 0,
            abandon_error_body: Sequence[int] = (), discard_body: bool = False) -> Response:
    """One request to ``allowed_host`` and nowhere else.  Returns the status and, for a success, the body.  Raises ``HttpsFailure``; a status of 400 or more is a normal return (the
    caller maps it to fixed words), and its body is never read.

    The options are for the controller's own probe of a tool server and change nothing when left out: ``pinned`` is a list of address literals the caller has checked, connected to without a
    name lookup (the host name still decides the certificate and the ``Host`` header); ``plain_http`` accepts an ``http`` address; ``keep_headers`` names more answer headers to keep (lower-case
    names, each value at most 1,024 characters); ``event_until`` reads an answer whose type is ``text/event-stream`` event by event and returns the data of the first event it accepts as the body
    (at most ``max_event_bytes`` for an event and ``max_bytes`` in all; a stream that ends without one has an empty body); ``error_body_bytes`` (FC-27.1), when above zero, keeps the first that many
    bytes of the body of a status of 400 or more (the rest is never read), for a caller that maps a refusal's own reason to fixed words; left at zero a refusal's body is never read.
    ``abandon_error_body`` (FC-27.3) lists statuses whose body is only a hint: when the status is one of them and its body cannot be read in time (the deadline fires, a read times out or the
    connection fails) the status is returned with an empty body (anything partly read is discarded) instead of ``TIMEOUT``; the call is still bounded by ``total_seconds``.  Other statuses keep today's behaviour.
    ``discard_body`` (FC-28) is for a caller that sends a notice and only needs the status: the body of a success is not read at all (the connection is closed), so a large or slow answer can neither
    fail the call nor hold it; the status is returned with an empty body."""
    parts = checked_url(url, allow_query=True, plain_http=plain_http)
    if str(parts.hostname).lower() != allowed_host.lower():
        raise HttpsFailure(ADDRESS)
    if body is not None and len(body) > MAX_REQUEST_BYTES:
        raise HttpsFailure(TOO_LARGE)
    wanted = {"Accept": "application/json", "User-Agent": f"ForgeCommand/{__version__}", **dict(headers or {})}
    if body is not None:
        wanted.setdefault("Content-Type", "application/json")
    prepared = urllib.request.Request(url, data=body, method=method, headers=wanted)
    deadline = _Deadline(max(total_seconds, 0.05))
    checked_pinned: list[str] | None = None
    if pinned:
        try:
            checked_pinned = [str(ipaddress.ip_address(item)) for item in pinned]
        except ValueError:
            deadline.cancel()
            raise HttpsFailure(ADDRESS) from None
    handlers: list[Any] = [urllib.request.ProxyHandler({}), _Handler(context, deadline, connect_seconds, checked_pinned), _NoRedirect()]
    if plain_http:
        handlers.insert(2, _PlainHandler(deadline, connect_seconds, checked_pinned))
    opener = urllib.request.build_opener(*handlers)
    try:
        try:
            try:
                response = opener.open(prepared, timeout=connect_seconds)
                status = int(response.status)
            except urllib.error.HTTPError as exc:
                response, status = exc, int(exc.code)
                if 300 <= status < 400:
                    exc.close()
                    raise HttpsFailure(REDIRECT) from None
            kept = {name: str(response.headers.get(name)) for name in _KEPT_HEADERS if response.headers.get(name) is not None}
            for name in keep_headers:
                value = response.headers.get(name)
                if value is not None and len(str(value)) <= MAX_KEPT_HEADER_CHARS:
                    kept[name.lower()] = str(value)
            chunks: list[bytes] = []
            abandoned = False          # (an error body given up on; the status stands, see ``abandon_error_body``)
            try:
                if status < 400 and event_until is not None and kept.get("content-type", "").lower().startswith("text/event-stream"):
                    matched = _read_events(response, deadline, max_bytes, max_event_bytes, event_until)
                    chunks = [matched] if matched is not None else []
                elif status >= 400 and error_body_bytes > 0:
                    if status in abandon_error_body:
                        try:
                            piece = response.read(min(int(error_body_bytes), max_bytes))
                            chunks = [] if deadline.fired else [piece]
                        except (OSError, http.client.HTTPException, ValueError, TimeoutError):
                            chunks, abandoned = [], True
                        abandoned = abandoned or deadline.fired
                    else:
                        chunks = [response.read(min(int(error_body_bytes), max_bytes))]
                elif status < 400 and discard_body:
                    chunks = []
                elif status < 400:
                    total = 0
                    while True:
                        if deadline.fired or deadline.remaining() <= 0:
                            raise HttpsFailure(TIMEOUT)
                        piece = response.read(min(65536, max_bytes + 1 - total))
                        if not piece:
                            break
                        total += len(piece)
                        if total > max_bytes:
                            raise HttpsFailure(TOO_LARGE)
                        chunks.append(piece)
            finally:
                response.close()
            if deadline.fired and not abandoned:
                raise HttpsFailure(TIMEOUT)
        except HttpsFailure:
            raise
        except ssl.SSLCertVerificationError:
            raise HttpsFailure(CERTIFICATE) from None
        except (urllib.error.URLError, http.client.HTTPException, OSError, ssl.SSLError, ValueError, TimeoutError) as exc:
            reason = getattr(exc, "reason", exc)
            if deadline.fired or deadline.remaining() <= 0 or isinstance(reason, TimeoutError) or isinstance(exc, TimeoutError):
                raise HttpsFailure(TIMEOUT) from None
            if isinstance(reason, ssl.SSLCertVerificationError) or isinstance(reason, ssl.SSLError) and "CERTIFICATE" in str(reason).upper():
                raise HttpsFailure(CERTIFICATE) from None
            raise HttpsFailure(UNREACHABLE) from None
    finally:
        deadline.cancel()
    return Response(status, kept, b"".join(chunks))


def seconds_from(value: str | None, *, cap: int = 3600) -> int | None:
    """A ``Retry-After`` header as whole seconds (a number only, capped), else ``None``; an HTTP date is not interpreted."""
    try:
        seconds = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return seconds if 0 <= seconds <= cap else (cap if seconds > cap else None)

