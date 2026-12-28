"""A deliberately small Kubernetes API client (standard library only): HTTPS, bounded answers, a streaming reader for watches (Stage 18b, D-021, D-037, D-045).

It was lifted out of ``check_jobs`` so one client serves both the check Jobs and the Kubernetes pods that run agents.  What it does and does not do:

* **Where it connects.**  *In-cluster*: the pod's own service-account files (the token, the authority certificate and the namespace, each read fresh for every request).
  *Outside*: a server address, an authority certificate and a token that is read fresh from a provider (a stored key bound to the API's host).  Never a kubeconfig file.
* **Bounded.**  An answer is read up to 4 MiB; a watch line up to 1 MiB; a watch has a total deadline as well as an idle time-out.
* **Plain answers.**  A 401 or a 403 raises a plain error.  Callers that need to look at another status (a 409, a 410, a quota refusal, a refused dry run) ask for it by name and read
  the status object themselves.
* **No cluster credentials leave this module's callers' hands** except as the bearer token of a request to the API they were configured for; the token is never logged or put in
  an error text.

``check_jobs.KubernetesApi`` keeps its old shape and words on top of this class.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Any, Callable, Container, Iterator, Mapping
from urllib.parse import quote, urlsplit

from .errors import ConductorError

SERVICE_ACCOUNT_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
RESPONSE_LIMIT_BYTES = 4 * 1024 * 1024
WATCH_LINE_LIMIT_BYTES = 1024 * 1024
NAME_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$")
_HEADER_VALUE = re.compile(r"^[\x21-\x7e]{1,16384}$")

class _Watchdog:
    """Ends a connection when ``seconds`` have passed in all.  A socket time-out is per read, so a server that sends one byte at a time would keep a read going for ever; this does not let it."""

    def __init__(self, connection: http.client.HTTPSConnection, seconds: float) -> None:
        self.expired = threading.Event()
        self._connection = connection
        self._timer = threading.Timer(max(0.05, seconds), self._expire)
        self._timer.daemon = True

    def _expire(self) -> None:
        self.expired.set()
        sock = getattr(self._connection, "sock", None)
        try:
            if sock is not None:
                sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def __enter__(self) -> "_Watchdog":
        self._timer.start()
        return self

    def __exit__(self, *_unused: object) -> None:
        self._timer.cancel()


Transport = Callable[[str, str, Mapping[str, str], "bytes | None"], "tuple[int, bytes]"]


class KubeError(ConductorError):
    """The Kubernetes API cannot give a trustworthy answer.  ``status`` is the HTTP status when there was one."""

    def __init__(self, message: str, *, status: int | None = None, reason: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.reason = reason


class KubernetesApi:
    """HTTPS client for one Kubernetes API server.  Subclasses may change the error class and the words of the common refusals."""

    error_class: type[KubeError] = KubeError
    #: ``{method}`` and ``{path}`` are filled in.
    words_unauthorized = "the Kubernetes API did not accept the controller's token (401); a new token is needed"
    words_forbidden = ("the Kubernetes API refused {method} {path} (403): the account the controller uses lacks the permission for it. Print the permissions it needs with "
                       "`forgecommand cluster rbac --print`, have the cluster's operator apply them, then check again")
    words_ca_missing = "the Kubernetes API certificate authority is missing, so the API cannot be authenticated; nothing was sent"
    words_ca_unreadable = "the Kubernetes API certificate authority cannot be read as certificates, so the API cannot be authenticated; nothing was sent"
    words_unreachable = "the Kubernetes API at {host}:{port} could not be reached ({kind}). Check the address, the certificate authority and the cluster's network, then try again"
    words_too_large = "the Kubernetes API answer was larger than the limit and was refused"
    words_log_forbidden = "the Kubernetes API refused to read a pod's log (403): the account lacks pods/log get"
    words_log_failed = "a pod's log could not be read (status {status})"

    def __init__(
        self, *, host: str, port: int, token: Callable[[], str], ca_file: Callable[[], str | None] | None = None, ca_pem: Callable[[], str | None] | None = None,
        namespace: Callable[[], str] | None = None, timeout: float = 20.0, transport: Transport | None = None,
    ) -> None:
        self.host, self.port, self.timeout = host, int(port), timeout
        self._token, self._ca_file, self._ca_pem, self._namespace = token, ca_file, ca_pem, namespace
        self._transport = transport or self._https

    # ------------------------------------------------------------------------------------------------ construction helpers
    @classmethod
    def in_cluster(cls, *, service_account_dir: Path = SERVICE_ACCOUNT_DIR, host: str | None = None, port: int | None = None, timeout: float = 20.0,
                   transport: Transport | None = None) -> "KubernetesApi":
        directory = Path(service_account_dir)

        def read(name: str, limit: int) -> str:
            try:
                with (directory / name).open("rb") as handle:
                    data = handle.read(limit + 1)
            except OSError as exc:
                raise cls.error_class(f"the Kubernetes service-account file {name} is not available ({type(exc).__name__})") from None
            if not data or len(data) > limit:
                raise cls.error_class(f"the Kubernetes service-account file {name} is empty or unexpectedly large")
            return data.decode("utf-8", "replace").strip()

        return cls(host=host or os.environ.get("KUBERNETES_SERVICE_HOST") or "kubernetes.default.svc", port=port or int(os.environ.get("KUBERNETES_SERVICE_PORT") or 443),
                   token=lambda: read("token", 16384), ca_file=lambda: str(directory / "ca.crt") if (directory / "ca.crt").is_file() else None,
                   namespace=lambda: read("namespace", 253), timeout=timeout, transport=transport)

    @classmethod
    def outside(cls, server: str, *, ca_pem: str, token: Callable[[], str], namespace: str, timeout: float = 20.0, transport: Transport | None = None) -> "KubernetesApi":
        """A client for an API server the controller reaches from outside the cluster: its address, its authority certificate and a token provider."""
        host, port = parse_server(server)
        return cls(host=host, port=port, token=token, ca_pem=lambda: ca_pem, namespace=lambda: namespace, timeout=timeout, transport=transport)

    # ------------------------------------------------------------------------------------------------ identity
    def _fail(self, message: str, *, status: int | None = None, reason: str | None = None) -> KubeError:
        return self.error_class(message, status=status, reason=reason) if issubclass(self.error_class, KubeError) else self.error_class(message)

    @property
    def namespace(self) -> str:
        if self._namespace is None:
            raise self._fail("no namespace is configured for this Kubernetes client")
        value = self._namespace()
        if not NAME_PATTERN.fullmatch(value):
            raise self._fail("the namespace is not a valid namespace name")
        return value

    def bearer(self) -> str:
        value = self._token()
        if not isinstance(value, str) or _HEADER_VALUE.fullmatch(value) is None:
            raise self._fail("the Kubernetes token is empty or is not plain text, so nothing was sent")
        return value

    # ------------------------------------------------------------------------------------------------ transport
    def _context(self) -> ssl.SSLContext:
        pem = self._ca_pem() if self._ca_pem is not None else None
        path = self._ca_file() if self._ca_file is not None else None
        if pem is None and path is None:
            raise self._fail(self.words_ca_missing)
        try:
            context = ssl.create_default_context(cafile=path, cadata=pem)
        except (OSError, ssl.SSLError, ValueError):
            raise self._fail(self.words_ca_unreadable) from None
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def _connection(self, timeout: float) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self._context())

    def _https(self, method: str, path: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
        connection = self._connection(self.timeout)
        try:
            with _Watchdog(connection, self.timeout * 3):
                connection.request(method, path, body=body, headers=dict(headers))
                response = connection.getresponse()
                data = response.read(RESPONSE_LIMIT_BYTES + 1)
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise self._fail(self.words_unreachable.format(host=self.host, port=self.port, kind=type(exc).__name__)) from None
        finally:
            connection.close()
        if len(data) > RESPONSE_LIMIT_BYTES:
            raise self._fail(self.words_too_large)
        return response.status, data

    def _headers(self, accept: str = "application/json") -> dict[str, str]:
        return {"Authorization": "Bearer " + self.bearer(), "Accept": accept}

    # ------------------------------------------------------------------------------------------------ requests
    def request(self, method: str, path: str, body: Mapping[str, Any] | None = None, *, expect: Container[int] = ()) -> tuple[int, Any]:
        """One bounded request.  2xx and 404 are returned; 401 and 403 raise plain errors unless 403 is in ``expect``; any other status raises unless it is in ``expect``."""
        headers = self._headers()
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        status, data = self._transport(method, path, headers, payload)
        short = path.split("?")[0]
        if status == 401:
            raise self._fail(self.words_unauthorized, status=401)
        if status == 403 and 403 not in expect:
            raise self._fail(self.words_forbidden.format(method=method, path=short), status=403)
        if not 200 <= status < 300 and status != 404 and status not in expect:
            raise self._fail(f"the Kubernetes API answered {method} {short} with an unexpected status {status}", status=status)
        if not data:
            return status, None
        try:
            return status, json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, data.decode("utf-8", "replace")

    def request_text(self, path: str) -> str:
        status, data = self._transport("GET", path, self._headers("*/*"), None)
        if status == 403:
            raise self._fail(self.words_log_forbidden, status=403)
        if status != 200:
            raise self._fail(self.words_log_failed.format(status=status), status=status)
        return data.decode("utf-8", "replace")

    def probe_targets(self) -> "list[tuple[str, int]]":
        """Addresses the controller itself reaches, which a pod without network access must not be able to reach."""
        try:
            infos = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
        except OSError:
            return []
        found: list[tuple[str, int]] = []
        for info in infos:
            target = (str(info[4][0]), self.port)
            if target not in found:
                found.append(target)
        return found[:4]

    # ------------------------------------------------------------------------------------------------ watches
    def stream(self, path: str, *, total_seconds: float, idle_seconds: float = 30.0, max_line_bytes: int = WATCH_LINE_LIMIT_BYTES,
               clock: Callable[[], float] = time.monotonic) -> Iterator[dict[str, Any]]:
        """Read a watch: one JSON object per line, each line bounded, the whole stream bounded in time.  Ends when the server ends it, when ``total_seconds`` have passed, or when
        nothing arrives for ``idle_seconds``.  A non-200 answer raises (a 410 raises a ``KubeError`` whose ``status`` is 410, so the caller relists)."""
        deadline = clock() + total_seconds
        connection = self._connection(max(1.0, min(idle_seconds, total_seconds)))
        watchdog = _Watchdog(connection, total_seconds + 2.0)
        try:
            with watchdog:
                connection.request("GET", path, headers=self._headers())
                response = connection.getresponse()
                if response.status == 401:
                    raise self._fail(self.words_unauthorized, status=401)
                if response.status == 403:
                    raise self._fail(self.words_forbidden.format(method="GET", path=path.split("?")[0]), status=403)
                if response.status != 200:
                    raise self._fail(f"the Kubernetes API answered a watch with status {response.status}", status=response.status)
                while clock() < deadline:
                    try:
                        line = response.readline(max_line_bytes + 1)
                    except (socket.timeout, TimeoutError):
                        return              # quiet for the idle time: the caller starts the watch again from where it was
                    if not line or watchdog.expired.is_set():
                        return              # (the end of the stream, or the total time is up and what arrived since is a cut-off fragment)
                    if len(line) > max_line_bytes:
                        raise self._fail("a Kubernetes watch line was larger than the limit and the watch was stopped", reason="line-too-large")
                    text = line.strip()
                    if not text:
                        continue
                    try:
                        value = json.loads(text)
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        raise self._fail("a Kubernetes watch line was not JSON and the watch was stopped", reason="malformed") from None
                    if isinstance(value, dict):
                        yield value
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            if watchdog.expired.is_set():
                return                      # the total time is up (a server that drips bytes is not let to run past it): the watch ends as it does at its deadline
            raise self._fail(self.words_unreachable.format(host=self.host, port=self.port, kind=type(exc).__name__)) from None
        finally:
            connection.close()


def parse_server(server: str) -> tuple[str, int]:
    """``https://host[:port]`` -> (host, port).  Only https; no credentials, path, query or fragment in the address."""
    parts = urlsplit(server.strip())
    try:
        port = parts.port
    except ValueError:
        port = None
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise KubeError("the cluster's address must look like https://cluster.example.test:6443 (https only, no login, path or query)")
    return parts.hostname, int(port or 443)


def label_selector(**labels: str) -> str:
    return quote(",".join(f"{key}={value}" for key, value in labels.items()), safe="")


def status_message(answer: Any) -> str:
    """The plain message of a Kubernetes Status object (or of any answer), bounded."""
    if isinstance(answer, Mapping):
        message = answer.get("message") or answer.get("reason") or ""
        return " ".join(str(message).split())[:300]
    return " ".join(str(answer or "").split())[:300]
