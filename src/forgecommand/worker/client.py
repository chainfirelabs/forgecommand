"""The worker's connection to the controller: HTTPS with mutual TLS 1.3, bounded and strict (standard library only).

* The controller's certificate is checked against the authority certificate the enrollment code named (never the system's authorities), and its name is checked.
* The only request made without checking the controller's certificate is the first one, ``GET /worker/v1/ca``: the answer is trusted only if its fingerprint equals the one in the
  enrollment code, exactly as a cluster join does.
* Every body and download has a cap; a download is checked against its sha256 while it is written.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from ..errors import ConductorError
from ..worker_protocol import AUTHORITY_PATH
from .download_budget import PAIR_BUDGET_BYTES, PAIRS, SHARE_BYTES, DownloadProgress

MAX_JSON_RESPONSE_BYTES = 1_048_576
CONNECT_SECONDS = 10.0

# FC-PX-11 G1 / ECO-D-105 / ECO-D-114, the worker's half: an input download never reads ahead, and what all the downloads of one (machine, repository) pair hold between "accepted by the controller's
# transport" and "written" is at most PAIR_BUDGET_BYTES (1 MiB) in AGGREGATE (there is no worker-wide cap: other repositories never wait on this one).  A download (a) RESERVES its worst-case hold from its
# pair's budget (download_budget.py) before it opens a connection, and waits on its pair when the budget is spent; (b) fixes the connection's receive buffer BEFORE it connects (so the window scale
# negotiated is small and the kernel does not autotune the buffer to megabytes); (c) reads one DOWNLOAD_READ_BYTES chunk, writes it, then reads the next.  What one connection can hold, in the contract's
# terms (accepted by the controller's transport, not yet written), is: the controller's send buffer (it must set SO_SNDBUF to CONTROLLER_SNDBUF_BYTES on its download sockets, the seam for Lane B: the worker
# cannot see it, and the reservation assumes it) + the receive buffer as the kernel reports it (Linux doubles the value set; it is measured, see ``measured_buffer``) + DOWNLOAD_READ_BYTES (the chunk in
# hand) + one maximal TLS record.  The share is a quarter of the budget, so four downloads of one pair run at once and a fifth waits for one of them.  Several inputs of one job, and several jobs of one
# repository, are different downloads of one pair.
DOWNLOAD_READ_BYTES = 64 * 1024
MAX_TLS_RECORD_BYTES = 16 * 1024 + 256 + 5      # (TLS 1.3: 2^14 of plaintext + up to 256 of expansion + the 5-byte header)
CONTROLLER_SNDBUF_BYTES = 32 * 1024             # (what the controller's download sockets must set; the kernel reports twice that)
_SNDBUF_HOLD = 2 * CONTROLLER_SNDBUF_BYTES      # (the doubled value on Linux; ``download_hold`` measures it)
DOWNLOAD_RCVBUF_BYTES: int | None = (SHARE_BYTES - DOWNLOAD_READ_BYTES - MAX_TLS_RECORD_BYTES - _SNDBUF_HOLD) // 2 // 4096 * 4096       # (52 KiB: the kernel reports twice that, 104 KiB)
_MEASURED: dict[tuple[int, int], int] = {}


def measured_buffer(option: int, requested: int) -> int:
    """The buffer the kernel gives a socket that asks for ``requested`` (it doubles the value and clamps it), read back from a socket set the same way; ``2 * requested`` if that cannot be read."""
    if (option, requested) not in _MEASURED:
        try:
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, option, requested)
                _MEASURED[(option, requested)] = probe.getsockopt(socket.SOL_SOCKET, option)
        except OSError:
            return 2 * requested
    return _MEASURED[(option, requested)]


def measured_receive_buffer(requested: int) -> int:
    return measured_buffer(socket.SO_RCVBUF, requested)


def tls_download_hold(requested_rcvbuf: int | None) -> int:
    """The most one TLS download holds, which it reserves before connecting; with no receive-buffer setting the kernel autotunes (megabytes), so it reserves the whole pair budget."""
    if requested_rcvbuf is None:
        return PAIR_BUDGET_BYTES
    return min(PAIR_BUDGET_BYTES, measured_buffer(socket.SO_SNDBUF, CONTROLLER_SNDBUF_BYTES) + measured_receive_buffer(requested_rcvbuf) + DOWNLOAD_READ_BYTES + MAX_TLS_RECORD_BYTES)


class ControllerUnreachable(ConductorError):
    """The controller could not be reached (not evidence of anything about a job)."""


class AccessRemovedByController(ControllerUnreachable):
    """The controller ended an input download because this machine's access to the project was removed (status 409, error code ``access_removed``, said before the first byte, or on the one request a TLS download cut mid-stream makes again; over SSH also an ABORT carrying exactly
    ``access_removed``).  It is a ``ControllerUnreachable`` so every
    handler that cleans up after a failed fetch still does; the job's records use ``ACCESS_REMOVED_REASON``."""


class InputBusy(ControllerUnreachable):
    """PX-11 X2 (ECO-D-139): the controller answered an input download with the retryable 503 ``busy`` (its error code), before any byte.  ``reason`` is the controller's
    machine-readable busy reason (``same_input``: this input's earlier reader is still reading; ``reader_ceiling``: the controller's reader ceiling is reached), or ``None`` from a
    controller that does not say.  A ``ControllerUnreachable`` with today's words, so every caller that does not ask for it behaves exactly as before."""

    def __init__(self, message: str, reason: str | None = None) -> None:
        super().__init__(message)
        self.reason = reason


def refusal_busy(payload: bytes) -> InputBusy | None:
    """An ``InputBusy`` when a 503 answer's JSON body (already read within ``MAX_JSON_RESPONSE_BYTES``) names the error code ``busy``; otherwise ``None``."""
    try:
        body = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    error = body.get("error") if isinstance(body, dict) else None
    if not (isinstance(error, dict) and error.get("code") == "busy"):
        return None
    reason = error.get("reason")
    return InputBusy("The controller refused to hand over an input (status 503).", reason if isinstance(reason, str) else None)


class _InputCut(ControllerUnreachable):
    """An input download ended after its 200 head and before all its bytes (a closed connection, a failed read, a short body).  Internal: ``download`` asks once more to learn whether the cut was an access
    removal, and otherwise raises it as the plain ``ControllerUnreachable`` it always was."""


ACCESS_REMOVED_REASON = "access to this project was removed for this machine; the job was released without using an attempt"
ACCESS_REMOVED_CODE = "access_removed"


def refusal_is_access_removal(payload: bytes) -> bool:
    """True when a 409 answer's JSON body (already read within ``MAX_JSON_RESPONSE_BYTES``) names the error code ``access_removed``; any other body, or none, is False."""
    try:
        body = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    error = body.get("error") if isinstance(body, dict) else None
    return isinstance(error, dict) and error.get("code") == ACCESS_REMOVED_CODE


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""

    def json(self) -> dict[str, Any]:
        try:
            value = json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ControllerUnreachable("The controller's answer was not valid JSON.") from exc
        return value if isinstance(value, dict) else {}

    def error(self) -> tuple[str, str]:
        found = self.json().get("error") if self.body else None
        if isinstance(found, dict):
            return str(found.get("code") or ""), str(found.get("message") or "")
        return "", ""


class _Connection(http.client.HTTPSConnection):
    """Connect to an address but present (and check) a possibly different server name."""

    def __init__(self, address: str, port: int, *, context: ssl.SSLContext, server_name: str, timeout: float, receive_buffer: int | None = None, receive_buffer_limit: int | None = None) -> None:
        super().__init__(server_name, port, context=context, timeout=timeout)
        self._address, self._server_name = address, server_name
        self._receive_buffer_limit = receive_buffer_limit      # (what the download reserved for the buffer: a connection whose buffer reads back larger is not used)
        self._receive_buffer = receive_buffer          # (None: the kernel's default and autotuning, as every plain request and upload has)
        self.receive_buffer_effective: int | None = None

    def _raw_socket(self) -> socket.socket:
        connect_seconds = min(CONNECT_SECONDS, self.timeout or CONNECT_SECONDS)
        if self._receive_buffer is None:
            return socket.create_connection((self._address, self.port), timeout=connect_seconds)
        failure: OSError | None = None
        for family, kind, proto, _name, target in socket.getaddrinfo(self._address, self.port, type=socket.SOCK_STREAM):
            raw = socket.socket(family, kind, proto)
            try:
                raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self._receive_buffer)      # (before connect: the window scale in the handshake follows it)
                raw.settimeout(connect_seconds)
                raw.connect(target)
                self.receive_buffer_effective = raw.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                if self._receive_buffer_limit is not None and self.receive_buffer_effective > self._receive_buffer_limit:
                    raise OSError("the receive buffer is larger than the one reserved")
                return raw
            except OSError as exc:
                raw.close()
                failure = exc
        raise failure or OSError("no address to connect to")

    def connect(self) -> None:
        raw = self._raw_socket()
        raw.settimeout(self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self._server_name)


class ControllerClient:
    def __init__(self, host: str, port: int, *, authority_path: Path | None = None, certificate_path: Path | None = None, key_path: Path | None = None,
                 server_name: str | None = None, verify: bool = True, timeout: float = 30.0) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self.clock: Callable[[], float] = time.monotonic       # (the download progress rule's clock; injectable for tests)
        self.server_name = server_name or host
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        if verify:
            if authority_path is None:
                raise ConductorError("This worker has no controller authority certificate yet. Enroll it first.")
            context.load_verify_locations(cafile=str(authority_path))
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
        else:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        if certificate_path is not None and key_path is not None:
            context.load_cert_chain(str(certificate_path), str(key_path))
        self._context = context
        self.last_receive_buffer: int | None = None       # (the effective SO_RCVBUF of the latest input download, read back from the socket)

    # ---- plain requests
    def request(self, method: str, path: str, *, json_body: Mapping[str, Any] | None = None, body: bytes | None = None, headers: Mapping[str, str] | None = None,
                timeout: float | None = None, limit: int = MAX_JSON_RESPONSE_BYTES) -> Response:
        data = body if body is not None else (json.dumps(json_body, sort_keys=True).encode("utf-8") if json_body is not None else None)
        sent = {"Accept": "application/json", **(headers or {})}
        if data is not None:
            sent.setdefault("Content-Type", "application/json")
        connection = _Connection(self.host, self.port, context=self._context, server_name=self.server_name, timeout=timeout or self.timeout)
        try:
            connection.request(method, path, body=data, headers=sent)
            answer = connection.getresponse()
            payload = answer.read(limit + 1)
            if len(payload) > limit:
                raise ControllerUnreachable("The controller's answer was larger than this worker reads.")
            return Response(answer.status, {key.lower(): value for key, value in answer.getheaders()}, payload)
        except ssl.SSLCertVerificationError as exc:
            raise ControllerUnreachable("The controller's certificate was not accepted. Check that the address is right and that this worker was enrolled with this controller.") from exc
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
            raise ControllerUnreachable(f"The controller could not be reached ({type(exc).__name__}).") from exc
        finally:
            connection.close()

    def get_json(self, path: str) -> Response:
        return self.request("GET", path)

    def post_json(self, path: str, body: Mapping[str, Any], *, timeout: float | None = None) -> Response:
        return self.request("POST", path, json_body=body, timeout=timeout)

    # ---- artifacts
    def download(self, path: str, target: Path, *, expected_sha256: str, expected_bytes: int, max_bytes: int, pair: object = None, cancel: Callable[[], bool] | None = None) -> None:
        """Fetch an input into ``target`` (a new file), checking its length and sha256 as it arrives; nothing partial is left behind.

        ``pair`` is the budget key: the job's repository id, or the job's own key for its packet (None: the one shared fallback pair).  The download's worst-case hold is reserved from that pair's 1 MiB budget before the connection is opened
        (``DownloadWaitEnded`` if ``cancel`` says to stop while it waits for it)."""
        requested = DOWNLOAD_RCVBUF_BYTES
        with PAIRS.reserve(pair, tls_download_hold(requested), cancel=cancel):
            try:
                self._download(path, target, expected_sha256=expected_sha256, expected_bytes=expected_bytes, max_bytes=max_bytes, receive_buffer=requested)
            except _InputCut as cut:
                # FC-PX-11: a removal of this machine's access cuts a running TLS download as a closed connection, which says nothing.  The input is asked for ONCE more (never again for this cut): a 409
                # access_removed answer names the removal; any other answer, or none, leaves the cut as the unreachable controller it was.  A complete body with a wrong digest is not a cut and is not asked again.
                if self._access_removed(path, receive_buffer=requested):
                    raise AccessRemovedByController(ACCESS_REMOVED_REASON) from cut
                raise ControllerUnreachable(str(cut)) from cut.__cause__

    def _access_removed(self, path: str, *, receive_buffer: int | None) -> bool:
        """One more request for an input whose download was cut: True only when its answer is 409 ``access_removed``.  Only the head (and a refusal's short body) is read; nothing is written."""
        connection = _Connection(self.host, self.port, context=self._context, server_name=self.server_name, timeout=self.timeout, receive_buffer=receive_buffer,
                                  receive_buffer_limit=None if receive_buffer is None else measured_receive_buffer(receive_buffer))
        try:
            connection.request("GET", path, headers={"Accept": "application/octet-stream"})
            answer = connection.getresponse()
            return answer.status == 409 and refusal_is_access_removal(answer.read(MAX_JSON_RESPONSE_BYTES + 1)[:MAX_JSON_RESPONSE_BYTES])
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
            return False
        finally:
            connection.close()

    def _download(self, path: str, target: Path, *, expected_sha256: str, expected_bytes: int, max_bytes: int, receive_buffer: int | None) -> None:
        connection = _Connection(self.host, self.port, context=self._context, server_name=self.server_name, timeout=self.timeout, receive_buffer=receive_buffer,
                                  receive_buffer_limit=None if receive_buffer is None else measured_receive_buffer(receive_buffer))
        digest, received = hashlib.sha256(), 0
        try:
            connection.request("GET", path, headers={"Accept": "application/octet-stream"})
            self.last_receive_buffer = connection.receive_buffer_effective
            answer = connection.getresponse()
            if answer.status != 200:
                if answer.status == 409 and refusal_is_access_removal(answer.read(MAX_JSON_RESPONSE_BYTES + 1)[:MAX_JSON_RESPONSE_BYTES]):
                    raise AccessRemovedByController(ACCESS_REMOVED_REASON)
                busy = refusal_busy(answer.read(MAX_JSON_RESPONSE_BYTES + 1)[:MAX_JSON_RESPONSE_BYTES]) if answer.status == 503 else None
                if busy is not None:
                    raise busy
                raise ControllerUnreachable(f"The controller refused to hand over an input (status {answer.status}).")
            declared = int(answer.getheader("Content-Length") or "-1")
            if declared != expected_bytes or declared > max_bytes:
                raise ControllerUnreachable("An input is not the size the controller granted.")
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(descriptor, "wb", closefd=False) as handle:
                    progress = DownloadProgress(expected_bytes, clock=self.clock)
                    while True:
                        try:
                            chunk = answer.read(DOWNLOAD_READ_BYTES)          # (one chunk, written before the next is read: no read-ahead)
                        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
                            raise _InputCut(f"An input could not be fetched ({type(exc).__name__}).") from exc
                        if not chunk:
                            break
                        received += len(chunk)
                        if received > expected_bytes:
                            raise ControllerUnreachable("An input is longer than the controller granted.")
                        slow = progress.check(received)
                        if slow is not None:            # (FC-PX-11 S3: a drip resets the socket timeout; the rate floor and the total deadline do not reset)
                            raise ControllerUnreachable(f"An input was cut: {slow}.")
                        digest.update(chunk)
                        handle.write(chunk)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                os.close(descriptor)
            if received < expected_bytes:              # (a short body: the stream was cut, whatever the digest of the part that came)
                raise _InputCut("An input was cut short: fewer bytes arrived than the controller granted.")
            if digest.hexdigest() != expected_sha256:    # (a complete body that is wrong: real corruption, never asked again)
                raise ControllerUnreachable("An input does not match the digest the controller granted.")
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
            if not isinstance(exc, ControllerUnreachable):
                exc = ControllerUnreachable(f"An input could not be fetched ({type(exc).__name__}).")
            target.unlink(missing_ok=True)
            raise exc
        except ControllerUnreachable:
            target.unlink(missing_ok=True)
            raise
        finally:
            connection.close()

    def upload(self, path: str, source: Path, *, sha256: str, timeout: float = 900.0) -> Response:
        size = source.stat().st_size
        connection = _Connection(self.host, self.port, context=self._context, server_name=self.server_name, timeout=timeout)
        try:
            connection.putrequest("PUT", path)
            connection.putheader("Content-Length", str(size))
            connection.putheader("X-Content-SHA256", sha256)
            connection.putheader("Content-Type", "application/octet-stream")
            connection.endheaders()
            with open(source, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    connection.send(chunk)
            answer = connection.getresponse()
            payload = answer.read(MAX_JSON_RESPONSE_BYTES)
            return Response(answer.status, {key.lower(): value for key, value in answer.getheaders()}, payload)
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
            raise ControllerUnreachable(f"An upload could not be completed ({type(exc).__name__}).") from exc
        finally:
            connection.close()


def fetch_authority(host: str, port: int, *, server_name: str | None = None) -> dict[str, Any]:
    """The controller's authority certificate, fetched before it can be checked: the caller compares its fingerprint with the one in the enrollment code before trusting it."""
    client = ControllerClient(host, port, verify=False, server_name=server_name)
    answer = client.request("GET", AUTHORITY_PATH)
    if answer.status != 200:
        code, message = answer.error()
        raise ControllerUnreachable(message or f"The controller did not hand over its authority certificate (status {answer.status}).")
    return answer.json()
