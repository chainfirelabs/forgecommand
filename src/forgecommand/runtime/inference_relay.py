"""Controller-owned inference bridge for network-isolated OMP workers (FR-09).

An OMP ACP worker runs in a bubblewrap sandbox with its own, empty network namespace, so it cannot reach the
controller's loopback API, the dashboard, or anything else on the host.  It still needs its model, so exactly one
path out exists, in two halves:

* ``InferenceForwarder`` runs on the host (inside the controller-owned ACP supervisor).  It listens on a 0600 Unix
  socket in the runner directory and connects each accepted connection to exactly one configured upstream
  ``127.0.0.1:PORT`` inference endpoint (or one private target declared in inference_network_policy, re-checked on every connect), copying bytes in both directions.  It parses nothing and offers no other
  destination.
* ``run_relay`` runs inside the sandbox, as the first process, before ``exec`` of OMP.  It listens on the same
  loopback address and port the worker's configuration already names (so the configured URL does not change) and
  copies each connection to the bind-mounted Unix socket.

This module deliberately uses only the standard library and no relative imports, because the in-sandbox half is
started as a stand-alone script (``python3 -I -S inference_relay.py``) from a read-only bind mount.
"""
from __future__ import annotations

import argparse
import contextlib
import os
import selectors
import socket
import stat
import sys
import threading
from typing import Callable

MAX_CONNECTIONS = 32
CONNECT_TIMEOUT_SECONDS = 5.0
IDLE_TIMEOUT_SECONDS = 3600.0
BUFFER_BYTES = 65536
UNIX_PATH_LIMIT = 104  # sun_path is 108 bytes on Linux (107 plus the terminator); keep a margin


class BridgeError(Exception):
    """A plain-language refusal to build or start the inference bridge."""


def _copy(source: socket.socket, target: socket.socket) -> None:
    try:
        while True:
            data = source.recv(BUFFER_BYTES)
            if not data:
                break
            target.sendall(data)
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            target.shutdown(socket.SHUT_WR)


def _is_tls(item: socket.socket) -> bool:
    tls = sys.modules.get("ssl")          # a verified-TLS upstream (inference_policy) has imported it; the in-sandbox half never does
    return tls is not None and isinstance(item, tls.SSLSocket)


def _copy_one_thread(left: socket.socket, right: socket.socket) -> None:
    """Copy both ways on this one thread.  A TLS socket must not be read and written at the same moment by two threads (its state is not
    thread-safe), and a half-close would drop its encryption layer, so with TLS the other side's end of input is not forwarded as a
    shutdown: the TLS peer finishes its reply and closes, and the copy ends then."""
    peers = {left: right, right: left}
    waiting = {left: b"", right: b""}      # bytes queued to be written TO that socket
    ended = {left: False, right: False}    # no more input from that socket
    for item in peers:
        item.setblocking(False)
    selector = selectors.DefaultSelector()
    registered: dict[socket.socket, int] = {}
    closed: set[socket.socket] = set()     # sockets whose write side has been shut after the other side ended
    try:
        while not all(ended.values()) or any(waiting.values()):
            for item, other in peers.items():
                wanted = (0 if ended[item] or len(waiting[other]) >= BUFFER_BYTES else selectors.EVENT_READ) | (selectors.EVENT_WRITE if waiting[item] else 0)
                if wanted != registered.get(item, 0):
                    if item in registered and registered[item]:
                        selector.unregister(item)
                    if wanted:
                        selector.register(item, wanted)
                    registered[item] = wanted
            if not any(registered.values()):
                return
            # A TLS socket can hold decrypted bytes in its own buffer while the kernel socket reads as empty, so select() would never
            # wake for them: treat such a socket as readable now, without blocking.
            buffered = [item for item in peers if registered.get(item, 0) & selectors.EVENT_READ and _is_tls(item) and item.pending() > 0]  # type: ignore[attr-defined]
            events = selector.select(0 if buffered else IDLE_TIMEOUT_SECONDS)
            if buffered:
                have = {key.fileobj: (key, mask) for key, mask in events}
                for item in buffered:
                    key, mask = have.get(item, (selector.get_key(item), 0))
                    have[item] = (key, mask | selectors.EVENT_READ)
                events = list(have.values())
            if not events:
                return
            for key, mask in events:
                item, other = key.fileobj, peers[key.fileobj]  # type: ignore[index]
                try:
                    if mask & selectors.EVENT_WRITE and waiting[item]:
                        sent = item.send(waiting[item][:BUFFER_BYTES])  # type: ignore[union-attr]
                        waiting[item] = waiting[item][sent:]
                    if mask & selectors.EVENT_READ and not ended[item]:
                        while len(waiting[other]) < BUFFER_BYTES:
                            data = item.recv(BUFFER_BYTES)  # type: ignore[union-attr]
                            if not data:
                                ended[item] = True
                                break
                            waiting[other] += data
                except (BlockingIOError, InterruptedError):
                    pass
                except OSError as exc:
                    if type(exc).__name__ in ("SSLWantReadError", "SSLWantWriteError"):
                        continue
                    return                               # a reset or a failed TLS read ends the exchange; the caller closes both
            for item, other in peers.items():
                if ended[item] and not waiting[other] and other not in closed and not _is_tls(other):
                    closed.add(other)
                    with contextlib.suppress(OSError):
                        other.shutdown(socket.SHUT_WR)
    finally:
        selector.close()


def _splice(left: socket.socket, right: socket.socket) -> None:
    """Copy bytes both ways until both directions end; both sockets are closed on return."""
    if _is_tls(left) or _is_tls(right):
        try:
            _copy_one_thread(left, right)
        finally:
            for item in (left, right):
                with contextlib.suppress(OSError):
                    item.close()
        return
    for item in (left, right):
        item.settimeout(IDLE_TIMEOUT_SECONDS)
    reverse = threading.Thread(target=_copy, args=(right, left), name="inference-relay-reverse", daemon=True)
    reverse.start()
    try:
        _copy(left, right)
        reverse.join(IDLE_TIMEOUT_SECONDS)
    finally:
        for item in (left, right):
            with contextlib.suppress(OSError):
                item.close()


class _ConnectionPool:
    """Bounded set of live connections so a worker cannot open unbounded relays."""

    def __init__(self, limit: int) -> None:
        self._slots = threading.BoundedSemaphore(limit)
        self._lock = threading.Lock()
        self._live: set[socket.socket] = set()

    def serve(self, accepted: socket.socket, connect: Callable[[], socket.socket]) -> None:
        if not self._slots.acquire(blocking=False):
            accepted.close()
            return
        thread = threading.Thread(target=self._run, args=(accepted, connect), name="inference-relay-connection", daemon=True)
        thread.start()

    def _run(self, accepted: socket.socket, connect: Callable[[], socket.socket]) -> None:
        try:
            upstream = connect()
        except OSError:
            accepted.close()
            self._slots.release()
            return
        with self._lock:
            self._live.update((accepted, upstream))
        try:
            _splice(accepted, upstream)
        finally:
            with self._lock:
                self._live.difference_update((accepted, upstream))
            self._slots.release()

    def close_all(self) -> None:
        with self._lock:
            live = list(self._live)
        for item in live:
            with contextlib.suppress(OSError):
                item.shutdown(socket.SHUT_RDWR)


class InferenceForwarder:
    """Host side: one 0600 Unix socket in, one fixed ``127.0.0.1:PORT`` upstream out."""

    def __init__(self, *, socket_path: str | os.PathLike[str], upstream_host: str, upstream_port: int, max_connections: int = MAX_CONNECTIONS,
                 policy: object | None = None, tls: bool | None = None) -> None:
        # ``policy`` is a declared ``InferenceNetworkPolicy`` (D-021).  Without one only literal loopback is forwarded, exactly as before; with one,
        # a declared private target is forwarded and re-checked on every connect (a DNS name's answers must all be declared, and the connection is
        # made to the checked address).  Only this host-side class uses it; the in-sandbox half never imports the policy module.
        self._policy = policy
        # ``tls=True`` (an https:// upstream) demands verified TLS on every connect: a target without a tls entry is refused, never spoken to in clear text.
        self._tls = tls
        if upstream_host != "127.0.0.1" and (policy is None or not policy.declares_host(upstream_host)):  # type: ignore[attr-defined]
            raise BridgeError("The inference bridge forwards only to a literal loopback inference endpoint (127.0.0.1) or a target declared in inference_network_policy.")
        if isinstance(upstream_port, bool) or not isinstance(upstream_port, int) or not 1 <= upstream_port <= 65535:
            raise BridgeError("The inference endpoint port is not valid.")
        self.socket_path = os.fspath(socket_path)
        if not os.path.isabs(self.socket_path) or len(self.socket_path) > UNIX_PATH_LIMIT:
            raise BridgeError("The inference bridge socket path must be absolute and shorter than 104 characters.")
        self.upstream = (upstream_host, upstream_port)
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._pool = _ConnectionPool(max_connections)

    def start(self) -> "InferenceForwarder":
        parent = os.path.dirname(self.socket_path)
        info = os.stat(parent)
        if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise BridgeError("The inference bridge directory must be owned by the controller user and closed to others.")
        if os.path.lexists(self.socket_path):
            raise BridgeError("The inference bridge socket path already exists.")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        previous = os.umask(0o177)
        try:
            listener.bind(self.socket_path)
        finally:
            os.umask(previous)
        os.chmod(self.socket_path, 0o600)
        listener.listen(8)
        listener.settimeout(0.2)
        self._listener = listener
        self._thread = threading.Thread(target=self._accept_loop, name="inference-forwarder", daemon=True)
        self._thread.start()
        return self

    def _connect(self) -> socket.socket:
        if self._policy is None:
            return socket.create_connection(self.upstream, timeout=CONNECT_TIMEOUT_SECONDS)
        from ..inference_policy import connect_checked
        return connect_checked(self.upstream[0], self.upstream[1], self._policy, CONNECT_TIMEOUT_SECONDS, tls=self._tls)  # type: ignore[arg-type]

    def _accept_loop(self) -> None:
        assert self._listener is not None
        while not self._stop.is_set():
            try:
                accepted, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self._pool.serve(accepted, self._connect)

    def stop(self) -> None:
        self._stop.set()
        if self._listener is not None:
            with contextlib.suppress(OSError):
                self._listener.close()
        self._pool.close_all()
        if self._thread is not None:
            self._thread.join(timeout=2)
        with contextlib.suppress(OSError):
            if stat.S_ISSOCK(os.lstat(self.socket_path).st_mode):
                os.unlink(self.socket_path)

    def __enter__(self) -> "InferenceForwarder":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()


def _serve_tcp(listener: socket.socket, upstream_socket: str, parent_pid: int, max_connections: int) -> None:
    """Sandbox side accept loop; exits when the process that started it (OMP) is gone."""
    pool = _ConnectionPool(max_connections)

    def connect() -> socket.socket:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(CONNECT_TIMEOUT_SECONDS)
        try:
            client.connect(upstream_socket)
        except OSError:
            client.close()
            raise
        return client

    listener.settimeout(1.0)
    while os.getppid() == parent_pid:
        try:
            accepted, _ = listener.accept()
        except TimeoutError:
            continue
        except OSError:
            break
        pool.serve(accepted, connect)
    pool.close_all()


def run_relay(*, listen_port: int, upstream_socket: str, command: list[str]) -> int:
    """Bind the worker's own loopback address, start the relay as a sibling, then become the worker command."""
    if not command or not os.path.isabs(command[0]):
        raise BridgeError("The relay needs an absolute command to run.")
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", listen_port))
    listener.listen(16)
    parent_pid = os.getpid()
    child = os.fork()
    if child == 0:
        try:
            # The relay must not hold the worker's protocol pipes open or answer to its terminal.
            devnull = os.open(os.devnull, os.O_RDWR)
            for descriptor in (0, 1, 2):
                os.dup2(devnull, descriptor)
            _serve_tcp(listener, upstream_socket, parent_pid, MAX_CONNECTIONS)
        finally:
            os._exit(0)
    listener.close()
    os.execv(command[0], command)
    return 127  # not reached


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="forgecommand-inference-relay")
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not 1 <= args.listen_port <= 65535:
        print("inference relay: invalid listen port", file=sys.stderr)
        return 2
    try:
        return run_relay(listen_port=args.listen_port, upstream_socket=args.upstream, command=command)
    except (BridgeError, OSError) as exc:
        print(f"inference relay could not start: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
