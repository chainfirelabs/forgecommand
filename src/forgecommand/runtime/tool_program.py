"""Started tool programs: the sandbox they run in and the standard-input/output upstream that talks to them (FC-20.4b4a, contract FC-20.4b "FC-20.4b4 design", D3 to D5).

A tool server may be a program the controller starts instead of an address it reaches.  Everything such a program does is untrusted, so it runs where a controller check runs: in
a throw-away bubblewrap sandbox with no network, a read-only system, its own empty temporary folder, no home folder, no working copy and no controller state, an environment of
``PATH`` and ``LC_ALL`` only, and the same resource ceilings as a check.  The sandbox dies with its parent: if the controller process is killed, the kernel takes the program and
every process it started with it.

* ``program_argv(command)`` returns the whole argument list (``prlimit``, ``bwrap`` and the program), or refuses in plain words before anything starts.  A program under ``/usr``
  runs where it is.  Any other program must be one regular file (no symbolic link at its last part, not a folder); that single file is bound read-only at ``/opt/tool/<name>`` and
  nothing next to it is visible.
* ``StdioUpstream(command)`` implements the gateway's ``Upstream``: it starts the program on the first request, speaks newline-delimited JSON-RPC (``initialize``,
  ``notifications/initialized``, ``tools/list``, ``tools/call``) one request at a time, drops anything the server asks or announces, and on any failure (a line over
  ``MAX_LINE_BYTES``, text that is not JSON, the program exiting, the time limit) kills the program and raises ``UpstreamError``; the next request starts it again.  The program's
  error output is kept in a 64 KiB ring for the controller's own diagnosis and is never forwarded.

The gateway and the loader use it to reach a tool server.  The module imports no authority (no store, settings, database or dispatch).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import queue
import signal
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import IO, Any, Iterator, Mapping, NoReturn, Sequence

from .. import __version__
from ..verification import BWRAP_EXECUTABLE, CHECK_RESOURCE_LIMITS, PRLIMIT_EXECUTABLE
from .tool_gateway import UpstreamError

PROTOCOL_VERSION = "2025-03-26"             # the revision the probe asks for as well
SANDBOX_PATH = "/usr/bin:/bin"
SANDBOX_LOCALE = "C.UTF-8"
TOOL_DIRECTORY = "/opt/tool"                # a program outside /usr is bound here, read-only, as the one file it is
MAX_LINE_BYTES = 1024 * 1024 + 64 * 1024    # one line from the program (a result of up to 1 MiB, wrapped in JSON)
REQUEST_SECONDS = 60.0
CLOSE_GRACE_SECONDS = 2.0
STDERR_RING_BYTES = 64 * 1024
MAX_LIST_PAGES = 10
_SANDBOX_FLAGS = ("--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--unshare-net", "--cap-drop", "ALL", "--clearenv")


FAIL_TIMEOUT, FAIL_TOO_LONG, FAIL_NOT_STARTED, FAIL_ENDED, FAIL_PROTOCOL = "timeout", "too_long", "not_started", "ended", "protocol"


def command_digest(command: Sequence[str]) -> str:
    """The digest of a started program's command (the canonical JSON of its argument list): what a stored health row and a task packet's target digest are keyed to."""
    return hashlib.sha256(json.dumps([str(part) for part in command], separators=(",", ":"), sort_keys=True).encode("utf-8")).hexdigest()


class ToolProgramRefused(ValueError):
    """The program cannot be started, and the words say why and what to change.  Raised before anything starts."""


# ----------------------------------------------------------------------------------------------------------- the launcher
def _under_usr(path: str) -> bool:
    return path.startswith("/usr/")


def program_argv(command: Sequence[str]) -> list[str]:
    """The complete argument list that starts ``command`` in the sandbox, or ``ToolProgramRefused`` (nothing has started, nothing is read but the file's own status)."""
    if not isinstance(command, (list, tuple)) or not command or not all(isinstance(part, str) for part in command):
        raise ToolProgramRefused("the tool program has no command: give the full path of the program, then its arguments")
    program, arguments = command[0], list(command[1:])
    if not program or "\0" in program or not os.path.isabs(program):
        raise ToolProgramRefused("the tool program must be given by its full path, starting with '/'")
    if os.path.normpath(program) != program:
        raise ToolProgramRefused("the tool program's path must be written plainly, with no '..', '.' or doubled '/'")
    if any("\0" in part for part in arguments):
        raise ToolProgramRefused("a tool program argument holds a character that cannot be passed to a program")
    for needed, what in ((BWRAP_EXECUTABLE, "the sandbox program"), (PRLIMIT_EXECUTABLE, "prlimit")):
        if not os.path.isfile(needed):
            raise ToolProgramRefused(f"{what} is not installed at {needed}, and a tool program is never started outside its sandbox")
    try:
        real = os.path.realpath(program)
        mode = os.lstat(real).st_mode
    except OSError:
        raise ToolProgramRefused(f"the tool program {program} does not exist or cannot be read") from None
    inside = _under_usr(program) and _under_usr(real)
    if not inside and os.path.islink(program):
        raise ToolProgramRefused(f"the tool program {program} is a symbolic link; give the path of the real file, which is then the only file made visible")
    if not stat.S_ISREG(mode):
        raise ToolProgramRefused(f"the tool program {program} is not a regular file (a folder or a special file cannot be started)")
    if not os.access(real, os.X_OK):
        raise ToolProgramRefused(f"the tool program {program} is not executable by the controller's account")
    placed = program
    binding: list[str] = []
    if not inside:
        placed = f"{TOOL_DIRECTORY}/{os.path.basename(real)}"
        binding = ["--ro-bind", real, placed]
    sandbox = [BWRAP_EXECUTABLE, *_SANDBOX_FLAGS, "--setenv", "PATH", SANDBOX_PATH, "--setenv", "LC_ALL", SANDBOX_LOCALE,
               "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
               *binding, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/tmp", "--", placed, *arguments]
    return [PRLIMIT_EXECUTABLE, *CHECK_RESOURCE_LIMITS, "--", *sandbox]


# ----------------------------------------------------------------------------------------------------------- one running program
_EOF = "eof"
_TOO_LONG = "too_long"
_LINE = "line"


class _Running:
    """One started program: the process, its output lines and its error ring.

    The process is started by the thread that also reads its output, and that thread lives until the program's output ends.  The sandbox's parent-death signal is tied to the
    *thread* that started it, so starting from a short-lived request thread would kill the program as soon as that thread ended."""

    def __init__(self, argv: list[str], line_limit: int) -> None:
        self.lines: queue.Queue[tuple[str, bytes]] = queue.Queue()
        self.process: subprocess.Popen[bytes] | None = None
        self.failure: str | None = None
        self._ring = bytearray()
        self._ring_lock = threading.Lock()
        self._started = threading.Event()
        self._argv = argv
        self._limit = line_limit
        self._reader = threading.Thread(target=self._read, name="tool-program-output", daemon=True)
        self._drain: threading.Thread | None = None
        self._reader.start()
        self._started.wait(10)

    def _read(self) -> None:
        try:
            self.process = subprocess.Popen(self._argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/", env={"PATH": SANDBOX_PATH}, start_new_session=True)
        except OSError as exc:
            self.failure = f"the tool program could not be started ({type(exc).__name__})"
            self._started.set()
            self.lines.put((_EOF, b""))
            return
        self._drain = threading.Thread(target=self._drain_errors, args=(self.process.stderr,), name="tool-program-errors", daemon=True)
        self._drain.start()
        self._started.set()
        stdout = self.process.stdout
        assert stdout is not None
        while True:
            try:
                line = stdout.readline(self._limit + 2)
            except (OSError, ValueError):
                break
            if not line:
                break
            if line.endswith(b"\n"):
                if len(line) - 1 > self._limit:
                    self.lines.put((_TOO_LONG, b""))
                    return
                self.lines.put((_LINE, line))
            elif len(line) >= self._limit + 2:
                self.lines.put((_TOO_LONG, b""))
                return
            else:
                break       # a last line with no end: the program is gone
        self.lines.put((_EOF, b""))

    def _drain_errors(self, stream: IO[bytes] | None) -> None:
        if stream is None:
            return
        while True:
            try:
                chunk = stream.read1(8192)      # type: ignore[attr-defined]
            except (OSError, ValueError):
                return
            if not chunk:
                return
            with self._ring_lock:
                self._ring += chunk
                if len(self._ring) > STDERR_RING_BYTES:
                    del self._ring[:len(self._ring) - STDERR_RING_BYTES]

    def stderr_tail(self) -> bytes:
        with self._ring_lock:
            return bytes(self._ring)

    def send(self, message: Mapping[str, Any]) -> None:
        process = self.process
        if process is None or process.stdin is None:
            raise UpstreamError("the tool program is not running", FAIL_ENDED)
        data = json.dumps(message, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
        try:
            process.stdin.write(data)
            process.stdin.flush()
        except (OSError, ValueError):
            raise UpstreamError("the tool program stopped listening", FAIL_ENDED) from None

    def kill(self, grace: float | None = None) -> None:
        """End the program and everything it started.  With ``grace``: ask first (SIGTERM to the process group), wait that long, then insist."""
        process = self.process
        if process is not None:
            if grace is not None:
                with contextlib.suppress(OSError):
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGTERM)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(grace)
            with contextlib.suppress(OSError):
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(5)
        self._reader.join(2)
        if self._drain is not None:
            self._drain.join(2)
        if process is not None:
            # A pipe is closed only when nothing is still reading it: closing a buffered pipe a thread is blocked on would block the closer too.
            readers = ((process.stdin, None), (process.stdout, self._reader), (process.stderr, self._drain))
            for stream, reader in readers:
                if stream is not None and (reader is None or not reader.is_alive()):
                    with contextlib.suppress(OSError, ValueError):
                        stream.close()

    def running(self) -> bool:
        return self.process is not None and self.process.poll() is None


# ----------------------------------------------------------------------------------------------------------- the upstream
@dataclass(frozen=True)
class _Deadline:
    at: float

    def remaining(self) -> float:
        return self.at - time.monotonic()


class StdioUpstream:
    """The gateway's ``Upstream`` for a started tool program.  Thread-safe; one request at a time; restarts the program after a failure."""

    def __init__(self, command: Sequence[str], *, request_timeout: float = REQUEST_SECONDS, close_grace: float = CLOSE_GRACE_SECONDS, line_limit: int = MAX_LINE_BYTES) -> None:
        self._command = tuple(command)
        self._request_timeout = request_timeout
        self._close_grace = close_grace
        self._line_limit = line_limit
        self._turn = threading.Lock()           # one request at a time
        self._state = threading.Lock()          # the handle on the running program, so close() never waits for a request
        self._running: _Running | None = None
        self._closed = False
        self._next_id = 0

    # ---- the Upstream interface
    def list_tools(self) -> list[dict[str, Any]]:
        deadline = _Deadline(time.monotonic() + self._request_timeout)
        with self._exclusive(deadline):
            running = self._ready(deadline)
            tools: list[dict[str, Any]] = []
            cursor: str | None = None
            for _ in range(MAX_LIST_PAGES):
                result = self._request(running, "tools/list", {"cursor": cursor} if cursor else {}, deadline)
                listed = result.get("tools")
                if not isinstance(listed, list):
                    self._fail(running, "the tool program's list of tools was not a list")
                tools += [entry for entry in listed if isinstance(entry, dict)]
                cursor = result.get("nextCursor")
                if not isinstance(cursor, str) or not cursor:
                    return tools
            return tools

    def call(self, name: str, arguments: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        deadline = _Deadline(time.monotonic() + min(timeout, self._request_timeout))
        with self._exclusive(deadline):
            running = self._ready(deadline)
            result = self._request(running, "tools/call", {"name": name, "arguments": arguments}, deadline)
            return result

    def close(self) -> None:
        """Stop the program: SIGTERM to its process group, a short grace, SIGKILL, then wait.  The upstream starts nothing afterwards."""
        with self._state:
            self._closed = True
            running, self._running = self._running, None
        if running is not None:
            running.kill(self._close_grace)

    def stderr_tail(self) -> bytes:
        """The last 64 KiB of the program's error output, for the controller's own diagnosis.  Never part of any answer."""
        with self._state:
            running = self._running
        return running.stderr_tail() if running is not None else b""

    def alive(self) -> bool:
        with self._state:
            running = self._running
        return running is not None and running.running()

    # ---- inside
    @contextlib.contextmanager
    def _exclusive(self, deadline: _Deadline) -> Iterator[None]:
        if not self._turn.acquire(timeout=max(0.0, deadline.remaining())):
            raise UpstreamError("the tool program stayed busy with another request until this one ran out of time", FAIL_TIMEOUT)
        try:
            yield
        finally:
            self._turn.release()

    def _ready(self, deadline: _Deadline) -> _Running:
        with self._state:
            if self._closed:
                raise UpstreamError("the tool program was stopped", FAIL_ENDED)
            running = self._running
            if running is not None and running.running():
                return running
            stale, self._running = self._running, None
        if stale is not None:
            stale.kill()
        try:
            argv = program_argv(self._command)
        except ToolProgramRefused as exc:
            raise UpstreamError(f"the tool program cannot be started: {exc}", FAIL_NOT_STARTED) from None
        running = _Running(argv, self._line_limit)
        if running.process is None:
            running.kill()
            raise UpstreamError(running.failure or "the tool program could not be started", FAIL_NOT_STARTED)
        with self._state:
            if self._closed:
                running.kill()
                raise UpstreamError("the tool program was stopped", FAIL_ENDED)
            self._running = running
        opened = self._request(running, "initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "forgecommand", "version": __version__}}, deadline)
        if not isinstance(opened.get("protocolVersion"), str):
            self._fail(running, "the tool program did not answer the opening request as a tool server")
        running.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return running

    def _fail(self, running: _Running, words: str, code: str = FAIL_PROTOCOL) -> NoReturn:
        """Kill the program (its next request starts a new one) and raise."""
        with self._state:
            if self._running is running:
                self._running = None
        running.kill()
        raise UpstreamError(words, code)

    def _request(self, running: _Running, method: str, params: dict[str, Any], deadline: _Deadline) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        try:
            running.send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        except UpstreamError as exc:
            self._fail(running, str(exc), FAIL_ENDED)
        while True:
            left = deadline.remaining()
            try:
                kind, line = running.lines.get(timeout=max(0.0, left)) if left > 0 else running.lines.get_nowait()
            except queue.Empty:
                self._fail(running, "the tool program did not answer in time; whether it acted is not known", FAIL_TIMEOUT)
            if kind == _TOO_LONG:
                self._fail(running, "the tool program sent a line that is too long", FAIL_TOO_LONG)
            if kind == _EOF:
                self._fail(running, "the tool program ended before it answered", FAIL_ENDED)
            try:
                message = json.loads(line)
            except ValueError:
                self._fail(running, "the tool program sent something that is not JSON")
            if not isinstance(message, dict):
                self._fail(running, "the tool program sent a message that is not an object")
            if "method" in message:
                continue                            # a request or a notification from the server: read and dropped, never answered
            if message.get("id") != request_id or isinstance(message.get("id"), bool):
                continue                            # an answer to nothing we asked
            if "error" in message:
                raise UpstreamError("the tool program answered with an error")
            result = message.get("result")
            if not isinstance(result, dict):
                self._fail(running, "the tool program's answer had no result")
            return result
