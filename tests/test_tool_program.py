"""FC-20.4b4a (contract FC-20.4b "FC-20.4b4 design", D3 to D5): the sandbox a started tool program runs in, and the standard-input/output upstream that talks to it.

Every behaviour is shown against a real bubblewrap and a one-file fake tool program (skipped, in words, where no sandbox can start).  Processes are found by scanning ``/proc`` for
a marker that is unique to the test, never by name.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from typing import Any

from forgecommand.runtime.tool_gateway import Upstream, UpstreamError
from forgecommand.runtime.tool_program import MAX_LINE_BYTES, StdioUpstream, ToolProgramRefused, program_argv
from tests.private_home import user_home
from tests.test_acp_supervisor_process import PYTHON, SANDBOX_PROBLEM

ROOT = Path(__file__).resolve().parents[1]

FAKE_PROGRAM = '''#!/usr/bin/python3
import json, os, socket, sys, time

COUNT = 0
TOOLS = [{"name": n, "description": n, "inputSchema": {"type": "object"}} for n in ("echo", "env", "connect", "visible", "big", "hang", "chatter", "count", "die", "garbage", "noise", "spawn_and_hang", "listing")]
MARKER = sys.argv[1] if len(sys.argv) > 1 else ""


def send(message):
    sys.stdout.write(json.dumps(message) + "\\n")
    sys.stdout.flush()


def text(value):
    return {"content": [{"type": "text", "text": value}], "isError": False}


def handle(name, arguments, ident):
    global COUNT
    if name == "echo":
        return text(arguments.get("text", ""))
    if name == "env":
        return text(json.dumps(dict(os.environ), sort_keys=True))
    if name == "connect":
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(3)
        try:
            client.connect(("127.0.0.1", arguments["port"]))
            return text("CONNECTED")
        except OSError as exc:
            return text("UNREACHABLE " + str(exc.errno))
    if name == "visible":
        return text(json.dumps({path: os.path.exists(path) for path in arguments["paths"]}, sort_keys=True))
    if name == "listing":
        return text(json.dumps(sorted(os.listdir(arguments["path"]))))
    if name == "big":
        return text("a" * arguments["size"])
    if name == "count":
        COUNT += 1
        return text(str(COUNT))
    if name == "hang":
        time.sleep(600)
    if name == "die":
        os._exit(3)
    if name == "garbage":
        sys.stdout.write("this is not json\\n")
        sys.stdout.flush()
        time.sleep(600)
    if name == "noise":
        sys.stderr.write("x" * 300000)
        sys.stderr.flush()
        return text("quiet")
    if name == "chatter":
        send({"jsonrpc": "2.0", "id": ident, "method": "sampling/createMessage", "params": {}})      # a request that reuses the id of the one being answered
        send({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "hello"}})
        send({"jsonrpc": "2.0", "id": 999, "result": {"content": [{"type": "text", "text": "stray"}]}})
        return text("answered")
    if name == "spawn_and_hang":
        if os.fork() == 0:
            os.execv("/usr/bin/python3", ["/usr/bin/python3", "-c", "import time; time.sleep(600)", "grandchild", MARKER])
        time.sleep(600)
    return {"content": [{"type": "text", "text": "unknown"}], "isError": True}


for raw in sys.stdin.buffer:
    message = json.loads(raw)
    method, ident = message.get("method"), message.get("id")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": ident, "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "1"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": ident, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        params = message["params"]
        send({"jsonrpc": "2.0", "id": ident, "result": handle(params["name"], params["arguments"], ident)})
'''

SUPERVISOR_STAND_IN = '''
import sys
from forgecommand.runtime.tool_program import StdioUpstream
upstream = StdioUpstream([sys.argv[1], sys.argv[2]], request_timeout=300)
upstream.list_tools()
print("READY", flush=True)
upstream.call("spawn_and_hang", {}, timeout=300)
'''


def processes_with(marker: str) -> list[int]:
    """The live processes (not this one) whose command line holds ``marker``.  A process is found by what it was started with, never by name."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as handle:
                command_line = handle.read()
        except OSError:
            continue
        if marker.encode() in command_line:
            found.append(int(entry))
    return found


def wait_until(condition: Any, seconds: float = 8.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return bool(condition())


def reply_text(result: dict[str, Any]) -> str:
    return str(result["content"][0]["text"])


class ProgramFiles(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="fc-toolprog-", dir="/tmp")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.program = self.root / "fake-tool"
        self.program.write_text(FAKE_PROGRAM)
        self.program.chmod(0o755)
        self.marker = "marker-" + uuid.uuid4().hex

    def make(self, **options: Any) -> StdioUpstream:
        upstream = StdioUpstream([str(self.program), self.marker], **options)
        self.addCleanup(upstream.close)
        return upstream


class ProgramArgvRefusalTests(ProgramFiles):
    def refused(self, command: Any, *words: str) -> None:
        with self.assertRaises(ToolProgramRefused) as caught:
            program_argv(command)
        for word in words:
            self.assertIn(word, str(caught.exception))

    def test_it_refuses_in_plain_words_before_anything_starts(self) -> None:
        self.assertTrue(issubclass(ToolProgramRefused, ValueError))
        self.refused([], "no command")
        self.refused(["", "x"], "full path")
        self.refused(["relative/tool"], "full path")
        self.refused(["tool"], "full path")
        self.refused([str(self.root / ".." / self.root.name / "fake-tool")], "written plainly")
        self.refused([str(self.root)], "not a regular file")
        self.refused(["/dev/null"], "not a regular file")
        self.refused([str(self.root / "missing")], "does not exist")
        plain = self.root / "plain.txt"
        plain.write_text("x")
        plain.chmod(0o644)
        self.refused([str(plain)], "not executable")
        link = self.root / "link"
        link.symlink_to(self.program)
        self.refused([str(link)], "symbolic link")
        self.refused([123], "no command")                                    # type: ignore[list-item]
        self.refused([str(self.program), "bad\0arg"], "argument")

    def test_a_program_under_usr_runs_where_it_is_and_any_other_is_bound_as_one_read_only_file(self) -> None:
        inside = program_argv(["/usr/bin/true", "--version"])
        self.assertEqual(["--", "/usr/bin/true", "--version"], inside[-3:])
        self.assertNotIn("/opt/tool", " ".join(inside))
        outside = program_argv([str(self.program), "one"])
        bound = outside.index("--ro-bind", outside.index("--symlink"))
        self.assertEqual(["--ro-bind", str(self.program), "/opt/tool/fake-tool"], outside[bound:bound + 3])
        self.assertEqual(["--", "/opt/tool/fake-tool", "one"], outside[-3:])
        self.assertEqual(1, outside.count("--ro-bind") - 1)                  # the system and this one file: nothing else is bound
        for flag in ("--die-with-parent", "--new-session", "--unshare-net", "--unshare-pid", "--clearenv"):
            self.assertIn(flag, outside)
        self.assertNotIn(str(self.root), " ".join(outside[:bound] + outside[bound + 3:]))
        self.assertNotIn(os.path.expanduser("~"), " ".join(outside))

    def test_a_link_that_stays_inside_the_read_only_system_is_run_where_it_is(self) -> None:
        for candidate in ("/usr/bin/python3", "/usr/bin/true"):
            self.assertEqual(candidate, program_argv([candidate])[-1], candidate)       # a link that stays inside the read-only system is the same file inside the sandbox


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real-sandbox check needs a working sandbox: {SANDBOX_PROBLEM}")
class StdioUpstreamTests(ProgramFiles):
    def test_it_is_an_upstream_and_lists_and_calls_through_the_real_sandbox(self) -> None:
        upstream = self.make()
        self.assertIsInstance(upstream, Upstream)
        names = [tool["name"] for tool in upstream.list_tools()]
        self.assertIn("echo", names)
        self.assertIn("spawn_and_hang", names)
        result = upstream.call("echo", {"text": "héllo"}, timeout=10)
        self.assertEqual("héllo", reply_text(result))
        self.assertIs(False, result["isError"])
        self.assertEqual("1", reply_text(upstream.call("count", {}, timeout=10)))
        self.assertEqual("2", reply_text(upstream.call("count", {}, timeout=10)))        # one program, started once

    def test_the_program_keeps_running_after_the_thread_that_made_the_first_request_ends(self) -> None:
        """The sandbox's parent-death signal belongs to the thread that started it: a request thread must not be that thread."""
        upstream = self.make()
        seen: list[str] = []
        worker = threading.Thread(target=lambda: seen.append(reply_text(upstream.call("count", {}, timeout=10))))
        worker.start()
        worker.join()
        time.sleep(0.5)
        self.assertEqual(["1"], seen)
        self.assertEqual("2", reply_text(upstream.call("count", {}, timeout=10)))

    def test_it_starts_nothing_until_asked_and_a_refused_program_is_an_upstream_error(self) -> None:
        upstream = self.make()
        self.assertFalse(upstream.alive())
        self.assertEqual([], processes_with(self.marker))
        broken = StdioUpstream([str(self.root / "absent")])
        with self.assertRaises(UpstreamError) as caught:
            broken.list_tools()
        self.assertIn("cannot be started", str(caught.exception))

    def test_a_connection_from_inside_fails_there_is_no_network(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(0.2)
        port = listener.getsockname()[1]
        self.assertNotIn(port, (8000, 8765, 8766))
        probe = socket.create_connection(("127.0.0.1", port), timeout=3)         # the host can reach it
        probe.close()
        listener.accept()[0].close()
        answer = reply_text(self.make().call("connect", {"port": port}, timeout=15))
        self.assertTrue(answer.startswith("UNREACHABLE"), answer)
        with self.assertRaises(OSError):
            listener.accept()                                                      # nothing came in from the sandbox

    def test_the_working_copy_the_controller_paths_and_the_home_folder_are_not_visible(self) -> None:
        home = user_home()
        paths = [str(ROOT), str(ROOT / "src"), str(ROOT / "tests" / "test_tool_program.py"), home, str(self.root), str(self.program), "/home", "/etc/passwd", "/run", "/var", "/root", "/srv"]
        seen = json.loads(reply_text(self.make().call("visible", {"paths": paths}, timeout=15)))
        self.assertEqual({path: False for path in paths}, seen)
        upstream = self.make()
        self.assertEqual(["bin", "dev", "lib", "lib64", "opt", "proc", "tmp", "usr"], json.loads(reply_text(upstream.call("listing", {"path": "/"}, timeout=15))))
        self.assertEqual(["fake-tool"], json.loads(reply_text(upstream.call("listing", {"path": "/opt/tool"}, timeout=15))))
        self.assertEqual([], json.loads(reply_text(upstream.call("listing", {"path": "/tmp"}, timeout=15))))

    def test_the_environment_is_only_path_and_locale(self) -> None:
        saved = dict(os.environ)
        os.environ.update({"HOME": "/home/should-not-leak", "FORGE_SECRET_PROBE": "leak", "LANG": "xx"})
        try:
            seen = json.loads(reply_text(self.make().call("env", {}, timeout=15)))
        finally:
            os.environ.clear()
            os.environ.update(saved)
        self.assertEqual({"LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin", "PWD": "/tmp"}, seen)       # PWD is the sandbox's own working folder, set by the sandbox itself

    def test_a_line_over_the_limit_kills_the_program_and_raises_and_the_next_call_starts_it_again(self) -> None:
        upstream = self.make()
        self.assertEqual("1", reply_text(upstream.call("count", {}, timeout=10)))
        self.assertTrue(processes_with(self.marker))
        with self.assertRaises(UpstreamError) as caught:
            upstream.call("big", {"size": MAX_LINE_BYTES + 100}, timeout=30)
        self.assertIn("too long", str(caught.exception))
        self.assertTrue(wait_until(lambda: not processes_with(self.marker)), "the program was left running")
        self.assertFalse(upstream.alive())
        self.assertEqual("1", reply_text(upstream.call("count", {}, timeout=10)))           # a new program: the count began again

    def test_a_line_just_under_the_limit_is_accepted(self) -> None:
        size = MAX_LINE_BYTES - 200
        result = self.make().call("big", {"size": size}, timeout=30)
        self.assertEqual(size, len(reply_text(result)))

    def test_a_timeout_kills_the_program_and_raises_and_the_next_call_starts_it_again(self) -> None:
        upstream = self.make(request_timeout=1.5)
        self.assertEqual("1", reply_text(upstream.call("count", {}, timeout=10)))
        started = time.monotonic()
        with self.assertRaises(UpstreamError) as caught:
            upstream.call("hang", {}, timeout=60)
        self.assertLess(time.monotonic() - started, 6)
        self.assertIn("in time", str(caught.exception))
        self.assertTrue(wait_until(lambda: not processes_with(self.marker)), "the program was left running")
        self.assertEqual("1", reply_text(upstream.call("count", {}, timeout=10)))

    def test_the_callers_own_timeout_is_spent_by_a_call_that_waits_for_its_turn(self) -> None:
        upstream = self.make(request_timeout=30)
        upstream.list_tools()
        outcome: list[BaseException | None] = []

        def busy() -> None:
            try:
                upstream.call("hang", {}, timeout=3)
            except UpstreamError as exc:
                outcome.append(exc)
        thread = threading.Thread(target=busy)
        thread.start()
        time.sleep(0.5)
        started = time.monotonic()
        with self.assertRaises(UpstreamError):
            upstream.call("echo", {"text": "x"}, timeout=1)
        self.assertLess(time.monotonic() - started, 2.5)
        thread.join(10)
        self.assertEqual(1, len(outcome))

    def test_exit_and_malformed_output_raise_and_the_next_call_starts_the_program_again(self) -> None:
        upstream = self.make(request_timeout=10)
        with self.assertRaises(UpstreamError) as ended:
            upstream.call("die", {}, timeout=10)
        self.assertIn("ended", str(ended.exception))
        self.assertEqual("1", reply_text(upstream.call("count", {}, timeout=10)))
        with self.assertRaises(UpstreamError) as bad:
            upstream.call("garbage", {}, timeout=10)
        self.assertIn("not JSON", str(bad.exception))
        self.assertTrue(wait_until(lambda: not upstream.alive()))
        self.assertEqual("1", reply_text(upstream.call("count", {}, timeout=10)))

    def test_a_request_or_announcement_from_the_server_is_dropped_and_the_call_still_answers(self) -> None:
        upstream = self.make()
        self.assertEqual("answered", reply_text(upstream.call("chatter", {}, timeout=10)))
        self.assertEqual("1", reply_text(upstream.call("count", {}, timeout=10)))          # and nothing was left over to confuse the next answer

    def test_error_output_is_drained_kept_in_a_ring_and_never_returned(self) -> None:
        upstream = self.make()
        self.assertEqual("quiet", reply_text(upstream.call("noise", {}, timeout=15)))      # 300 KB on standard error would block a program nobody reads
        self.assertTrue(wait_until(lambda: len(upstream.stderr_tail()) == 64 * 1024))
        self.assertEqual(b"x" * 64 * 1024, upstream.stderr_tail())

    def test_close_leaves_no_process_and_nothing_starts_afterwards(self) -> None:
        upstream = self.make()
        upstream.call("count", {}, timeout=10)
        before = processes_with(self.marker)
        self.assertGreaterEqual(len(before), 2)
        upstream.close()
        self.assertEqual([], processes_with(self.marker))
        with self.assertRaises(UpstreamError):
            upstream.call("count", {}, timeout=10)
        upstream.close()                                                                    # closing again is harmless

    def test_close_during_a_call_ends_the_call_and_leaves_no_process(self) -> None:
        upstream = self.make(request_timeout=60)
        upstream.list_tools()
        outcome: list[BaseException] = []

        def waiting() -> None:
            try:
                upstream.call("spawn_and_hang", {}, timeout=60)
            except UpstreamError as exc:
                outcome.append(exc)
        thread = threading.Thread(target=waiting)
        thread.start()
        self.assertTrue(wait_until(lambda: any(b"grandchild" in Path(f"/proc/{pid}/cmdline").read_bytes() for pid in processes_with(self.marker) if Path(f"/proc/{pid}/cmdline").exists())))
        upstream.close()
        thread.join(10)
        self.assertEqual(1, len(outcome))
        self.assertTrue(wait_until(lambda: not processes_with(self.marker)))


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real-sandbox check needs a working sandbox: {SANDBOX_PROBLEM}")
class SupervisorKilledTests(ProgramFiles):
    def test_a_killed_supervisor_with_a_call_active_and_a_grandchild_running_leaves_no_descendant(self) -> None:
        helper = self.root / "supervisor.py"
        helper.write_text(SUPERVISOR_STAND_IN)
        environment = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src")}
        supervisor = subprocess.Popen([PYTHON, str(helper), str(self.program), self.marker], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, cwd=str(self.root))
        try:
            ready = supervisor.stdout.readline() if supervisor.stdout else b""
            self.assertEqual(b"READY\n", ready, supervisor.stderr.read(2000) if supervisor.stderr and supervisor.poll() is not None else b"")

            def grandchild_running() -> bool:
                for pid in processes_with(self.marker):
                    try:
                        if b"grandchild" in Path(f"/proc/{pid}/cmdline").read_bytes():
                            return True
                    except OSError:
                        continue
                return False
            self.assertTrue(wait_until(grandchild_running, 15), "the program never started its grandchild")
            descendants = [pid for pid in processes_with(self.marker) if pid != supervisor.pid]
            self.assertGreaterEqual(len(descendants), 3)                               # the sandbox, the program, the grandchild
            os.kill(supervisor.pid, signal.SIGKILL)
            supervisor.wait(10)

            def remaining() -> list[int]:
                return [pid for pid in processes_with(self.marker) if pid != supervisor.pid]
            self.assertTrue(wait_until(lambda: not remaining(), 10), f"descendants outlived the supervisor: {remaining()}")
        finally:
            if supervisor.poll() is None:
                supervisor.kill()
                supervisor.wait(10)
            for stream in (supervisor.stdout, supervisor.stderr):
                if stream:
                    stream.close()


if __name__ == "__main__":
    unittest.main()
