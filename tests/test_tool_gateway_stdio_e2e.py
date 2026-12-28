"""FC-20.4b4c2 (contract FC-20.4b acceptance 15 and the b4c end-to-end bullet): a started tool program, proved end to end in a real bubblewrap.

1. A fake agent runtime in a real sandbox (empty network namespace) calls a tool through the second relay and the gateway; the gateway starts the fake program in its own sandbox; the result reaches the
   agent; ``STARTED`` and ``ENDED`` rows are kept.
2. The connection's command is changed in the settings between two calls: the second call is refused (connection changed), nothing is sent to the program, the refusal row is kept and the first call's
   rows are as they were.
3. A gateway run by a real, separate process (the stand-in for the supervisor) is killed with SIGKILL while a call is active and the program has forked a grandchild: nothing of it runs afterwards
   (found by scanning ``/proc``, never by name), the sent call reads as outcome unknown, and a new gateway process on the same database starts the program clean and answers a call.

No test names the live controller's port; the inference stand-in and the relay ports are ephemeral.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

from forgecommand import tool_gateway_wiring as wiring
from forgecommand.runtime.acp import OMPACPLaunch, tool_gateway_port
from forgecommand.runtime.inference_relay import InferenceForwarder
from forgecommand.runtime.tool_gateway_record import OUTCOME_UNKNOWN, read_attempt_calls
from forgecommand.tool_gateway_authority import REASON_CONNECTION_CHANGED
from tests import fast_fixtures
from tests.test_acp_supervisor_process import PYTHON, SANDBOX_PROBLEM
from tests.test_tool_gateway import exchange, message, request_bytes
from tests.test_tool_gateway_stdio_binding import StartedWorld
from tests.test_tool_gateway_wiring import ATTEMPT, CONN, TASK
from tests.test_tool_program import processes_with, reply_text, wait_until
from tests.test_worker_network_isolation import FakeServer, short_directory

ROOT = Path(__file__).resolve().parents[1]
SKIP = f"the real-sandbox check needs a working sandbox: {SANDBOX_PROBLEM}"

# The fake agent runtime: it only talks HTTP to the relay port inside its sandbox.  With ``/state/hold`` it waits for ``/state/go`` after the first call (the test changes the settings then).
AGENT = '''#!/usr/bin/python3
import json, os, time, urllib.request

CALLS = json.loads(%(calls)r)
results = []


def post(name, arguments):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}).encode()
    request = urllib.request.Request("http://127.0.0.1:%(tools)d/mcp/%(cid)s", data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        return json.loads(urllib.request.urlopen(request, timeout=40).read().decode())
    except Exception as exc:
        return {"agent_error": type(exc).__name__ + " " + str(exc)}


for index, (name, arguments) in enumerate(CALLS):
    results.append(post(name, arguments))
    if index == 0 and os.path.exists("/state/hold"):
        open("/state/first.done", "w").write("x")
        for _ in range(400):
            if os.path.exists("/state/go"):
                break
            time.sleep(0.1)
print(json.dumps(results))
'''

STAND_IN = '''
import json, sys, time
from forgecommand import tool_gateway_wiring as wiring
from forgecommand.database import Database

config = json.load(open(sys.argv[1]))
gateway = wiring.start_tool_gateway(config, Database(sys.argv[2]), lambda: True)
assert gateway is not None
print("READY", flush=True)
time.sleep(600)
'''


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Spy:
    """Wraps the real started-program upstream and records what reaches it."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def list_tools(self) -> list[dict[str, Any]]:
        return self.inner.list_tools()

    def call(self, name: str, arguments: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        self.calls.append((name, arguments))
        return self.inner.call(name, arguments, timeout=timeout)

    def close(self) -> None:
        self.inner.close()


@unittest.skipIf(SANDBOX_PROBLEM is not None, SKIP)
class AgentThroughGatewayTests(StartedWorld):
    """Tests 1 and 2: the in-process gateway of ``start_tool_gateway`` with the real seam, reached from an agent in a real sandbox."""

    def setUp(self) -> None:
        super().setUp()
        self.dir = short_directory(self).resolve()
        self.inference = FakeServer(b'{"data":[{"id":"fake-model"}]}')
        self.addCleanup(self.inference.close)
        self.forwarder: InferenceForwarder | None = None
        self.addCleanup(lambda: self.forwarder.stop() if self.forwarder is not None else None)
        for name in ("wt", "state", "cfg"):
            (self.dir / name).mkdir()
        self.spies: list[Spy] = []
        real = wiring.upstream_binding

        def spying(frozen: Any, connection_id: Any = None, database: Any = None) -> Any:
            upstream, is_local, secrets = real(frozen, connection_id, database)
            if isinstance(upstream, wiring.UnavailableUpstream):
                return upstream, is_local, secrets
            spy = Spy(upstream)
            self.spies.append(spy)
            return spy, is_local, secrets
        patch = unittest.mock.patch.object(wiring, "upstream_binding", spying)
        patch.start()
        self.addCleanup(patch.stop)

    def launch(self, calls: list[tuple[str, dict[str, Any]]]) -> OMPACPLaunch:
        omp = self.dir / "omp"
        omp.write_text(AGENT % {"calls": json.dumps(calls), "tools": tool_gateway_port(self.inference.port), "cid": CONN})
        omp.chmod(0o755)
        launch = OMPACPLaunch.build(
            omp_executable=omp, worktree=self.dir / "wt", configuration_root=self.dir / "cfg", state_dir=self.dir / "state", model_identity="m", runtime_limit=60, read_scope=("*",),
            workspace_view=self.dir / "views" / "v", inference_url=f"http://127.0.0.1:{self.inference.port}/v1", forwarder_socket=self.dir / "inf.sock", tool_gateway_socket=Path(self.socket))
        forward = launch.inference_forward
        assert forward is not None
        self.forwarder = InferenceForwarder(socket_path=forward["socket_path"], upstream_host=forward["upstream_host"], upstream_port=forward["upstream_port"]).start()
        return launch

    def run_agent(self, launch: OMPACPLaunch, outcome: dict[str, Any]) -> None:
        completed = subprocess.run(launch.arguments, capture_output=True, text=True, timeout=90, env=launch.environment, check=False)
        outcome["returncode"], outcome["stderr"] = completed.returncode, completed.stderr
        outcome["results"] = json.loads(completed.stdout) if completed.returncode == 0 else None

    def call_rows(self) -> list[tuple]:
        return [row for row in self.rows() if row[1] == "tools/call"]

    def test_the_agent_calls_a_started_program_through_the_relay_and_the_gateway_and_the_rows_are_kept(self) -> None:          # kills: binding no program; a gateway that does not record
        launch = self.launch([("echo", {"text": "hello"}), ("count", {}), ("count", {})])
        gateway = self.start()
        outcome: dict[str, Any] = {}
        self.run_agent(launch, outcome)
        self.assertEqual(0, outcome["returncode"], outcome["stderr"])
        results = [entry["result"] for entry in outcome["results"]]
        self.assertEqual([("hello", False), ("1", False), ("2", False)], [(reply_text(item), item["isError"]) for item in results], outcome["results"])      # one program answered all three
        self.assertEqual([("echo", {"text": "hello"}), ("count", {}), ("count", {})], self.spies[0].calls)
        self.assertEqual([("STARTED", "tools/call", "echo", None), ("ENDED", "tools/call", "echo", "ok"), ("STARTED", "tools/call", "count", None), ("ENDED", "tools/call", "count", "ok"),
                          ("STARTED", "tools/call", "count", None), ("ENDED", "tools/call", "count", "ok")], self.call_rows())
        records = read_attempt_calls(lambda: self.database.connect(), TASK, ATTEMPT)
        self.assertTrue(all(record.outcome == "ok" for record in records if record.method == "tools/call"), records)
        self.assertTrue(processes_with(self.marker), "the program runs while its gateway does")
        gateway.stop()
        self.assertTrue(wait_until(lambda: not processes_with(self.marker)), "the program ended with its gateway")

    def test_a_command_changed_between_two_calls_refuses_the_second_and_sends_nothing(self) -> None:          # kills: authority comparing the address digest; not reading the current entry
        (self.dir / "state" / "hold").write_text("x")
        launch = self.launch([("echo", {"text": "first"}), ("echo", {"text": "second"})])
        gateway = self.start()
        outcome: dict[str, Any] = {}
        thread = threading.Thread(target=self.run_agent, args=(launch, outcome))
        thread.start()
        try:
            self.assertTrue(wait_until(lambda: (self.dir / "state" / "first.done").exists(), 40), "the agent never finished its first call")
            first_rows = self.call_rows()
            self.assertEqual([("STARTED", "tools/call", "echo", None), ("ENDED", "tools/call", "echo", "ok")], first_rows)
            sent_before = list(self.spies[0].calls)
            self.assertEqual([("echo", {"text": "first"})], sent_before)
            self.put_started([*self.command, "changed"])
            (self.dir / "state" / "go").write_text("x")
        finally:
            thread.join(60)
        self.assertEqual(0, outcome["returncode"], outcome.get("stderr"))
        first, second = (entry["result"] for entry in outcome["results"])
        self.assertEqual(("first", False), (reply_text(first), first["isError"]))
        self.assertTrue(second["isError"], second)
        self.assertNotIn("second", json.dumps(second))
        self.assertEqual(sent_before, self.spies[0].calls, "nothing was sent to the program for the refused call")
        rows = self.call_rows()
        self.assertEqual(first_rows, rows[:len(first_rows)], "the first call's rows are unchanged")
        self.assertEqual([("REFUSED", "tools/call", "echo", REASON_CONNECTION_CHANGED)], rows[len(first_rows):])
        self.assertEqual(1, len(self.spies), "the program was bound once, for the frozen command only")
        gateway.stop()
        self.assertTrue(wait_until(lambda: not processes_with(self.marker)))


@unittest.skipIf(SANDBOX_PROBLEM is not None, SKIP)
class KilledSupervisorTests(StartedWorld):
    """Test 3: the gateway runs in a separate process (the stand-in for the supervisor) that is killed with SIGKILL while a call is active and the program has a grandchild."""

    def setUp(self) -> None:
        super().setUp()
        self.put_started(self.command, declared_tools=["echo", "spawn_and_hang"], read_only_tools=["echo", "spawn_and_hang"])
        self.helper = self.root / "stand_in.py"
        self.helper.write_text(STAND_IN)
        self.supervisors: list[subprocess.Popen[bytes]] = []
        self.addCleanup(self.reap)

    def reap(self) -> None:
        for supervisor in self.supervisors:
            if supervisor.poll() is None:
                supervisor.kill()
                supervisor.wait(10)
            for stream in (supervisor.stdout, supervisor.stderr):
                if stream:
                    stream.close()

    def supervisor(self, name: str) -> tuple[subprocess.Popen[bytes], str]:
        socket_path = str(self.root / f"{name}.sock")
        config = self.root / f"{name}.json"
        config.write_text(json.dumps({"runner_id": "runner-gw", "tool_gateway": {"socket_path": socket_path}, "task_packet": self.packet()}))
        process = subprocess.Popen([PYTHON, str(self.helper), str(config), str(self.database_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src")}, cwd=str(self.root))
        self.supervisors.append(process)
        ready = process.stdout.readline() if process.stdout else b""
        self.assertEqual(b"READY\n", ready, process.stderr.read(2000) if process.stderr and process.poll() is not None else b"")
        return process, socket_path

    def grandchild_running(self) -> bool:
        for pid in processes_with(self.marker):
            try:
                if b"grandchild" in Path(f"/proc/{pid}/cmdline").read_bytes():
                    return True
            except OSError:
                continue
        return False

    def test_a_killed_supervisor_leaves_no_process_reads_outcome_unknown_and_the_next_start_is_clean(self) -> None:          # kills: a program that outlives its supervisor; a sent call read as ended; a restart that does not start the program
        first, socket_path = self.supervisor("one")
        answered: list[Any] = []

        def hanging_call() -> None:
            try:
                answered.append(exchange(socket_path, request_bytes(CONN, message("tools/call", {"name": "spawn_and_hang", "arguments": {}})), timeout=120))
            except OSError as exc:
                answered.append(exc)
        caller = threading.Thread(target=hanging_call, daemon=True)
        caller.start()
        self.assertTrue(wait_until(self.grandchild_running, 20), "the program never forked its grandchild")
        self.assertGreaterEqual(len(processes_with(self.marker)), 3)                      # the sandbox, the program, the grandchild
        os.kill(first.pid, signal.SIGKILL)
        first.wait(10)
        self.assertTrue(wait_until(lambda: not processes_with(self.marker), 10), f"processes outlived the supervisor: {processes_with(self.marker)}")
        caller.join(10)
        self.assertFalse(caller.is_alive(), "the caller was left waiting")
        # the call was sent and never ended: it reads as outcome unknown, and nothing recorded says it ended
        records = [record for record in read_attempt_calls(lambda: self.database.connect(), TASK, ATTEMPT) if record.tool == "spawn_and_hang"]
        self.assertEqual([OUTCOME_UNKNOWN], [record.outcome for record in records], records)
        self.assertEqual([("STARTED", "tools/call", "spawn_and_hang", None)], [row for row in self.rows() if row[2] == "spawn_and_hang"])
        # the next start on the same database (a new gateway process, its own socket) starts the program clean and a call succeeds
        second, second_socket = self.supervisor("two")
        reply = exchange(second_socket, request_bytes(CONN, message("tools/call", {"name": "echo", "arguments": {"text": "again"}})), timeout=60).json()["result"]
        self.assertEqual(("again", False), (reply_text(reply), reply["isError"]), reply)
        self.assertFalse(self.grandchild_running(), "the dead attempt's grandchild is not back")
        self.assertTrue(processes_with(self.marker), "the program of the new gateway runs")
        self.assertIn(("ENDED", "tools/call", "echo", "ok"), self.rows())
        os.kill(second.pid, signal.SIGKILL)
        second.wait(10)
        self.assertTrue(wait_until(lambda: not processes_with(self.marker), 10), f"processes outlived the second supervisor: {processes_with(self.marker)}")
        # the unknown outcome of the first call is still what it was
        again = [record.outcome for record in read_attempt_calls(lambda: self.database.connect(), TASK, ATTEMPT) if record.tool == "spawn_and_hang"]
        self.assertEqual([OUTCOME_UNKNOWN], again)


if __name__ == "__main__":
    unittest.main()
