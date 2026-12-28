"""FC-20.4b3c: a local isolated-network ACP step whose packet froze callable tool connections reaches the controller-side tool gateway through a second relay port, and the agent is told about it in
``session/new`` (contract FC-20.4b: reuse-map rows "A way out" and "Telling the runtime", rules 10 and 12, acceptance 1).

Layers: golden comparison of what a step with no callable connection builds (argv, supervisor configuration, ``session/new``) against values captured from the code before this slice; the argument
vector, the configuration key and the supervisor's checks for a step with them; the dispatch decision; and, in a real bubblewrap with an empty network namespace, a fake agent that posts ``tools/list``
to the relay port and gets the gateway's answer from a fake upstream.  No test names the live controller's port.
"""
from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path
from typing import Any

from forgecommand.errors import PolicyBlocked
from forgecommand.runtime import acp, acp_supervisor, inference_relay
from forgecommand.runtime.acp import (ACPStreamDriver, OMPACPLaunch, RELAY_SANDBOX_SCRIPT, RELAY_SANDBOX_SOCKET, RELAY_SANDBOX_TOOL_SOCKET, TOOL_GATEWAY_PORT,
                                      supervisor_configuration, tool_gateway_port, tool_mcp_servers)
from forgecommand.runtime.inference_relay import InferenceForwarder
from forgecommand.runtime.tool_gateway import ToolGateway
from forgecommand.runtime.workspace_view import remove_view
from tests import fast_fixtures
from tests.test_acp_supervisor_process import SANDBOX_PROBLEM
from tests.test_tool_gateway import FakeAdmission, FakeUpstream
from tests.test_fc48c_dispatch_agent_tool import AcpDispatchWorld
from tests.test_tool_gateway_wiring import CONN, capabilities, packet
from tests.test_worker_network_isolation import FakeServer, short_directory

# The values the code produced before this slice, for the inputs ``Fixture.build`` uses (captured from the previous commit, with the folder and the relay's path as placeholders).
GOLDEN_ARGV = ["/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--unshare-net", "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--ro-bind", "{D}/omp", "/opt/omp", "--ro-bind", "{R}", "/opt/forgecommand-inference-relay.py", "--ro-bind", "{D}/inf.sock", "/run/forgecommand-inference.sock", "--ro-bind", "{D}/views/v", "/workspace", "--ro-bind", "{D}/cfg", "/config", "--bind", "{D}/state", "/state", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/workspace", "--setenv", "HOME", "/state", "--setenv", "PI_CODING_AGENT_DIR", "/state", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LANG", "C.UTF-8", "--setenv", "LC_ALL", "C.UTF-8", "--", "/usr/bin/python3", "-I", "-S", "/opt/forgecommand-inference-relay.py", "--listen-port", "8001", "--upstream", "/run/forgecommand-inference.sock", "--", "/opt/omp", "--config", "/config/models.yml", "--config", "/config/base.yml", "--model", "example-model", "--no-extensions", "--no-skills", "--no-rules", "--no-lsp", "--no-pty", "--tools", "read,grep,glob,edit,write,bash", "--max-time", "60", "--approval-mode", "always-ask", "acp"]      # noqa: E501
GOLDEN_BODY = {"agent_tool_sha256": "a" * 64, "control_socket_path": "{D}/c.sock", "database": "{D}/db", "inference_forward": {"socket_path": "{D}/inf.sock", "upstream_host": "127.0.0.1", "upstream_port": 8001},
               "launch_environment": {"HOME": "/state", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin"}, "model_identity": "example-model", "omp_executable": "{D}/omp",
               "omp_version": "v1", "prompt": "bounded job", "runner_id": "r", "task_packet": {"task_id": "t"}, "token_path": "{D}/tok", "worker_identity": "w", "workspace_view": "{D}/views/v",
               "worktree": "{D}/wt"}
GOLDEN_SESSION_NEW = '{"id":1,"jsonrpc":"2.0","method":"session/new","params":{"cwd":"/workspace","mcpServers":[]}}\n'


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = short_directory(self)
        self.dir = self.dir.resolve()
        (self.dir / "wt" / "src").mkdir(parents=True)
        (self.dir / "wt" / "src" / "a.py").write_text("x\n")
        self.omp = self.dir / "omp"
        self.omp.write_text("binary")
        self.tools_socket = self.dir / "tg.sock"

    def build(self, **overrides: Any) -> OMPACPLaunch:
        arguments: dict[str, Any] = dict(
            omp_executable=self.omp, worktree=self.dir / "wt", configuration_root=self.dir / "cfg", state_dir=self.dir / "state", model_identity="example-model", runtime_limit=60,
            read_scope=("src/**",), workspace_view=self.dir / "views" / "v", inference_url="http://127.0.0.1:8001/v1", forwarder_socket=self.dir / "inf.sock")
        arguments.update(overrides)
        remove_view(self.dir / "views" / "v")      # (a launch creates its view; a test that builds twice starts each from none)
        return OMPACPLaunch.build(**arguments)

    def expand(self, value: Any) -> Any:
        relay = str(Path(inference_relay.__file__).resolve())
        return json.loads(json.dumps(value).replace("{D}", str(self.dir)).replace("{R}", relay))

    def configuration(self, launch: OMPACPLaunch, **extra: Any) -> dict[str, Any]:
        token = self.dir / "tok"
        token.write_bytes(b"t" * 32)
        return supervisor_configuration(
            runner_id="r", database=str(self.dir / "db"), ledger=None, token_path=str(token), control_socket_path=str(self.dir / "c.sock"), worktree=str(self.dir / "wt"), worker_identity="w",
            model_identity="example-model", agent_executable=str(self.omp), agent_version="v1", launch=launch, task_packet={"task_id": "t"}, agent_tool_sha256="a" * 64, **extra)


class NothingCallableIsByteIdenticalTests(Fixture):
    """Acceptance a: with no callable connection the argument vector, the supervisor configuration and ``session/new`` are what they were."""

    def test_the_argument_vector_is_exactly_what_it_was(self) -> None:
        self.assertEqual(self.expand(GOLDEN_ARGV), list(self.build().arguments))
        self.assertEqual(self.expand(GOLDEN_ARGV), list(self.build(tool_gateway_socket=None).arguments))
        self.assertNotIn(RELAY_SANDBOX_TOOL_SOCKET, self.build().arguments)

    def test_the_supervisor_configuration_is_exactly_what_it_was(self) -> None:
        launch = self.build()
        body = self.configuration(launch)
        self.assertEqual({**self.expand(GOLDEN_BODY), "launch_arguments": self.expand(GOLDEN_ARGV)}, body)
        self.assertNotIn("tool_gateway", body)
        self.assertEqual(body, self.configuration(launch, tool_gateway_socket=None))

    def test_session_new_is_exactly_what_it_was(self) -> None:
        for call in (lambda driver: driver.new_session(), lambda driver: driver.new_session(()), lambda driver: driver.new_session([])):
            sent: list[bytes] = []
            driver = ACPStreamDriver(read=lambda: b'{"jsonrpc":"2.0","id":1,"result":{"sessionId":"s"}}\n', write=sent.append)
            self.assertEqual("s", call(driver))
            self.assertEqual([GOLDEN_SESSION_NEW.encode()], sent)

    def test_the_supervisor_tells_the_agent_of_no_server_without_a_gateway_or_without_a_bridge(self) -> None:
        bridge = {"socket_path": "/x", "upstream_host": "127.0.0.1", "upstream_port": 8001}
        config = {"task_packet": packet(), "inference_forward": bridge}
        self.assertEqual([], acp_supervisor._tool_servers(config, None))                                     # no gateway was started
        self.assertEqual([], acp_supervisor._tool_servers({**config, "inference_forward": None}, object()))  # the host network: no route is offered
        self.assertEqual([], acp_supervisor._tool_servers({"task_packet": {"task_id": "t"}, "inference_forward": bridge}, None))


class SecondRelayTests(Fixture):
    """Acceptance b: with a gateway socket the argument vector holds the second relay and its bind, the port is not the inference port, the host network is refused and the configuration carries the key."""

    def test_the_second_relay_is_chained_after_the_first_and_the_socket_is_bound_beside_the_inference_one(self) -> None:
        args = self.build(tool_gateway_socket=self.tools_socket).arguments
        triples = set(zip(args, args[1:], args[2:]))
        self.assertIn(("--ro-bind", str(self.tools_socket), RELAY_SANDBOX_TOOL_SOCKET), triples)
        self.assertIn(("--ro-bind", str(self.dir / "inf.sock"), RELAY_SANDBOX_SOCKET), triples)
        self.assertEqual(2, args.count(RELAY_SANDBOX_TOOL_SOCKET))      # (once as the bind's target, once as the second relay's upstream)
        separator = args.index("--")
        relay = (acp.RELAY_PYTHON, "-I", "-S", RELAY_SANDBOX_SCRIPT)
        self.assertEqual((*relay, "--listen-port", "8001", "--upstream", RELAY_SANDBOX_SOCKET, "--",
                          *relay, "--listen-port", str(TOOL_GATEWAY_PORT), "--upstream", RELAY_SANDBOX_TOOL_SOCKET, "--", "/opt/omp"), args[separator + 1:separator + 20])
        self.assertIn("--unshare-net", args)
        # nothing else about the launch moves: taking out the bind and the second relay gives exactly the launch without a gateway
        trimmed = list(args)
        second = trimmed.index(RELAY_SANDBOX_TOOL_SOCKET, trimmed.index(RELAY_SANDBOX_TOOL_SOCKET) + 1)
        del trimmed[second - 7:second + 2]
        first = trimmed.index(RELAY_SANDBOX_TOOL_SOCKET)
        del trimmed[first - 2:first + 1]
        self.assertEqual(list(self.build().arguments), trimmed)

    def test_the_tool_port_is_never_the_inference_port(self) -> None:
        self.assertNotEqual(8001, tool_gateway_port(8001))
        self.assertEqual(TOOL_GATEWAY_PORT + 1, tool_gateway_port(TOOL_GATEWAY_PORT))
        launch = self.build(tool_gateway_socket=self.tools_socket, inference_url=f"http://127.0.0.1:{TOOL_GATEWAY_PORT}/v1")
        ports = [launch.arguments[i + 1] for i, word in enumerate(launch.arguments) if word == "--listen-port"]
        self.assertEqual([str(TOOL_GATEWAY_PORT), str(TOOL_GATEWAY_PORT + 1)], ports)
        assert launch.inference_forward is not None
        self.assertEqual(TOOL_GATEWAY_PORT, launch.inference_forward["upstream_port"])      # (the inference port is what it was: only the gateway's port moved)

    def test_the_host_network_with_a_gateway_socket_is_refused_in_words(self) -> None:
        with self.assertRaises(PolicyBlocked) as caught:
            self.build(network="host", inference_url=None, forwarder_socket=None, tool_gateway_socket=self.tools_socket)
        self.assertIn("network-isolated", str(caught.exception))
        self.assertIn("omp_execution.network", str(caught.exception))

    def test_a_socket_path_that_is_relative_or_too_long_is_refused(self) -> None:
        for bad in (Path("tg.sock"), Path("/tmp") / ("a" * 110)):
            with self.assertRaises(PolicyBlocked):
                self.build(tool_gateway_socket=bad)

    def test_the_configuration_carries_exactly_the_one_section_the_supervisor_accepts(self) -> None:
        body = self.configuration(self.build(tool_gateway_socket=self.tools_socket), tool_gateway_socket=str(self.tools_socket))
        self.assertEqual({"socket_path": str(self.tools_socket)}, body["tool_gateway"])
        without = self.configuration(self.build())
        self.assertEqual({key: value for key, value in body.items() if key not in ("tool_gateway", "launch_arguments")}, {key: value for key, value in without.items() if key != "launch_arguments"})

    def test_the_servers_the_agent_is_told_of_are_one_http_entry_per_connection_sorted_by_id_with_no_header(self) -> None:
        self.assertEqual([{"type": "http", "name": "a-1", "url": f"http://127.0.0.1:{TOOL_GATEWAY_PORT}/mcp/a-1", "headers": []},
                          {"type": "http", "name": "b-2", "url": f"http://127.0.0.1:{TOOL_GATEWAY_PORT}/mcp/b-2", "headers": []}], tool_mcp_servers(["b-2", "a-1"], 8001))
        self.assertEqual(f"http://127.0.0.1:{TOOL_GATEWAY_PORT + 1}/mcp/c", tool_mcp_servers(["c"], TOOL_GATEWAY_PORT)[0]["url"])
        sent: list[bytes] = []
        driver = ACPStreamDriver(read=lambda: b'{"jsonrpc":"2.0","id":1,"result":{"sessionId":"s"}}\n', write=sent.append)
        driver.new_session(tool_mcp_servers(["b-2", "a-1"], 8001))
        self.assertEqual(["a-1", "b-2"], [item["name"] for item in json.loads(sent[0])["params"]["mcpServers"]])

    def test_the_supervisor_passes_the_servers_when_a_gateway_started_over_an_isolated_network(self) -> None:
        bridge = {"socket_path": "/x", "upstream_host": "127.0.0.1", "upstream_port": 8001}
        config = {"task_packet": packet(), "inference_forward": bridge}
        self.assertEqual(tool_mcp_servers([CONN], 8001), acp_supervisor._tool_servers(config, object()))
        self.assertEqual(f"http://127.0.0.1:{TOOL_GATEWAY_PORT}/mcp/{CONN}", acp_supervisor._tool_servers(config, object())[0]["url"])


class SupervisorChecksTests(Fixture):
    """The supervisor reads the configuration and the argument vector together: a gateway the sandbox cannot reach, or a bind with no gateway, stops the step before anything starts."""

    def load(self, body: dict[str, Any]) -> dict[str, Any]:
        path = self.dir / "supervisor.json"
        if path.exists():
            path.unlink()
        path.write_text(json.dumps(body))
        path.chmod(0o600)
        return acp_supervisor._load_config(path)

    def good(self, **extra: Any) -> dict[str, Any]:
        launch = self.build(tool_gateway_socket=self.tools_socket)
        return {**self.configuration(launch, tool_gateway_socket=str(self.tools_socket)), "task_packet": packet(), **extra}

    def test_a_consistent_configuration_loads(self) -> None:
        self.assertEqual({"socket_path": str(self.tools_socket)}, self.load(self.good())["tool_gateway"])

    def test_a_gateway_whose_socket_the_sandbox_does_not_bind_is_refused(self) -> None:
        body = self.good()
        body["tool_gateway"] = {"socket_path": str(self.dir / "other.sock")}
        with self.assertRaises(acp.ACPProtocolError) as caught:
            self.load(body)
        self.assertIn("do not bind that gateway's socket", str(caught.exception))
        plain = {**self.configuration(self.build()), "task_packet": packet(), "tool_gateway": {"socket_path": str(self.tools_socket)}}
        with self.assertRaises(acp.ACPProtocolError):
            self.load(plain)

    def test_a_bind_with_no_gateway_in_the_configuration_is_refused(self) -> None:
        body = self.good()
        del body["tool_gateway"]
        with self.assertRaises(acp.ACPProtocolError) as caught:
            self.load(body)
        self.assertIn("does not name", str(caught.exception))


class DispatchTests(AcpDispatchWorld):
    """The local dispatch names the gateway socket for a packet that froze callable connections and for no other (the real ``dispatch_task``, the supervisor start stood in for)."""

    def freeze_connections(self) -> None:
        inner = self.controller.create_attempt

        def create_with_connections(task_id: str) -> dict[str, Any]:
            frozen = inner(task_id)
            frozen["capabilities"] = capabilities()
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (json.dumps(frozen, sort_keys=True), frozen["attempt_id"]))
            return frozen

        self.controller.create_attempt = create_with_connections      # type: ignore[method-assign]

    def test_a_packet_that_froze_callable_connections_gets_the_second_relay_and_the_configuration_key(self) -> None:
        self.qualify()
        self.freeze_connections()
        config = self.supervisor_config(self.go())
        socket_path = str(Path(config["control_socket_path"]).parent / "tg.sock")
        self.assertEqual({"socket_path": socket_path}, config["tool_gateway"])
        arguments = config["launch_arguments"]
        self.assertIn(["--ro-bind", socket_path, RELAY_SANDBOX_TOOL_SOCKET], [arguments[i:i + 3] for i in range(len(arguments))])
        self.assertEqual(2, len([item for item in arguments if item == "--listen-port"]))

    def test_a_packet_with_none_is_dispatched_exactly_as_before(self) -> None:
        self.qualify()
        config = self.supervisor_config(self.go())
        self.assertNotIn("tool_gateway", config)
        self.assertNotIn(RELAY_SANDBOX_TOOL_SOCKET, config["launch_arguments"])
        self.assertEqual(1, len([item for item in config["launch_arguments"] if item == "--listen-port"]))


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real-sandbox check needs a working sandbox: {SANDBOX_PROBLEM}")
class RealSandboxTests(unittest.TestCase):
    """Acceptance c: in a real bubblewrap with an empty network namespace a fake agent posts ``tools/list`` to the relay port and gets the gateway's answer from a fake upstream; the inference relay still
    works beside it; and the sentinel key value is nowhere in the argument vector, the configuration or the environment."""

    SENTINEL = "sentinel-key-value-7f3a9c"
    AGENT = '''#!/usr/bin/python3
import json, socket, sys, urllib.request
result = {}
try:
    result["inference"] = urllib.request.urlopen("http://127.0.0.1:%(inference)d/v1/models", timeout=5).read().decode()
except Exception as exc:
    result["inference"] = "ERROR " + type(exc).__name__
try:
    request = urllib.request.Request("http://127.0.0.1:%(tools)d/mcp/%(cid)s", data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
    result["tools"] = json.loads(urllib.request.urlopen(request, timeout=10).read().decode())
except Exception as exc:
    result["tools"] = "ERROR " + type(exc).__name__ + " " + str(exc)
for name, port in (("other", %(other)d),):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        result[name] = "REACHABLE"
    except OSError as exc:
        result[name] = "UNREACHABLE " + type(exc).__name__
print(json.dumps(result))
'''

    def setUp(self) -> None:
        self.dir = short_directory(self).resolve()
        self.inference = FakeServer(b'{"data":[{"id":"fake-model"}]}')
        self.other = FakeServer(b"other")
        for server in (self.inference, self.other):
            self.addCleanup(server.close)
        self.addCleanup(self.stop)
        self.forwarder: InferenceForwarder | None = None
        self.gateway: ToolGateway | None = None
        (self.dir / "wt").mkdir()
        (self.dir / "wt" / "a.txt").write_text("x")
        (self.dir / "state").mkdir()
        (self.dir / "cfg").mkdir()
        self.upstream = FakeUpstream()
        self.admission = FakeAdmission()
        self.socket = self.dir / "tg.sock"

    def stop(self) -> None:
        for item in (self.gateway, self.forwarder):
            if item is not None:
                item.stop()

    def run_agent(self, *, connection: str = CONN) -> tuple[OMPACPLaunch, dict[str, Any]]:
        omp = self.dir / "omp"
        omp.write_text(self.AGENT % {"inference": self.inference.port, "tools": tool_gateway_port(self.inference.port), "cid": connection, "other": self.other.port})
        omp.chmod(0o755)
        launch = OMPACPLaunch.build(
            omp_executable=omp, worktree=self.dir / "wt", configuration_root=self.dir / "cfg", state_dir=self.dir / "state", model_identity="m", runtime_limit=30, read_scope=("*",),
            workspace_view=self.dir / "views" / "v", inference_url=f"http://127.0.0.1:{self.inference.port}/v1", forwarder_socket=self.dir / "inf.sock", tool_gateway_socket=self.socket)
        forward = launch.inference_forward
        assert forward is not None
        self.forwarder = InferenceForwarder(socket_path=forward["socket_path"], upstream_host=forward["upstream_host"], upstream_port=forward["upstream_port"]).start()
        self.gateway = ToolGateway(socket_path=str(self.socket), connections={CONN: (self.upstream, self.admission)}, secret_values=lambda: [self.SENTINEL]).start()
        completed = subprocess.run(launch.arguments, capture_output=True, text=True, timeout=60, env=launch.environment, check=False)
        self.assertEqual(0, completed.returncode, completed.stderr)
        return launch, json.loads(completed.stdout)

    def test_the_agent_reaches_the_gateway_through_the_second_relay_and_the_sentinel_is_nowhere_it_should_not_be(self) -> None:
        launch, seen = self.run_agent()
        self.assertEqual(["echo"], [tool["name"] for tool in seen["tools"]["result"]["tools"]], seen)      # the gateway's own answer, from the fake upstream
        self.assertEqual(1, self.upstream.list_calls)
        self.assertIn("fake-model", seen["inference"])                                                   # the inference relay still works beside it
        self.assertTrue(seen["other"].startswith("UNREACHABLE"), seen)                                    # and nothing else is reachable
        self.assertEqual(1, self.inference.hits)
        everything = json.dumps({"argv": launch.arguments, "environment": launch.environment, "forward": launch.inference_forward,
                                 "servers": tool_mcp_servers([CONN], self.inference.port),
                                 "config": supervisor_configuration(
                                     runner_id="r", database=str(self.dir / "db"), ledger=None, token_path=str(self.dir / "tok"), control_socket_path=str(self.dir / "c.sock"),
                                     worktree=str(self.dir / "wt"), worker_identity="w", model_identity="m", agent_executable=str(self.dir / "omp"), agent_version="v1", launch=launch,
                                     task_packet=packet(), agent_tool_sha256="a" * 64, tool_gateway_socket=str(self.socket))})
        self.assertNotIn(self.SENTINEL, everything)

    def test_a_connection_the_packet_did_not_freeze_is_not_found_through_the_relay(self) -> None:
        _launch, seen = self.run_agent(connection="not-frozen")
        self.assertTrue(seen["tools"].startswith("ERROR HTTPError"), seen)
        self.assertEqual(0, self.upstream.list_calls)


if __name__ == "__main__":
    unittest.main()
