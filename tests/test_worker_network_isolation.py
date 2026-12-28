"""FR-09: an OMP ACP worker runs in an empty network namespace whose only way out is its configured inference endpoint."""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch

from forgecommand import doctor
from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError, PolicyBlocked
from forgecommand import network_probe
from forgecommand.network_probe import NetworkProbeResult, probe_worker_network
from forgecommand.runtime import inference_relay
from forgecommand.runtime.acp import OMPACPLaunch, RELAY_PYTHON, RELAY_SANDBOX_SCRIPT, RELAY_SANDBOX_SOCKET
from forgecommand.runtime.acp_supervisor import _load_config
from forgecommand.runtime.inference_relay import BridgeError, InferenceForwarder
from tests.test_controller_lock_health import make_root

BWRAP = "/usr/bin/bwrap"
REAL_SANDBOX = os.environ.get("FORGECOMMAND_SANDBOX_NET_TESTS") == "1"


class FakeServer:
    """A loopback HTTP server that counts requests and answers with a fixed body."""

    def __init__(self, body: bytes) -> None:
        owner = self
        self.hits = 0

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                owner.hits += 1
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def short_directory(testcase: unittest.TestCase) -> Path:
    """Unix socket paths are limited to about 100 bytes, so these tests keep their directory short."""
    directory = Path(tempfile.mkdtemp(prefix="fcn-", dir="/tmp"))
    os.chmod(directory, 0o700)
    testcase.addCleanup(shutil.rmtree, directory, True)
    return directory


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class LaunchArgumentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = short_directory(self)
        self.worktree = self.dir / "wt"
        (self.worktree / "src").mkdir(parents=True)
        (self.worktree / "src" / "a.py").write_text("x\n")
        self.omp = self.dir / "omp"
        self.omp.write_text("binary")
        self.socket = self.dir / "inference.sock"

    def build(self, **overrides: object) -> OMPACPLaunch:
        arguments = dict(
            omp_executable=self.omp, worktree=self.worktree, configuration_root=self.dir / "cfg", state_dir=self.dir / "state",
            model_identity="example-harness/example-model-a", runtime_limit=60, read_scope=("src/**",), workspace_view=self.dir / "views" / "view-main",
            inference_url="http://127.0.0.1:8001/v1", forwarder_socket=self.socket,
        )
        arguments.update(overrides)
        return OMPACPLaunch.build(**arguments)  # type: ignore[arg-type]

    def test_the_isolated_launch_unshares_the_network_and_exposes_only_the_relay_and_its_socket(self) -> None:
        launch = self.build()
        args = launch.arguments
        self.assertIn("--unshare-net", args)
        self.assertLess(args.index("--unshare-net"), args.index("--cap-drop"))
        for namespace in ("--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup"):
            self.assertIn(namespace, args)
        triples = set(zip(args, args[1:], args[2:]))
        relay = str(Path(inference_relay.__file__).resolve())
        self.assertIn(("--ro-bind", relay, RELAY_SANDBOX_SCRIPT), triples)
        self.assertIn(("--ro-bind", str(self.socket), RELAY_SANDBOX_SOCKET), triples)
        self.assertNotIn("--share-net", args)
        # The worker's own command is exec'd by the relay, after the relay has bound the worker's configured port.
        separator = args.index("--")
        self.assertEqual((RELAY_PYTHON, "-I", "-S", RELAY_SANDBOX_SCRIPT, "--listen-port", "8001", "--upstream", RELAY_SANDBOX_SOCKET, "--", "/opt/omp"),
                         args[separator + 1:separator + 11])
        self.assertEqual("acp", args[-1])
        self.assertEqual({"socket_path": str(self.socket), "upstream_host": "127.0.0.1", "upstream_port": 8001}, launch.inference_forward)
        self.assertNotIn("8001", launch.environment.values())

    def test_the_host_network_is_kept_only_when_explicitly_configured(self) -> None:
        launch = self.build(network="host", inference_url=None, forwarder_socket=None)
        self.assertNotIn("--unshare-net", launch.arguments)
        self.assertNotIn(RELAY_SANDBOX_SCRIPT, launch.arguments)
        self.assertIsNone(launch.inference_forward)
        self.assertEqual("/opt/omp", launch.arguments[launch.arguments.index("--") + 1])

    def test_isolation_never_falls_back_to_the_host_network(self) -> None:
        for label, overrides in (
            ("no endpoint", {"inference_url": None}),
            ("no bridge socket", {"forwarder_socket": None}),
            ("remote endpoint", {"inference_url": "http://10.0.0.5:8001/v1"}),
            ("https endpoint", {"inference_url": "https://127.0.0.1:8001/v1"}),
            ("named host", {"inference_url": "http://localhost:8001/v1"}),
            ("no port", {"inference_url": "http://127.0.0.1/v1"}),
            ("relative socket", {"forwarder_socket": Path("inference.sock")}),
            ("long socket", {"forwarder_socket": self.dir / ("x" * 120)}),
            ("unknown mode", {"network": "bridge"}),
        ):
            with self.subTest(label), self.assertRaises(PolicyBlocked):
                self.build(**overrides)
        with patch("forgecommand.runtime.acp.RELAY_PYTHON", "/nonexistent/python3"), self.assertRaisesRegex(PolicyBlocked, "refusing to fall back"):
            self.build()

    def test_the_supervisor_accepts_only_a_well_formed_bridge(self) -> None:
        def write(forward: object) -> Path:
            path = self.dir / "supervisor.json"
            body = {key: "x" for key in ("runner_id", "database", "token_path", "control_socket_path", "prompt", "worktree", "worker_identity",
                                         "model_identity", "omp_executable", "omp_version", "agent_tool_sha256")}
            body.update({"launch_arguments": ["a"], "launch_environment": {}, "task_packet": {}, "inference_forward": forward})
            path.unlink(missing_ok=True)
            path.write_text(json.dumps(body))
            os.chmod(path, 0o600)
            return path

        good = {"socket_path": str(self.socket), "upstream_host": "127.0.0.1", "upstream_port": 8001}
        self.assertEqual(good, _load_config(write(good))["inference_forward"])
        self.assertIsNone(_load_config(write(None))["inference_forward"])
        for bad in ({"socket_path": "x"}, {**good, "extra": 1}, {**good, "upstream_port": "8001"}, {**good, "upstream_port": True}, "text"):
            with self.subTest(bad), self.assertRaises(Exception):
                _load_config(write(bad))


class BridgeBehaviourTests(unittest.TestCase):
    """The host forwarder and the in-sandbox relay, exercised against a fake HTTP server (no sandbox needed)."""

    def setUp(self) -> None:
        self.dir = short_directory(self)
        self.inference = FakeServer(b'{"data":[{"id":"fake-model"}]}')
        self.api = FakeServer(b'{"controller":"private projection"}')
        self.addCleanup(self.inference.close)
        self.addCleanup(self.api.close)
        self.socket = self.dir / "inference.sock"

    def forwarder(self, **kwargs: object) -> InferenceForwarder:
        forwarder = InferenceForwarder(socket_path=self.socket, upstream_host="127.0.0.1", upstream_port=self.inference.port, **kwargs)  # type: ignore[arg-type]
        forwarder.start()
        self.addCleanup(forwarder.stop)
        return forwarder

    def through_unix_socket(self, request: bytes) -> bytes:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(5)
        client.connect(str(self.socket))
        client.sendall(request)
        data = b""
        while chunk := client.recv(4096):
            data += chunk
        client.close()
        return data

    def test_the_forwarder_is_private_reaches_only_its_upstream_and_cleans_up(self) -> None:
        before = {thread.name for thread in threading.enumerate()}
        forwarder = self.forwarder()
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.socket).st_mode))
        reply = self.through_unix_socket(b"GET /v1/models HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        self.assertIn(b"fake-model", reply)
        self.assertEqual((1, 0), (self.inference.hits, self.api.hits))
        # Even a request that names the controller API's port reaches the configured inference server, not the API.
        self.through_unix_socket(f"GET /v1/models HTTP/1.0\r\nHost: 127.0.0.1:{self.api.port}\r\n\r\n".encode())
        self.assertEqual((2, 0), (self.inference.hits, self.api.hits))
        forwarder.stop()
        self.assertFalse(self.socket.exists())
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and {t.name for t in threading.enumerate() if t.name.startswith("inference-")} - before:
            time.sleep(0.05)
        self.assertEqual(set(), {t.name for t in threading.enumerate() if t.name.startswith("inference-")} - before)

    def test_the_forwarder_refuses_any_other_destination_and_unsafe_paths(self) -> None:
        for host in ("10.0.0.5", "localhost", "0.0.0.0", "::1", "example.com"):
            with self.subTest(host), self.assertRaises(BridgeError):
                InferenceForwarder(socket_path=self.socket, upstream_host=host, upstream_port=8001)
        for port in (0, 70000, True, "8001"):
            with self.subTest(port), self.assertRaises(BridgeError):
                InferenceForwarder(socket_path=self.socket, upstream_host="127.0.0.1", upstream_port=port)  # type: ignore[arg-type]
        with self.assertRaises(BridgeError):
            InferenceForwarder(socket_path="relative.sock", upstream_host="127.0.0.1", upstream_port=8001)
        with self.assertRaises(BridgeError):
            InferenceForwarder(socket_path=str(self.dir / ("x" * 120)), upstream_host="127.0.0.1", upstream_port=8001)
        self.socket.write_text("in the way")
        with self.assertRaisesRegex(BridgeError, "already exists"):
            InferenceForwarder(socket_path=self.socket, upstream_host="127.0.0.1", upstream_port=8001).start()
        self.assertEqual("in the way", self.socket.read_text())

    def test_connections_beyond_the_cap_are_closed(self) -> None:
        self.forwarder(max_connections=2)
        held = []
        try:
            for _ in range(2):
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.connect(str(self.socket))
                held.append(client)
            time.sleep(0.3)
            extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            extra.settimeout(5)
            extra.connect(str(self.socket))
            try:
                self.assertEqual(b"", extra.recv(10))
            finally:
                extra.close()
        finally:
            for client in held:
                client.close()

    def test_the_in_sandbox_relay_keeps_the_configured_loopback_url_and_exits_with_the_worker(self) -> None:
        self.forwarder()
        port = free_port()
        client_code = (
            "import urllib.request,sys;"
            f"print(urllib.request.urlopen('http://127.0.0.1:{port}/v1/models', timeout=5).read().decode())"
        )
        completed = subprocess.run(
            [sys.executable, "-I", "-S", inference_relay.__file__, "--listen-port", str(port), "--upstream", str(self.socket), "--", sys.executable, "-c", client_code],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIn("fake-model", completed.stdout)
        self.assertEqual((1, 0), (self.inference.hits, self.api.hits))
        # The worker command has exited, so the relay it started must stop answering on that port.
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            except OSError:
                break
            time.sleep(0.2)
        else:
            self.fail("the relay outlived the worker command")

    def test_the_relay_needs_an_absolute_command_and_a_port(self) -> None:
        with self.assertRaises(BridgeError):
            inference_relay.run_relay(listen_port=free_port(), upstream_socket="/x", command=["relative"])
        with contextlib.redirect_stderr(io.StringIO()) as messages:
            self.assertEqual(2, inference_relay.main(["--listen-port", "0", "--upstream", "/x", "--", "/bin/true"]))
            self.assertEqual(2, inference_relay.main(["--listen-port", str(free_port()), "--upstream", "/x", "--", "relative"]))
        self.assertIn("absolute command", messages.getvalue())


@unittest.skipUnless(REAL_SANDBOX, "set FORGECOMMAND_SANDBOX_NET_TESTS=1 to run the real bubblewrap isolation proof")
@unittest.skipUnless(os.path.exists(BWRAP), "bubblewrap is not installed")
class RealSandboxIsolationTests(unittest.TestCase):
    """Opt-in: the real sandbox cannot reach the API port and can reach exactly the inference port."""

    PROBE = '''#!/usr/bin/python3
import json, socket, sys, urllib.request
result = {}
try:
    result["inference"] = urllib.request.urlopen("http://127.0.0.1:%(inference)d/v1/models", timeout=5).read().decode()
except Exception as exc:
    result["inference"] = "ERROR " + type(exc).__name__
for name, port in (("api", %(api)d), ("other", %(other)d)):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        result[name] = "REACHABLE"
    except OSError as exc:
        result[name] = "UNREACHABLE " + type(exc).__name__
try:
    socket.create_connection(("192.0.2.1", 80), timeout=2).close()
    result["external"] = "REACHABLE"
except OSError as exc:
    result["external"] = "UNREACHABLE " + type(exc).__name__
print(json.dumps(result))
'''

    def setUp(self) -> None:
        self.dir = short_directory(self)
        self.inference = FakeServer(b'{"data":[{"id":"fake-model"}]}')
        self.api = FakeServer(b'{"controller":"private projection"}')
        self.other = FakeServer(b"other")
        for server in (self.inference, self.api, self.other):
            self.addCleanup(server.close)
        self.worktree = self.dir / "wt"
        self.worktree.mkdir()
        (self.worktree / "a.txt").write_text("x")
        (self.dir / "state").mkdir()
        (self.dir / "cfg").mkdir()
        self.omp = self.dir / "omp"
        self.omp.write_text(self.PROBE % {"inference": self.inference.port, "api": self.api.port, "other": self.other.port})
        self.omp.chmod(0o755)

    def run_launch(self, launch: OMPACPLaunch) -> subprocess.CompletedProcess[str]:
        forward = launch.inference_forward
        context = InferenceForwarder(socket_path=forward["socket_path"], upstream_host=forward["upstream_host"], upstream_port=forward["upstream_port"]) if forward else None
        try:
            if context is not None:
                context.start()
            return subprocess.run(launch.arguments, capture_output=True, text=True, timeout=60, env=launch.environment)
        finally:
            if context is not None:
                context.stop()

    def test_the_sandboxed_worker_reaches_only_the_inference_port(self) -> None:
        launch = OMPACPLaunch.build(
            omp_executable=self.omp, worktree=self.worktree, configuration_root=self.dir / "cfg", state_dir=self.dir / "state", model_identity="m",
            runtime_limit=30, read_scope=("*",), workspace_view=self.dir / "views" / "view-iso", inference_url=f"http://127.0.0.1:{self.inference.port}/v1", forwarder_socket=self.dir / "inference.sock",
        )
        completed = self.run_launch(launch)
        self.assertEqual(0, completed.returncode, completed.stderr)
        seen = json.loads(completed.stdout)
        self.assertIn("fake-model", seen["inference"])
        self.assertTrue(seen["api"].startswith("UNREACHABLE"), seen)
        self.assertTrue(seen["other"].startswith("UNREACHABLE"), seen)
        self.assertTrue(seen["external"].startswith("UNREACHABLE"), seen)
        self.assertEqual((1, 0, 0), (self.inference.hits, self.api.hits, self.other.hits))

    def test_the_host_network_mode_can_reach_the_api_port_which_is_what_isolation_removes(self) -> None:
        launch = OMPACPLaunch.build(
            omp_executable=self.omp, worktree=self.worktree, configuration_root=self.dir / "cfg", state_dir=self.dir / "state", model_identity="m",
            runtime_limit=30, read_scope=("*",), workspace_view=self.dir / "views" / "view-host", network="host",
        )
        completed = self.run_launch(launch)
        self.assertEqual(0, completed.returncode, completed.stderr)
        seen = json.loads(completed.stdout)
        self.assertEqual("REACHABLE", seen["api"])  # the control: the probe really can connect when the namespace is shared


class ConfigurationAndDoctorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = make_root(Path(self.temp.name))

    def configure(self, **execution: object) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body["omp_execution"].update(execution)
        path.write_text(json.dumps(body))

    def test_network_defaults_to_isolated_and_accepts_only_the_two_documented_values(self) -> None:
        self.assertEqual("isolated", Settings.from_root(self.root).omp_execution_network)
        self.configure(network="host")
        self.assertEqual("host", Settings.from_root(self.root).omp_execution_network)
        for bad in ("bridge", "", None, True, "ISOLATED"):
            self.configure(network=bad)
            with self.subTest(bad), self.assertRaisesRegex(ConfigurationError, "omp_execution.network must be"):
                Settings.from_root(self.root)

    def test_doctor_explains_the_worker_network_in_plain_language_and_fails_closed(self) -> None:
        def item(report: dict) -> dict:
            return next(check for check in report["checks"] if check["check_id"] == "sandbox.worker_network")

        # The probe itself is exercised for real in NetworkProbeTests; here only the doctor's wording and status mapping are under test.
        verified = NetworkProbeResult(True, "verified", 0.04, {"relayed": True, "other_port_reachable": False})
        with patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")), \
             patch("forgecommand.network_probe.probe_worker_network", return_value=verified):
            healthy = item(doctor.run_doctor_read_only(self.root))
        self.assertEqual("HEALTHY", healthy["status"])
        # G1: the message states what was verified (it used to claim reachability it never tested).
        self.assertIn("verified just now", healthy["reason"])
        self.assertIn("only through the inference relay", healthy["reason"])
        self.assertTrue(healthy["evidence"]["probe"]["verified"])
        failed = NetworkProbeResult(False, "a worker sandbox could reach a loopback port it should not be able to reach", 0.05, {"relayed": True, "other_port_reachable": True})
        with patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts")), \
             patch("forgecommand.network_probe.probe_worker_network", return_value=failed):
            unproven = item(doctor.run_doctor_read_only(self.root))
        self.assertEqual("DEGRADED", unproven["status"])
        self.assertIn("could not be verified", unproven["reason"])
        self.assertIn("could reach a loopback port it should not", unproven["reason"])
        with patch("forgecommand.verification.probe_check_sandbox", return_value=(False, "bubblewrap cannot create its sandbox here: no user namespaces")):
            blocked = item(doctor.run_doctor_read_only(self.root))
        self.assertEqual("DEGRADED", blocked["status"])
        self.assertIn("will not fall back to the host network", blocked["reason"])
        self.assertFalse(blocked["evidence"]["sandbox_available"])
        self.configure(network="host")
        host = item(doctor.run_doctor_read_only(self.root))
        self.assertEqual("DEGRADED", host["status"])
        self.assertIn("share the host network", host["reason"])
        self.assertIn('"isolated"', host["remediation"])


class NetworkProbeTests(unittest.TestCase):
    """The doctor's probe against real bubblewrap (skipped where the sandbox cannot start), plus its negative control."""

    def setUp(self) -> None:
        from forgecommand.verification import probe_check_sandbox
        available, detail = probe_check_sandbox()
        if not available:
            self.skipTest(f"bubblewrap sandbox unavailable: {detail}")
        # A private temp root, so a probe run by another test process at the same time cannot show up here.
        private = tempfile.mkdtemp(prefix="fc-probe-test-root-")
        self.addCleanup(shutil.rmtree, private, ignore_errors=True)
        tempdir = patch.object(tempfile, "tempdir", private)
        tempdir.start()
        self.addCleanup(tempdir.stop)
        self.before = self.temp_entries()

    @staticmethod
    def temp_entries() -> set[str]:
        return {name for name in os.listdir(tempfile.gettempdir()) if name.startswith("fc-netprobe-")}

    def test_isolated_sandbox_reaches_the_listener_only_through_the_relay_and_nothing_else(self) -> None:
        started = time.monotonic()
        result = probe_worker_network()
        self.assertTrue(result.verified, result)
        self.assertEqual({"relayed": True, "other_port_reachable": False}, result.evidence)
        self.assertLess(time.monotonic() - started, 2.0, "the probe is bounded to about two seconds")
        self.assertEqual(self.before, self.temp_entries(), "the probe's scratch directory is removed")

    def test_the_probe_detects_a_shared_network_namespace(self) -> None:
        """Negative control: with the namespace and relay removed the client reaches the second port, and the probe says so."""
        shared = ((), (), ())
        with patch.object(OMPACPLaunch, "isolated_network_parts", staticmethod(lambda bridge, relay: shared)):
            result = probe_worker_network()
        self.assertFalse(result.verified)
        self.assertTrue(result.evidence["other_port_reachable"])
        self.assertIn("could reach a loopback port it should not", result.detail)

    def test_a_broken_relay_is_reported_not_raised(self) -> None:
        with patch.object(network_probe.InferenceForwarder, "start", side_effect=BridgeError("socket path is taken")):
            result = probe_worker_network()
        self.assertFalse(result.verified)
        self.assertIn("could not run", result.detail)
        self.assertEqual(self.before, self.temp_entries())

    def test_a_hung_sandbox_is_stopped_at_the_bound(self) -> None:
        with patch.object(network_probe, "PROBE_TIMEOUT_SECONDS", 0.3), \
             patch.object(network_probe, "_CLIENT", "import time\ntime.sleep(30)\n"):
            started = time.monotonic()
            result = probe_worker_network()
        self.assertLess(time.monotonic() - started, 3.0)
        self.assertFalse(result.verified)
        self.assertIn("did not finish", result.detail)

    def test_no_process_or_listener_is_left_behind(self) -> None:
        import threading as _threading
        threads_before = {t.name for t in _threading.enumerate()}
        probe_worker_network()
        time.sleep(0.2)
        leftovers = {t.name for t in _threading.enumerate()} - threads_before
        self.assertEqual(set(), {name for name in leftovers if name.startswith(("forgecommand-network-probe", "inference-"))})


if __name__ == "__main__":
    unittest.main()
