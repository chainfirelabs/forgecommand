"""FC-20.4b3b: the ACP supervisor starts the tool gateway for an attempt whose packet froze callable tool connections (contract FC-20.4b rules 4, 10 and 11).

Three layers: ``start_tool_gateway`` on a real migrated database with a fake upstream; the supervisor's configuration checks; and the real ``run()`` of the supervisor (in this process, so the
upstream seam can be replaced) against the fake agent program in the real sandbox (skipped, in words, where no sandbox can start).  Nothing here uses a network: the gateway's socket is a Unix socket
in a private temporary folder, and no test names the live controller's port.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import types
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path
from typing import Any

from forgecommand import settings_store as settings_module
from forgecommand import skill_assignments, skill_loading, skill_store
from forgecommand import tool_gateway_wiring as wiring
from forgecommand.database import Database
from forgecommand.errors import ValidationFailure
from forgecommand.runtime import acp_supervisor
from forgecommand.runtime.acp import ACPProcessRunner, ACPProtocolError, OMPACPLaunch, ProcessIdentity, RuntimeRunStore, process_identity, supervisor_configuration
from forgecommand.runtime.tool_gateway import WORDS_REFUSED, ToolGateway, UpstreamError
from forgecommand.skill_loading import url_digest
from forgecommand.tool_gateway_authority import REASON_CLOUD_REFUSED, FrozenConnection, key_digest
from tests import fast_fixtures
from tests.test_acp_supervisor_process import FAKE_AGENT, SANDBOX_PROBLEM
from tests.test_tool_gateway import exchange, message, request_bytes

TASK, ATTEMPT, RUNNER, CONN, PROJECT = "task", "attempt", "runner-gw", "conn-1", "repo"
URL = "https://tools.example.test/mcp"
CONTEXT = {"project": PROJECT, "role": "worker", "account": None, "agent": None}
ENTRY = {"id": CONN, "name": "Tools", "owner": "ac-0123456789abcdef", "scope": "deployment", "kind": "external-http", "url": URL, "auth_key": None,
         "declared_tools": ["echo", "write"], "read_only_tools": ["echo"], "status": "enabled"}
ALLOW = {"subject": f"mcp:{CONN}", "target": "deployment", "effect": "allow"}
LISTING = [{"name": "echo", "description": "Echo.", "inputSchema": {"type": "object"}}, {"name": "write", "description": "Write.", "inputSchema": {"type": "object"}}]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def capabilities(*, url: str = URL, key: str | None = None, tools: list[str] | None = None) -> dict[str, Any]:
    """The block ``freeze`` records for the seeded connection (digests only)."""
    return {"version": 1, "skills": [], "connections": [{"id": CONN, "name": "Tools", "reason": "assigned", "loaded": False, "status": "not_loaded", "url_digest": url_digest(url),
                                                       "kind": "external-http", "key_digest": key_digest(key), "tools": tools or ["echo"]}],
            "contexts": [dict(CONTEXT)], "account_unknown": False}


def packet(**extra: Any) -> dict[str, Any]:
    return {"task_id": TASK, "attempt_id": ATTEMPT, "repository_id": PROJECT, "capabilities": capabilities(), **extra}


class FakeUpstream:
    """The tool server: it records what reaches it."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.listed = 0

    def list_tools(self) -> list[dict[str, Any]]:
        self.listed += 1
        return [dict(item) for item in LISTING]

    def call(self, name: str, arguments: dict[str, Any], *, timeout: float) -> dict[str, Any]:     # noqa: ARG002
        self.calls.append((name, arguments))
        return {"content": [{"type": "text", "text": "echoed"}], "isError": False}


class World(unittest.TestCase):
    """A migrated controller database with one running attempt and one enabled, assigned, marked tool connection."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="fc-gw-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.root.chmod(0o700)
        self.database_path = self.root / "controller.sqlite3"
        self.database = Database(self.database_path)
        self.database.migrate()
        self.upstream = FakeUpstream()
        self.socket = str(self.root / "tools.sock")
        with self.database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES('p','1','p1','{}','now')")
            connection.execute("""INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,
                                  network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                               (PROJECT, "1", "github", "o", "none", "none", str(self.root), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,current_attempt,created_at,updated_at) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (TASK, PROJECT, "RUNNING", "o", "LOW", "none", '["src/**"]', "[]", 1, "now", "now"))
            connection.execute("""INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                                  VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (ATTEMPT, TASK, 1, "dispatch", "a" * 40, str(self.root / "result.json"), "{}", "v", "p1", "1.0", "RUNNING"))
        self.put_settings([ENTRY])
        self.patch = unittest.mock.patch.object(wiring, "upstream_binding", lambda frozen, *_: (self.upstream, True, ()))
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def put_settings(self, connections: list[dict[str, Any]]) -> None:
        document = settings_module.defaults()
        document[settings_module.MCP_CONNECTIONS] = skill_store.canonical_connections(connections)
        document[settings_module.SKILL_ASSIGNMENTS] = skill_assignments.canonical_assignments([ALLOW])
        text = json.dumps(document, sort_keys=True, separators=(",", ":"))
        with closing(sqlite3.connect(self.database_path, timeout=20, isolation_level=None)) as c:
            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM controller_settings_versions WHERE version<500").fetchone()[0]
            c.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(?,?,?,?,?,?,?)",
                      (version, text, settings_module.digest_of_values(document), version - 1, "now", "test", "test"))

    def rows(self) -> list[tuple]:
        return [tuple(row) for row in self.database.query("SELECT kind,method,tool,code FROM tool_gateway_calls ORDER BY sequence_id")]

    def rpc(self, method: str, params: Any = None) -> dict[str, Any]:
        reply = exchange(self.socket, request_bytes(CONN, message(method, params)))
        self.assertEqual(200, reply.status, reply.body)
        return reply.json()

    def call_echo(self) -> dict[str, Any]:
        return self.rpc("tools/call", {"name": "echo", "arguments": {"text": "hi"}})["result"]

    def config(self, **extra: Any) -> dict[str, Any]:
        return {"runner_id": RUNNER, "tool_gateway": {"socket_path": self.socket}, "task_packet": packet(), **extra}


class StartToolGatewayTests(World):
    def start(self, alive: Any = lambda: True, **extra: Any) -> ToolGateway:
        gateway = wiring.start_tool_gateway(self.config(**extra), self.database, alive)
        self.assertIsNotNone(gateway)
        self.addCleanup(gateway.stop)
        return gateway

    def test_a_marked_tool_is_listed_and_one_call_reaches_the_upstream_exactly_once_with_started_and_ended_rows(self) -> None:
        self.start()
        self.assertEqual(["echo"], [tool["name"] for tool in self.rpc("tools/list")["result"]["tools"]])
        self.assertEqual({"content": [{"type": "text", "text": "echoed"}], "isError": False}, self.call_echo())
        self.assertEqual([("echo", {"text": "hi"})], self.upstream.calls)
        self.assertEqual([("STARTED", "tools/list", None, None), ("ENDED", "tools/list", None, "ok"), ("STARTED", "tools/call", "echo", None), ("ENDED", "tools/call", "echo", "ok")], self.rows())

    def test_a_packet_with_no_callable_connection_starts_nothing(self) -> None:
        for block in (None, {"version": 1, "skills": [], "connections": [{"id": CONN, "name": "Tools", "loaded": False, "status": "not_loaded"}]}):
            with self.subTest(block=block):
                config = self.config(task_packet={"task_id": TASK, "attempt_id": ATTEMPT, "repository_id": PROJECT, "capabilities": block})
                self.assertIsNone(wiring.start_tool_gateway(config, self.database, lambda: True))
                self.assertFalse(os.path.lexists(self.socket))

    def test_a_missing_or_empty_identity_raises_and_starts_nothing(self) -> None:
        for key in ("task_id", "attempt_id", "repository_id"):
            for value in (None, ""):
                with self.subTest(key=key, value=value):
                    broken = packet()
                    broken.pop(key)
                    if value is not None:
                        broken[key] = value
                    with self.assertRaises(ValidationFailure):
                        wiring.start_tool_gateway(self.config(task_packet=broken), self.database, lambda: True)
                    self.assertFalse(os.path.lexists(self.socket))
        with self.assertRaises(ValidationFailure):
            wiring.start_tool_gateway(self.config(runner_id=""), self.database, lambda: True)
        with self.assertRaises(ValidationFailure):
            wiring.start_tool_gateway(self.config(task_packet={**packet(), "capabilities": {**capabilities(), "contexts": []}}), self.database, lambda: True)
        self.assertFalse(os.path.lexists(self.socket))

    def test_the_project_is_the_tasks_own_repository(self) -> None:
        """A cloud target is judged for the task's repository: with the cloud setting off the call is refused and nothing is sent, and the refusal is a row."""
        with unittest.mock.patch.object(wiring, "upstream_binding", lambda frozen, *_: (self.upstream, False, ())):
            self.start()
            result = self.call_echo()
        self.assertTrue(result["isError"], result)
        self.assertEqual([], self.upstream.calls)
        self.assertEqual([("REFUSED", "tools/call", "echo", "cloud_refused")], self.rows())
        with unittest.mock.patch.object(wiring, "upstream_binding", lambda frozen, *_: (self.upstream, False, ())), unittest.mock.patch("forgecommand.tool_gateway_authority.CloudAccess") as access:
            access.return_value.decision.return_value.allowed = False
            self.call_echo()
        self.assertEqual(((PROJECT,), {"task_id": TASK}), (access.return_value.decision.call_args.args, access.return_value.decision.call_args.kwargs))

    def test_the_default_binding_makes_a_call_a_tool_error_with_a_row_and_nothing_raises(self) -> None:
        self.patch.stop()
        self.addCleanup(self.patch.start)
        upstream, is_local, secrets = wiring.upstream_binding(FrozenConnection(url_digest(URL), "external-http", None))
        self.assertIsInstance(upstream, wiring.UnavailableUpstream)
        self.assertEqual((False, ()), (is_local, tuple(secrets)))
        with self.assertRaises(UpstreamError):
            upstream.list_tools()
        with self.assertRaises(UpstreamError):
            upstream.call("echo", {}, timeout=1.0)
        # (the default is not local, so the cloud decision applies: allow it for this project so that the call reaches the upstream and fails there)
        with unittest.mock.patch("forgecommand.tool_gateway_authority.CloudAccess") as access:
            access.return_value.decision.return_value.allowed = True
            self.start()
            result = self.call_echo()
            listed = self.rpc("tools/list")
        self.assertTrue(result["isError"], result)
        self.assertEqual(("STARTED", "tools/call", "echo", None), self.rows()[0])
        self.assertEqual(("ENDED", "tools/call", "echo", "upstream_error"), self.rows()[1])
        self.assertIn("error", listed)        # (a list from a server that cannot be reached is answered in fixed words, and recorded; nothing raised and the gateway still serves)
        self.assertEqual("upstream_error", self.rows()[-1][3])
        self.assertEqual(4, len(self.rows()))

    def test_a_session_that_is_not_alive_refuses_and_nothing_is_sent(self) -> None:
        alive = {"value": False}
        self.start(lambda: alive["value"])
        self.assertTrue(self.call_echo()["isError"])
        self.assertEqual([], self.upstream.calls)
        self.assertEqual([("REFUSED", "tools/call", "echo", "session_ended")], self.rows())
        alive["value"] = True
        self.assertFalse(self.call_echo()["isError"])
        self.assertEqual(1, len(self.upstream.calls))

    def test_the_authority_is_the_real_one_and_a_stopped_task_refuses(self) -> None:
        self.start()
        with self.database.transaction() as connection:
            connection.execute("UPDATE tasks SET state='CANCELED' WHERE task_id=?", (TASK,))
        self.assertTrue(self.call_echo()["isError"])
        self.assertEqual([], self.upstream.calls)
        self.assertEqual([("REFUSED", "tools/call", "echo", "attempt_stopped")], self.rows())

    def test_the_binding_is_given_digests_only(self) -> None:
        seen: list[Any] = []

        def binding(frozen: FrozenConnection, *_: Any) -> tuple[Any, bool, tuple[str, ...]]:
            seen.append(frozen)
            return self.upstream, True, ()

        with unittest.mock.patch.object(wiring, "upstream_binding", binding):
            self.start()
        self.assertEqual([FrozenConnection(url_digest(URL), "external-http", None)], seen)

    def test_late_session_is_false_until_bound_then_follows_the_session(self) -> None:
        late = wiring.LateSession()
        self.assertFalse(late())
        state = {"alive": True}
        late.bind(lambda: state["alive"])
        self.assertTrue(late())
        state["alive"] = False
        self.assertFalse(late())
        late.bind(lambda: "yes")         # (anything but True is not alive)
        self.assertFalse(late())
        late.bind(lambda: 1 / 0)
        with self.assertRaises(ZeroDivisionError):      # (the authority turns a raising session into a refusal; the late session adds no catch of its own)
            late()


class ConfigTests(unittest.TestCase):
    BASE = {"runner_id": "r", "database": "/x", "token_path": "/t", "control_socket_path": "/c", "prompt": "p", "worktree": "/w", "worker_identity": "w", "model_identity": "m",
            "omp_executable": "/o", "omp_version": "v", "agent_tool_sha256": "a" * 64, "launch_arguments": ["a"], "launch_environment": {}, "task_packet": packet()}

    def load(self, **extra: Any) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "supervisor.json"
            fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.write(fd, json.dumps({**self.BASE, **extra}).encode())
            os.close(fd)
            return acp_supervisor._load_config(path)

    def refused(self, words: str, **extra: Any) -> None:
        with self.assertRaisesRegex(ACPProtocolError, words):
            self.load(**extra)

    def test_no_key_is_exactly_the_configuration_as_it_was(self) -> None:
        loaded = self.load()
        self.assertEqual(self.BASE, loaded)
        self.assertNotIn("tool_gateway", loaded)
        self.assertEqual(self.BASE, self.load(task_packet=self.BASE["task_packet"]))
        # a packet that froze connections and a configuration with no key: no gateway, no refusal (the blocked path is a later slice)
        self.assertNotIn("tool_gateway", self.load(task_packet=packet()))

    def test_a_well_formed_key_is_accepted(self) -> None:
        self.assertEqual({"socket_path": "/tmp/a.sock"}, self.load(tool_gateway={"socket_path": "/tmp/a.sock"})["tool_gateway"])
        self.assertEqual({"socket_path": "/" + "a" * 102}, self.load(tool_gateway={"socket_path": "/" + "a" * 102})["tool_gateway"])

    def test_a_malformed_key_is_refused_in_words(self) -> None:
        for bad in (None, "/tmp/a.sock", [], {}, {"socket_path": "/tmp/a.sock", "extra": 1}, {"socket_path": ""}, {"socket_path": "a.sock"}, {"socket_path": "tmp/a.sock"}, {"socket_path": 7},
                    {"socket_path": None}, {"socket_path": "/tmp/\0a"}, {"socket_path": "/" + "a" * 103}, {"path": "/tmp/a.sock"}):
            with self.subTest(bad=bad):
                self.refused("invalid tool gateway", tool_gateway=bad)

    def test_a_worker_ledger_or_a_pod_only_runtime_is_refused(self) -> None:
        good = {"socket_path": "/tmp/a.sock"}
        self.refused("cannot give the agent a route", tool_gateway=good, ledger="worker")
        self.refused("cannot give the agent a route", tool_gateway=good, isolation="pod-only", ledger="worker", pod_only_nonce_sha256="n")

    def test_a_packet_that_froze_nothing_to_load_is_refused(self) -> None:
        good = {"socket_path": "/tmp/a.sock"}
        for block in (None, {"version": 1, "skills": [], "connections": []}, {"version": 1, "skills": [], "connections": [{"id": CONN, "name": "Tools"}]}):
            with self.subTest(block=block):
                self.refused("nothing to load", tool_gateway=good, task_packet={**packet(), "capabilities": block})
        self.refused("nothing to load", tool_gateway=good, task_packet={"task_id": TASK})
        self.refused("cannot be read", tool_gateway=good, task_packet={**packet(), "capabilities": {"version": 1, "connections": [{"id": CONN, "url_digest": "x"}]}})


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real supervisor test needs a working sandbox: {SANDBOX_PROBLEM}")
class RunTests(World):
    """The real ``run()``, in this process (so the upstream seam can be replaced), with the fake agent program in the real sandbox.  The agent has no route to the gateway yet (a later slice); the
    test is the client."""

    RESULT = {
        "schema_version": "1.0", "task_id": TASK, "attempt_id": ATTEMPT, "dispatch_id": "dispatch", "status": "NO_CHANGE", "summary": "", "base_sha": "a" * 40,
        "result_commit_sha": "", "changed_files": [], "diffstat": "", "tests_run": [], "checks_run": [], "test_results": {}, "check_results": {}, "blockers": [],
        "assumptions": [], "warnings": [], "resource_usage": {}, "worker_identity": "worker", "model_identity": "example-model", "worker_configuration": {},
        "task_template_version": "1.0", "controller_version": "v", "policy_version": "p1", "started_at": "now", "completed_at": "",
    }

    def setUp(self) -> None:
        super().setUp()
        self.worktree = self.root / "work"
        (self.worktree / "src").mkdir(parents=True)
        (self.worktree / "README.md").write_text("readme\n")
        self.agent = self.root / "agent-program"
        shutil.copyfile(FAKE_AGENT, self.agent)
        self.agent.chmod(0o755)
        for name in ("config", "state"):
            (self.root / name).mkdir()
        self.runner_dir = self.root / "run"
        self.runner_dir.mkdir(mode=0o700)
        self.socket = str(self.runner_dir / "tools.sock")
        self.token = os.urandom(32)
        self.outcome: list[int] = []
        self.thread: threading.Thread | None = None
        self.addCleanup(self.finish)

    def finish(self) -> None:
        if self.thread is not None and self.thread.is_alive():
            self.thread.join(timeout=5)

    def prepare(self, objective: str, *, gateway: Any = "default", task_packet: dict[str, Any] | None = None) -> dict[str, Any]:
        body = {
            **packet(), "dispatch_id": "dispatch", "base_sha": "a" * 40, "objective": objective, "acceptance_criteria": ["the file exists"], "allowed_write_scope": ["src/**"],
            "read_scope": ["README.md", "src/**"], "required_checks": [], "prohibited_actions": [], "result_path": str(self.root / "result.json"),
            "result_agent_path": "/workspace/.herdr-result.json", "result_template": dict(self.RESULT), "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0"}
        body.update(task_packet or {})
        launch = OMPACPLaunch.build(omp_executable=self.agent, worktree=self.worktree, configuration_root=self.root / "config", state_dir=self.root / "state", model_identity="example-model",
                                    runtime_limit=60, read_scope=body["read_scope"], write_scope=body["allowed_write_scope"], workspace_view=self.root / "view", network="host")
        token_path = self.runner_dir / "token"
        token_path.write_bytes(self.token)
        token_path.chmod(0o600)
        self.control = self.runner_dir / "control.sock"
        config = supervisor_configuration(
            runner_id=RUNNER, database=str(self.database_path), ledger=None, token_path=str(token_path), control_socket_path=str(self.control), worktree=str(self.worktree),
            worker_identity="worker", model_identity="example-model", agent_executable=str(self.agent), agent_version="omp/18.0.6", launch=launch, task_packet=body)
        if gateway == "default":
            gateway = {"socket_path": self.socket}
        if gateway is not None:
            config["tool_gateway"] = gateway
        self.config = config
        self.config_path = self.runner_dir / "supervisor.json"
        fd = os.open(self.config_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(config, handle)
        store = RuntimeRunStore(self.database)
        store.prepare(runner_id=RUNNER, task_id=TASK, attempt_id=ATTEMPT, dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        self.assertTrue(store.transition(RUNNER, "PREPARED", "STARTING", evidence={"launch_intent": True}))
        return body

    def begin(self) -> None:
        self.thread = threading.Thread(target=lambda: self.outcome.append(acp_supervisor.run(self.config_path)), name="supervisor-under-test", daemon=True)
        self.thread.start()

    def run_row(self) -> dict[str, Any]:
        return dict(self.database.query("SELECT * FROM runtime_runs WHERE runner_id=?", (RUNNER,))[0])

    def wait_for(self, condition: Any, what: str, timeout: float = 60.0) -> Any:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = condition()
            if value:
                return value
            time.sleep(0.05)
        self.fail(f"timed out waiting for {what}; the run is {self.run_row()['state']}; outcome {self.outcome}")

    def wait_done(self) -> int:
        assert self.thread is not None
        self.thread.join(timeout=90)
        self.assertFalse(self.thread.is_alive(), "the supervisor did not finish")
        return self.outcome[0]

    def cancel(self) -> None:
        row = self.run_row()
        identity = ProcessIdentity(pid=row["pid"], boot_id=row["boot_id"], start_ticks=row["process_start_ticks"])
        self.assertEqual(identity, process_identity(os.getpid()))
        try:
            ACPProcessRunner.request_control(path=self.control, token=self.token, runner_id=RUNNER, expected=identity, operation="cancel", timeout_seconds=20)
        except Exception:      # noqa: BLE001 - the supervisor may close the socket as it shuts down; the durable facts are the proof
            pass

    # ------------------------------------------------------------------ B: while the agent runs, a client gets tools/list and one call that reaches the upstream once
    def test_while_the_agent_runs_a_client_lists_and_calls_through_the_gateway_and_it_is_gone_after_a_forced_stop(self) -> None:
        self.prepare("HOLD: write one file and then wait")
        real_start, existed, bridges = ACPProcessRunner.start, [], []

        def start_agent(runner: ACPProcessRunner, *args: Any, **kwargs: Any) -> Any:
            existed.append(os.path.lexists(self.socket))       # (the gateway exists before the agent's sandbox is started)
            return real_start(runner, *args, **kwargs)

        def loopback_sink(forward: Any) -> Any:      # (this launch uses the host network, so it has no bridge; the test stands in for a model on the loopback host)
            bridges.append(forward)
            return wiring.local_sink

        with unittest.mock.patch.object(ACPProcessRunner, "start", start_agent), unittest.mock.patch.object(wiring, "model_sink", loopback_sink):
            self.begin()
            self.wait_for(lambda: self.run_row()["state"] == "RUNNING", "the run to start")
        self.assertEqual([True], existed)
        self.assertEqual([None], bridges)
        self.wait_for(lambda: os.path.lexists(self.socket), "the gateway socket")
        self.assertEqual(["echo"], [tool["name"] for tool in self.rpc("tools/list")["result"]["tools"]])
        self.assertEqual({"content": [{"type": "text", "text": "echoed"}], "isError": False}, self.call_echo())
        self.assertEqual([("echo", {"text": "hi"})], self.upstream.calls)
        self.assertEqual([("STARTED", "tools/list", None, None), ("ENDED", "tools/list", None, "ok"), ("STARTED", "tools/call", "echo", None), ("ENDED", "tools/call", "echo", "ok")], self.rows())
        self.assertTrue(os.path.exists(self.socket))
        self.cancel()
        self.assertEqual(1, self.wait_done())
        self.assertEqual("FAILED", self.run_row()["state"])
        self.assertFalse(os.path.lexists(self.socket), "the gateway socket is gone after a forced stop")

    def test_with_no_model_bridge_a_call_is_cloud_and_the_project_refusal_sends_nothing(self) -> None:
        self.prepare("HOLD: write one file and then wait")
        self.begin()
        self.wait_for(lambda: self.run_row()["state"] == "RUNNING", "the run to start")
        self.wait_for(lambda: os.path.lexists(self.socket), "the gateway socket")
        self.assertEqual({"content": [{"type": "text", "text": WORDS_REFUSED}], "isError": True}, self.call_echo())
        self.assertEqual((0, 0), (len(self.upstream.calls), self.upstream.listed))
        self.assertEqual([("REFUSED", "tools/call", "echo", REASON_CLOUD_REFUSED)], self.rows())
        self.cancel()
        self.assertEqual(1, self.wait_done())

    def test_the_socket_is_gone_after_a_run_that_completes(self) -> None:
        self.prepare("create one file")
        self.begin()
        self.wait_for(lambda: os.path.lexists(self.socket) or self.outcome, "the gateway socket or the end of the run")
        self.assertEqual(0, self.wait_done())
        self.assertEqual("EXITED", self.run_row()["state"])
        self.assertFalse(os.path.lexists(self.socket))
        self.assertEqual([], self.upstream.calls)

    def test_the_socket_is_gone_after_a_failure_of_the_run_itself(self) -> None:
        self.prepare("create one file")
        with unittest.mock.patch.object(acp_supervisor.ACPStreamDriver, "initialize", side_effect=ACPProtocolError("forced failure")):
            self.begin()
            self.assertEqual(1, self.wait_done())
        self.assertEqual("FAILED", self.run_row()["state"])
        self.assertFalse(os.path.lexists(self.socket))

    # ------------------------------------------------------------------ E: after the agent has exited the session is not alive
    def test_after_the_agent_has_exited_a_call_is_refused_with_nothing_sent(self) -> None:
        self.prepare("create one file")
        real_stop = ToolGateway.stop
        seen: list[Any] = []

        def stop_after_a_call(gateway: ToolGateway) -> None:      # (the finally of run(): the agent is gone, the gateway is still serving)
            seen.append(self.call_echo())
            real_stop(gateway)

        with unittest.mock.patch.object(ToolGateway, "stop", stop_after_a_call):
            self.begin()
            self.assertEqual(0, self.wait_done())
        self.assertEqual(1, len(seen))
        self.assertTrue(seen[0]["isError"], seen)
        self.assertEqual([], self.upstream.calls)
        self.assertEqual([("REFUSED", "tools/call", "echo", "session_ended")], self.rows())

    # ------------------------------------------------------------------ a start failure starts nothing
    def test_a_gateway_that_cannot_start_fails_the_step_before_the_agent_starts(self) -> None:
        self.prepare("create one file", gateway={"socket_path": str(self.runner_dir / "missing" / "tools.sock")})
        self.begin()
        self.assertEqual(1, self.wait_done())
        row = self.run_row()
        self.assertEqual("FAILED", row["state"])
        self.assertIn("tool gateway could not be started", json.loads(row["evidence_json"])["reason"])
        self.assertIsNone(row["session_id"], "the agent was never started")
        self.assertFalse((self.worktree / "src" / "created.txt").exists())

    def test_a_packet_with_no_repository_fails_the_step_before_the_agent_starts(self) -> None:
        self.prepare("create one file", task_packet={"repository_id": ""})
        self.begin()
        self.assertEqual(1, self.wait_done())
        self.assertIn("repository id", json.loads(self.run_row()["evidence_json"])["reason"])
        self.assertIsNone(self.run_row()["session_id"])
        self.assertFalse(os.path.lexists(self.socket))

    # ------------------------------------------------------------------ A: without the key, nothing changes
    def test_without_the_key_no_gateway_is_started_and_the_run_is_as_before(self) -> None:
        self.prepare("create one file", gateway=None)
        self.assertNotIn("tool_gateway", self.config)
        with unittest.mock.patch.object(wiring, "start_tool_gateway", side_effect=AssertionError("started")) as started:
            self.begin()
            self.assertEqual(0, self.wait_done())
        started.assert_not_called()
        self.assertEqual("EXITED", self.run_row()["state"])
        self.assertEqual([], self.rows())

    # ------------------------------------------------------------------ F: no key value or address anywhere the supervisor is given
    def test_no_address_or_key_name_is_in_the_configuration_the_arguments_or_the_environment(self) -> None:
        secret_url, secret_key = "https://SENTINEL-HOST.example.test/mcp/SENTINEL-VALUE", "sentinel-key-name"
        sentinels = ("SENTINEL-HOST", "SENTINEL-VALUE", "sentinel-key-name")
        entry = {**ENTRY, "url": secret_url, "auth_key": secret_key}
        self.put_settings([entry])
        frozen = skill_loading.freeze(self.database, types.SimpleNamespace(runtime_dir=self.root / "runtime", omp_execution_transport="acp"), task_id=TASK, project=PROJECT, role="worker",
                                      endpoint_id=None)
        self.assertEqual(url_digest(secret_url), frozen["connections"][0]["url_digest"], "the packet is what freeze records for this connection")
        body = self.prepare("create one file", task_packet={"capabilities": frozen})
        text = self.config_path.read_text()
        seen: list[Any] = []

        def binding(frozen: FrozenConnection, *_: Any) -> tuple[Any, bool, tuple[str, ...]]:
            seen.append(repr(frozen))
            return self.upstream, True, ()

        with unittest.mock.patch.object(wiring, "upstream_binding", binding):
            for sentinel in sentinels:
                self.assertNotIn(sentinel, text)
                self.assertNotIn(sentinel, json.dumps(body))
                self.assertFalse(any(sentinel in item for item in (*self.config["launch_arguments"], *self.config["launch_environment"].values(), *self.config["launch_environment"])))
                self.assertFalse(any(sentinel in f"{name}={value}" for name, value in os.environ.items()))
            self.begin()
            self.wait_for(lambda: os.path.lexists(self.socket) or self.outcome, "the gateway socket or the end of the run")
            self.assertEqual(0, self.wait_done())
        self.assertEqual(1, len(seen))
        for sentinel in sentinels:
            self.assertNotIn(sentinel, seen[0])
        self.assertTrue(url_digest(secret_url) in seen[0] and key_digest(secret_key) in seen[0])


if __name__ == "__main__":
    unittest.main()
