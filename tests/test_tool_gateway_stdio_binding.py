"""FC-20.4b4c1 (contract FC-20.4b D1, D2, D5, D6): a started tool program is wired in as the gateway's upstream.

The packet's target digest of a started program is the command digest the probe records; the authority and the binding both read the CURRENT entry from the settings, so a changed command refuses
the next call and binds nothing; the binding starts the program in its sandbox (real); ``stop()`` leaves no process; and a started program with a key stops the step.  End to end through a
fake agent runtime is the next slice."""
from __future__ import annotations

import json
import tempfile
import types
import unittest
import unittest.mock
import uuid
from pathlib import Path
from typing import Any

from forgecommand import mcp_probe, skill_loading
from forgecommand import tool_gateway_wiring as wiring
from forgecommand.runtime.tool_gateway import ToolGateway, UpstreamError
from forgecommand.runtime.tool_program import (FAIL_ENDED, FAIL_NOT_STARTED, FAIL_PROTOCOL, FAIL_TIMEOUT, FAIL_TOO_LONG, StdioUpstream, command_digest)
from forgecommand.settings_store import MCP_CONNECTIONS
from forgecommand.skill_loading import STARTED_KEY_WORDS, CapabilityUnavailable, target_digest
from forgecommand.tool_gateway_authority import REASON_CONNECTION_CHANGED, FrozenConnection
from tests import fast_fixtures
from tests.test_tool_gateway import exchange, message, request_bytes
from tests.test_tool_gateway_blocks import BlockWorld
from tests.test_tool_gateway_wiring import ATTEMPT, CONN, ENTRY, PROJECT, RUNNER, TASK, World
from tests.test_tool_program import FAKE_PROGRAM, processes_with, reply_text, wait_until


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StartedWorld(World):
    """A real settings entry for a started program (the fake tool server), frozen the way a step freezes it."""

    def setUp(self) -> None:
        super().setUp()
        self.patch.stop()                       # the real seam, not the fake upstream
        self.addCleanup(self.patch.start)
        self.programs = Path(tempfile.mkdtemp(prefix="fc-stdio-", dir="/tmp")).resolve()
        self.addCleanup(__import__("shutil").rmtree, self.programs, ignore_errors=True)
        self.program = self.programs / "fake-tool"
        self.program.write_text(FAKE_PROGRAM)
        self.program.chmod(0o755)
        self.marker = "marker-" + uuid.uuid4().hex
        self.command = [str(self.program), self.marker]
        self.put_started(self.command)

    def started_entry(self, command: list[str], **extra: Any) -> dict[str, Any]:
        return {**ENTRY, "kind": "managed-stdio", "url": None, "command": command, "declared_tools": ["echo", "count"], "read_only_tools": ["echo", "count"], **extra}

    def put_started(self, command: list[str], **extra: Any) -> None:
        self.put_settings([self.started_entry(command, **extra)])

    def freeze(self) -> dict[str, Any]:
        block = skill_loading.freeze(self.database, types.SimpleNamespace(runtime_dir=self.root / "runtime", omp_execution_transport="acp"), task_id=TASK, project=PROJECT, role="worker", endpoint_id=None)
        assert block is not None
        return block

    def packet(self) -> dict[str, Any]:
        return {"task_id": TASK, "attempt_id": ATTEMPT, "repository_id": PROJECT, "capabilities": self.freeze()}

    def start(self) -> Any:
        gateway = wiring.start_tool_gateway({"runner_id": RUNNER, "tool_gateway": {"socket_path": self.socket}, "task_packet": self.packet()}, self.database, lambda: True)
        assert gateway is not None
        self.addCleanup(gateway.stop)
        return gateway

    def frozen(self) -> FrozenConnection:
        return FrozenConnection.from_packet(self.freeze()["connections"][0])

    def probe_digest(self) -> str:
        return mcp_probe.command_digest(self.command)


class DigestTests(StartedWorld):
    def test_the_packet_digest_of_a_started_program_is_the_probes_command_digest(self) -> None:          # kills: url_digest for managed-stdio
        entry = self.freeze()["connections"][0]
        self.assertEqual(self.probe_digest(), entry["url_digest"])
        self.assertEqual(command_digest(self.command), entry["url_digest"])
        self.assertIs(mcp_probe.command_digest, command_digest)
        self.assertEqual("managed-stdio", entry["kind"])
        self.assertNotIn(self.marker, json.dumps(entry), "the command itself is not in the packet")

    def test_a_different_command_has_a_different_digest_and_an_address_connection_is_unchanged(self) -> None:          # kills: a constant digest
        self.assertNotEqual(target_digest(self.started_entry(self.command)), target_digest(self.started_entry([*self.command, "x"])))
        http = {**ENTRY}
        self.assertEqual(skill_loading.url_digest(http["url"]), target_digest(http))
        self.assertEqual(skill_loading.url_digest(None), target_digest({"kind": "external-http"}))


class ChangedProgramTests(StartedWorld):
    def test_a_changed_command_refuses_the_next_call_and_binds_nothing(self) -> None:          # kills: comparing the address digest only / not reading the current entry
        gateway = self.start()
        listed = exchange(self.socket, request_bytes(CONN, message("tools/list", None))).json()
        self.assertEqual(["count", "echo"], sorted(tool["name"] for tool in listed["result"]["tools"]))
        frozen = self.frozen()
        self.put_started([*self.command, "changed"])
        refused = exchange(self.socket, request_bytes(CONN, message("tools/call", {"name": "echo", "arguments": {"text": "hi"}}))).json()
        self.assertTrue(refused["result"]["isError"], refused)
        self.assertIn(("REFUSED", "tools/call", "echo", REASON_CONNECTION_CHANGED), self.rows())
        upstream, is_local, secrets = wiring.upstream_binding(frozen, CONN, self.database)
        self.assertIsInstance(upstream, wiring.UnavailableUpstream)
        self.assertEqual((False, ()), (is_local, tuple(secrets)))
        gateway.stop()

    def test_a_missing_disabled_or_other_kind_entry_binds_nothing(self) -> None:          # kills: binding without the checks
        frozen = self.frozen()
        self.put_settings([])
        self.assertIsInstance(wiring.upstream_binding(frozen, CONN, self.database)[0], wiring.UnavailableUpstream)
        self.put_started(self.command, status="disabled")
        self.assertIsInstance(wiring.upstream_binding(frozen, CONN, self.database)[0], wiring.UnavailableUpstream)
        self.put_settings([ENTRY])
        self.assertIsInstance(wiring.upstream_binding(frozen, CONN, self.database)[0], wiring.UnavailableUpstream)
        self.assertIsInstance(wiring.upstream_binding(frozen)[0], wiring.UnavailableUpstream, "no database, nothing to read: nothing bound")

    def test_an_external_http_connection_still_binds_the_unavailable_upstream(self) -> None:
        upstream, is_local, secrets = wiring.upstream_binding(FrozenConnection(skill_loading.url_digest(ENTRY["url"]), "external-http", None), CONN, self.database)
        self.assertIsInstance(upstream, wiring.UnavailableUpstream)
        self.assertEqual((False, ()), (is_local, tuple(secrets)))

    def test_a_command_refused_now_is_a_tool_error_with_a_row_not_a_crash(self) -> None:          # kills: letting ToolProgramRefused escape
        self.put_started([str(self.programs / "missing"), self.marker])
        frozen = self.frozen()
        upstream, is_local, _ = wiring.upstream_binding(frozen, CONN, self.database)
        self.assertTrue(is_local)
        with self.assertRaises(UpstreamError) as caught:
            upstream.list_tools()
        self.assertEqual(FAIL_NOT_STARTED, caught.exception.code)
        self.start()
        listed = exchange(self.socket, request_bytes(CONN, message("tools/list", None))).json()
        self.assertNotIn("echo", json.dumps(listed), "a program that cannot start lists no tool")
        self.assertEqual([], processes_with(self.marker))


class StartedProgramTests(StartedWorld):
    def test_the_binding_starts_the_program_and_lists_and_calls_its_tools_and_stop_leaves_no_process(self) -> None:          # kills: not binding StdioUpstream; stop() not closing
        gateway = self.start()
        listed = exchange(self.socket, request_bytes(CONN, message("tools/list", None))).json()
        self.assertEqual(["count", "echo"], sorted(tool["name"] for tool in listed["result"]["tools"]))
        called = exchange(self.socket, request_bytes(CONN, message("tools/call", {"name": "echo", "arguments": {"text": "hello"}}))).json()["result"]
        self.assertEqual(("hello", False), (reply_text(called), called["isError"]))
        self.assertTrue(processes_with(self.marker), "the program is running while the gateway is")
        gateway.stop()
        self.assertTrue(wait_until(lambda: not processes_with(self.marker)), "stop() ended the program and everything it started")

    def test_the_binding_is_local_with_no_secret_and_the_command_is_not_in_the_gateway_rows(self) -> None:          # kills: is_local False; leaking the command
        upstream, is_local, secrets = wiring.upstream_binding(self.frozen(), CONN, self.database)
        self.addCleanup(upstream.close)
        self.assertIsInstance(upstream, StdioUpstream)
        self.assertEqual((True, ()), (is_local, tuple(secrets)))
        self.start()
        exchange(self.socket, request_bytes(CONN, message("tools/list", None)))
        self.assertNotIn(self.marker, json.dumps([list(row) for row in self.database.query("SELECT * FROM tool_gateway_calls")], default=str))

    def test_stop_closes_each_upstream_even_when_one_close_fails(self) -> None:          # kills: no suppress / only the first closed
        closed: list[str] = []

        class Bad:
            def list_tools(self) -> list[dict[str, Any]]:
                return []

            def close(self) -> None:
                closed.append("bad")
                raise RuntimeError("no")

        class Good(Bad):
            def close(self) -> None:
                closed.append("good")

        gateway = ToolGateway(socket_path=self.socket, connections={"a": (Bad(), object()), "b": (Good(), object())}, secret_values=lambda: [])      # type: ignore[arg-type]
        gateway.stop()
        self.assertEqual(["bad", "good"], closed)


class FailureCodeTests(unittest.TestCase):
    """The probe maps an upstream failure by its ``code``, never by the words."""

    def test_the_mapping_by_code_is_pinned_and_the_words_are_ignored(self) -> None:          # kills: matching on sentences again
        table = {FAIL_TIMEOUT: mcp_probe.TIMED_OUT, FAIL_TOO_LONG: mcp_probe.TOO_LARGE, FAIL_NOT_STARTED: mcp_probe.UNREACHABLE, FAIL_ENDED: mcp_probe.UNREACHABLE, FAIL_PROTOCOL: mcp_probe.NOT_A_TOOL_SERVER,
                 None: mcp_probe.NOT_A_TOOL_SERVER}
        for code, outcome in table.items():
            with self.subTest(code=code):
                self.assertEqual(outcome, mcp_probe._started_failure(UpstreamError("in time too long ended before", code))[0])

    def test_a_real_program_failure_carries_the_code(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="fc-stdio-", dir="/tmp")).resolve()
        self.addCleanup(__import__("shutil").rmtree, root, ignore_errors=True)
        program = root / "fake-tool"
        program.write_text(FAKE_PROGRAM)
        program.chmod(0o755)
        upstream = StdioUpstream([str(program), "m"], line_limit=3000)
        self.addCleanup(upstream.close)
        upstream.list_tools()
        with self.assertRaises(UpstreamError) as caught:
            upstream.call("big", {"size": 20000}, timeout=20)
        self.assertEqual(FAIL_TOO_LONG, caught.exception.code)
        with self.assertRaises(UpstreamError) as ended:
            upstream.call("die", {}, timeout=20)
        self.assertEqual(FAIL_ENDED, ended.exception.code)


class StartedWithKeyTests(BlockWorld):
    def add_started(self, **extra: Any) -> None:
        from forgecommand.key_store import KeyStore
        KeyStore(self.controller.db, state_dir=Path(tempfile.mkdtemp(prefix="fc-keys-", dir="/tmp"))).add("some-key", source="encrypted", hosts=["tools.example.test"], value="v-1234567890", actor="tester",
                                                                                                    entered_via="command-line", presence="workstation")
        entry = {"id": "tools-one", "name": "Tools", "owner": __import__("tests.test_skill_loading", fromlist=["OWNER"]).OWNER, "scope": "deployment", "kind": "managed-stdio", "command": ["/usr/bin/true"],
                 "url": None, "auth_key": "some-key", "declared_tools": ["echo"], "read_only_tools": ["echo"], "health": None, "status": "enabled", **extra}
        self.change({MCP_CONNECTIONS: [*self.settings_store.current().mcp_connections, entry]})
        self.assign("mcp:tools-one", "deployment")

    def test_a_started_program_with_callable_tools_and_a_key_stops_the_step_blocked_and_nothing_is_started(self) -> None:          # kills: dropping the dispatch check
        self.add_started()
        self.use(omp_execution_transport="acp", omp_execution_network="isolated")
        task_id = self.plan()[1]
        self.assert_blocked_and_nothing_made(task_id, "keys for started tool programs are not delivered yet")

    def test_the_words_say_what_why_and_what_to_do(self) -> None:
        self.assertIn("not delivered yet", STARTED_KEY_WORDS)
        self.assertIn("Remove the key", STARTED_KEY_WORDS)
        self.assertTrue(STARTED_KEY_WORDS.endswith("retry."))

    def test_no_key_or_an_address_server_with_a_key_is_not_refused_by_this_check(self) -> None:          # kills: refusing on any key / any started program
        def entry(kind: str, key: str | None) -> dict[str, Any]:
            return {"version": 1, "skills": [], "connections": [{"id": "c", "kind": kind, "key_digest": key, "tools": ["echo"], "url_digest": "0" * 64}]}
        skill_loading.refuse_started_with_key(entry("managed-stdio", None))
        skill_loading.refuse_started_with_key(entry("external-http", "k" * 64))
        skill_loading.refuse_started_with_key(None)
        with self.assertRaises(CapabilityUnavailable) as caught:
            skill_loading.refuse_started_with_key(entry("managed-stdio", "k" * 64))
        self.assertEqual("connection", caught.exception.capability_type)


if __name__ == "__main__":
    unittest.main()
