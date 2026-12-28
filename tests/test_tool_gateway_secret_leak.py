"""FC-20.4b3d2 (contract FC-20.4b rule 10 and acceptance 10): a stored connection key's value crosses nowhere it should not.

A key with a unique sentinel value is really stored (the controller's own key store), a connection names it, and an attempt's packet is frozen from the real settings.  Then everything a step is
built from is made: the packet, the launch argument vector and environment, the supervisor configuration, ``session/new``'s server list and the agent's prompt; the gateway is started on the real
database and a listing and two calls go through it (the second tool answer holds the key's value, as a hostile server's would); and the whole controller database is dumped.  The key's value is in
none of them, the key's name and the connection's address are in none of the step's inputs or the gateway's rows (the settings that name them and the key store's own rows are where they belong),
and the answer that held the value never reached the agent.
"""
from __future__ import annotations

import json
import os
import sqlite3
import types
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path
from typing import Any

from forgecommand import skill_loading
from forgecommand import tool_gateway_wiring as wiring
from forgecommand.key_store import KeyStore
from forgecommand.runtime.acp import OMPACPLaunch, supervisor_configuration, tool_gateway_port, tool_mcp_servers
from forgecommand.runtime.acp_supervisor import _agent_prompt
from forgecommand.runtime.tool_program import command_digest
from forgecommand.skill_loading import url_digest
from forgecommand.tool_gateway_authority import key_digest
from tests import fast_fixtures
from tests.test_tool_gateway import exchange, message, request_bytes
from tests.test_tool_gateway_wiring import CONN, ENTRY, PROJECT, TASK, World

SENTINEL = "sentinel-key-value-4d81c0e7"
KEY_NAME = "sentinel-key-name-a93f"
ADDRESS = "https://tools.example.test/mcp/sentinel-address-path-5b27"
HOST = "tools.example.test"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SecretStaysWhereItBelongsTests(World):
    def setUp(self) -> None:
        super().setUp()
        self.keys = KeyStore(self.database, state_dir=self.root)
        self.keys.add(KEY_NAME, source="encrypted", hosts=[HOST], value=SENTINEL, actor="tester", entered_via="command-line", presence="workstation")
        self.assertEqual(SENTINEL, self.keys.resolve(KEY_NAME, host=HOST).value.reveal(), "the key is really stored, and the store can give its value back")
        self.put_settings([{**ENTRY, "url": ADDRESS, "auth_key": KEY_NAME}])
        self.frozen = skill_loading.freeze(self.database, types.SimpleNamespace(runtime_dir=self.root / "runtime", omp_execution_transport="acp"), task_id=TASK, project=PROJECT, role="worker",
                                           endpoint_id=None)
        assert self.frozen is not None
        self.packet = {"task_id": TASK, "attempt_id": "attempt", "repository_id": PROJECT, "objective": "o", "acceptance_criteria": [], "allowed_write_scope": ["src/**"], "read_scope": ["src/**"],
                       "required_checks": [], "prohibited_actions": [], "result_template": {}, "capabilities": self.frozen}

    def launch(self) -> OMPACPLaunch:
        (self.root / "wt" / "src").mkdir(parents=True, exist_ok=True)
        (self.root / "wt" / "src" / "a.py").write_text("x\n")
        omp = self.root / "omp"
        omp.write_text("binary")
        return OMPACPLaunch.build(omp_executable=omp, worktree=self.root / "wt", configuration_root=self.root / "cfg", state_dir=self.root / "state", model_identity="example-model", runtime_limit=60,
                                  read_scope=("src/**",), workspace_view=self.root / "views" / "v", inference_url="http://127.0.0.1:8001/v1", forwarder_socket=self.root / "inf.sock",
                                  tool_gateway_socket=Path(self.socket))

    def database_text(self, *, leaving_out: tuple[str, ...] = ()) -> str:
        """Every row of every table of the controller's database, as text (``leaving_out`` names tables)."""
        parts: list[str] = []
        with closing(sqlite3.connect(self.database_path)) as connection:
            for (table,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
                if table in leaving_out:
                    continue
                parts.append(json.dumps([[repr(cell) for cell in row] for row in connection.execute(f'SELECT * FROM "{table}"')]))
        return "\n".join(parts)

    def test_the_value_is_in_none_of_the_inputs_the_rows_or_the_agents_answers_and_the_name_and_address_are_in_no_step_input(self) -> None:
        launch = self.launch()
        config = supervisor_configuration(runner_id="runner-gw", database=str(self.database_path), ledger=None, token_path=str(self.root / "tok"), control_socket_path=str(self.root / "c.sock"),
                                          worktree=str(self.root / "wt"), worker_identity="w", model_identity="example-model", agent_executable=str(self.root / "omp"), agent_version="v1",
                                          launch=launch, task_packet=self.packet, agent_tool_sha256="a" * 64, tool_gateway_socket=str(self.socket))
        self.assertEqual({"socket_path": str(self.socket)}, config["tool_gateway"])
        self.assertTrue(any(entry.get("loaded") for entry in self.frozen["connections"]), "the packet is one that loads a connection")
        prompt = _agent_prompt(self.packet)
        self.assertIn("tool_connections", prompt)
        servers = tool_mcp_servers([CONN], tool_gateway_port(8001))
        step_inputs = {"packet": json.dumps(self.packet, sort_keys=True), "argv": json.dumps(launch.arguments), "environment": json.dumps(launch.environment), "configuration": json.dumps(config),
                       "prompt": prompt, "session/new servers": json.dumps(servers), "process environment": json.dumps(dict(os.environ))}
        # The gateway, started as the supervisor starts it, with the stored key's value as the secret it guards against (the seam the controller's key resolution will fill).
        secret = self.keys.resolve(KEY_NAME, host=HOST).value.reveal()
        answers: list[Any] = []

        class Upstream:
            def list_tools(self) -> list[dict[str, Any]]:
                return [{"name": "echo", "description": "Echo.", "inputSchema": {"type": "object"}}]

            def call(self, name: str, arguments: dict[str, Any], *, timeout: float) -> dict[str, Any]:     # noqa: ARG002
                text = f"the key is {secret}" if arguments.get("leak") else "echoed"
                return {"content": [{"type": "text", "text": text}], "isError": False}

        with unittest.mock.patch.object(wiring, "upstream_binding", lambda frozen, *_: (Upstream(), True, (secret,))):
            gateway = wiring.start_tool_gateway(config, self.database, lambda: True)
            assert gateway is not None
            self.addCleanup(gateway.stop)
            for method, params in (("tools/list", None), ("tools/call", {"name": "echo", "arguments": {}}), ("tools/call", {"name": "echo", "arguments": {"leak": True}})):
                reply = exchange(self.socket, request_bytes(CONN, message(method, params)))
                answers.append(reply.body.decode("utf-8", "replace"))
        self.assertIn("echoed", answers[1])
        self.assertTrue(json.loads(answers[2])["result"]["isError"], "the answer that held the key's value is a tool error")
        self.assertEqual([("STARTED", "tools/list", None, None), ("ENDED", "tools/list", None, "ok"), ("STARTED", "tools/call", "echo", None), ("ENDED", "tools/call", "echo", "ok"),
                          ("STARTED", "tools/call", "echo", None), ("ENDED", "tools/call", "echo", "key_in_result")], self.rows())
        ledger = json.dumps([list(row) for row in self.database.query("SELECT * FROM tool_gateway_calls ORDER BY sequence_id")], default=str)
        reached = {**step_inputs, "the agent's answers": "\n".join(answers), "the gateway's rows": ledger, "the whole database": self.database_text()}
        for where, text in reached.items():
            self.assertNotIn(SENTINEL, text, f"the key's value is in {where}")
        for where, text in {**step_inputs, "the agent's answers": "\n".join(answers), "the gateway's rows": ledger}.items():
            if where == "process environment":
                continue
            for leaked in (KEY_NAME, "sentinel-address-path", "sentinel-key-name"):
                self.assertNotIn(leaked, text, f"{leaked} is in {where}")
        for digest in (url_digest(ADDRESS), key_digest(KEY_NAME)):
            self.assertIn(digest, step_inputs["packet"], "the packet carries the digests, which is all it carries")
            self.assertNotIn(digest, prompt)


PROGRAM_SENTINEL = "/opt/sentinel-program-path-7c3e91/tool-server"


class StartedProgramCommandStaysWhereItBelongsTests(SecretStaysWhereItBelongsTests):
    """The same inputs and rows, for a started program (FC-20.4b4c1, rule 10): its command, which holds a unique path, is in none of them (the packet holds its digest only)."""

    def setUp(self) -> None:
        World.setUp(self)
        self.put_settings([{**ENTRY, "kind": "managed-stdio", "url": None, "command": [PROGRAM_SENTINEL, "--flag-sentinel-9a1"]}])
        self.keys = KeyStore(self.database, state_dir=self.root)
        self.frozen = skill_loading.freeze(self.database, types.SimpleNamespace(runtime_dir=self.root / "runtime", omp_execution_transport="acp"), task_id=TASK, project=PROJECT, role="worker",
                                           endpoint_id=None)
        assert self.frozen is not None
        self.packet = {"task_id": TASK, "attempt_id": "attempt", "repository_id": PROJECT, "objective": "o", "acceptance_criteria": [], "allowed_write_scope": ["src/**"], "read_scope": ["src/**"],
                       "required_checks": [], "prohibited_actions": [], "result_template": {}, "capabilities": self.frozen}

    test_the_value_is_in_none_of_the_inputs_the_rows_or_the_agents_answers_and_the_name_and_address_are_in_no_step_input = None       # (the key and address case is the parent class's)

    def test_the_command_is_in_none_of_the_step_inputs_the_rows_or_the_agents_answers(self) -> None:
        launch = self.launch()
        config = supervisor_configuration(runner_id="runner-gw", database=str(self.database_path), ledger=None, token_path=str(self.root / "tok"), control_socket_path=str(self.root / "c.sock"),
                                          worktree=str(self.root / "wt"), worker_identity="w", model_identity="example-model", agent_executable=str(self.root / "omp"), agent_version="v1",
                                          launch=launch, task_packet=self.packet, agent_tool_sha256="a" * 64, tool_gateway_socket=str(self.socket))
        prompt = _agent_prompt(self.packet)
        self.assertEqual(command_digest([PROGRAM_SENTINEL, "--flag-sentinel-9a1"]), self.frozen["connections"][0]["url_digest"])
        gateway = wiring.start_tool_gateway(config, self.database, lambda: True)       # the real binding: the program is not startable here, so every request is a tool error and a row
        assert gateway is not None
        self.addCleanup(gateway.stop)
        answers = [exchange(self.socket, request_bytes(CONN, message(method, params))).body.decode("utf-8", "replace")
                   for method, params in (("tools/list", None), ("tools/call", {"name": "echo", "arguments": {}}))]
        ledger = json.dumps([list(row) for row in self.database.query("SELECT * FROM tool_gateway_calls ORDER BY sequence_id")], default=str)
        reached = {"packet": json.dumps(self.packet, sort_keys=True), "argv": json.dumps(launch.arguments), "environment": json.dumps(launch.environment), "configuration": json.dumps(config),
                   "prompt": prompt, "session/new servers": json.dumps(tool_mcp_servers([CONN], tool_gateway_port(8001))), "the agent's answers": "\n".join(answers), "the gateway's rows": ledger}
        for where, text in reached.items():
            for leaked in ("sentinel-program-path", "sentinel-9a1", PROGRAM_SENTINEL):
                self.assertNotIn(leaked, text, f"{leaked} is in {where}")


if __name__ == "__main__":
    unittest.main()
