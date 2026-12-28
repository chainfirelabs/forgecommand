"""FC-48c2: the environment execution path launches ForgeCommand's own stored copy of the agent tool the bound qualification record names, never the configured
program, and refuses before anything is created when there is none (decision D4, D4a)."""
from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import replace
from pathlib import Path

from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.runtime.agent_tool_store import AgentToolStore, AgentToolStoreError

from tests.environment_advance_fixture import EnvironmentAdvanceFixture

PROGRAM = b"#!/bin/sh\necho example-agent/1.0\n"
VERSION = "example-agent/1.0"
OWNED = ("capability_claims", "leases", "workers", "worktrees", "runtime_runs", "branches", "attempts")


class EnvironmentAgentToolTests(EnvironmentAdvanceFixture):
    def setUp(self) -> None:
        super().setUp()
        del self.controller._acp_agent_tool          # the real check: record -> tool -> store (the fixture's stand-in is the instance attribute just removed)
        self.source = Path(self.temp.name) / "install-agent"
        self.source.write_bytes(PROGRAM)
        self.source.chmod(0o755)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp", omp_executable=str(self.source))
        self.store = AgentToolStore(self.controller.settings.root)
        self.popens: list[list[str]] = []

        class Supervisor:
            pid = os.getpid()

            def poll(self):
                return None

        def popen(argv, **kwargs):
            self.popens.append(list(argv))
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING',session_id='session-1' WHERE state='STARTING'")
            return Supervisor()

        self.controller._acp_supervisor_popen = popen

    def _tool(self, payload: bytes = PROGRAM) -> dict:
        return {"adapter_id": RUNTIME_ADAPTER_ID, "version": VERSION, "sha256": hashlib.sha256(payload).hexdigest()}

    def _qualified(self, tool: dict | None) -> str:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet(agent_tool=tool, unchecked_dispatch_grade=tool is None, names_no_tool=tool is None)
        return execution_id

    def _assert_nothing_created(self) -> None:
        for table in OWNED:
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)
        self.assertEqual([], self.popens, "no supervisor was started")
        self.assertEqual([], list((self.controller.settings.worktrees_dir).glob("*/*/*")), "no worktree directory")

    def test_the_launch_uses_the_stored_copy_and_its_hash(self) -> None:
        stored = self.store.store(self.source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION)
        execution_id = self._qualified(self._tool())
        self.controller.environment_advance(execution_id)
        run = self.controller.db.query("SELECT control_socket_path FROM runtime_runs")[0]
        config = json.loads((Path(run["control_socket_path"]).parent / "supervisor.json").read_text())
        self.assertEqual(str(stored.program), config["omp_executable"])
        self.assertEqual((stored.sha256, VERSION), (config["agent_tool_sha256"], config["omp_version"]))
        self.assertNotEqual(str(self.source), config["omp_executable"])
        self.assertIn(str(stored.program), config["launch_arguments"])
        self.assertNotIn(str(self.source), config["launch_arguments"])
        self.assertEqual(1, len(self.popens))

    def test_a_record_that_names_no_tool_refuses_and_creates_nothing(self) -> None:
        self.store.store(self.source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION)
        execution_id = self._qualified(None)
        # Since FC-48s5 (b8fa00f) eligibility judges the record as dispatch does, so the tool-less record is stopped one
        # step earlier, before the store check: the execution is blocked with AGENT_TOOL_UNRECORDED and nothing is created.
        outcome = self.controller.environment_advance(execution_id)
        self.assertEqual([execution_id], [item["execution_id"] for item in outcome])
        self.assertEqual(["AGENT_TOOL_UNRECORDED"], outcome[0]["blocked"])
        self._assert_nothing_created()

    def test_a_changed_stored_copy_refuses_and_creates_nothing(self) -> None:
        stored = self.store.store(self.source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION)
        execution_id = self._qualified(self._tool())
        os.chmod(stored.program, stat.S_IRUSR | stat.S_IWUSR)
        Path(stored.program).write_bytes(PROGRAM + b"# changed\n")
        with self.assertRaises(AgentToolStoreError) as caught:
            self.controller.environment_advance(execution_id)
        self.assertEqual("AGENT_TOOL_COPY_CHANGED", caught.exception.code)
        self._assert_nothing_created()

    def test_a_configured_program_replaced_with_other_bytes_is_never_launched(self) -> None:
        stored = self.store.store(self.source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION)
        execution_id = self._qualified(self._tool())
        self.source.write_bytes(b"#!/bin/sh\necho example-agent/1.0\n# replaced\n")      # same version, other bytes
        self.controller.environment_advance(execution_id)
        run = self.controller.db.query("SELECT control_socket_path FROM runtime_runs")[0]
        config = json.loads((Path(run["control_socket_path"]).parent / "supervisor.json").read_text())
        self.assertEqual(str(stored.program), config["omp_executable"])
        self.assertEqual(stored.sha256, config["agent_tool_sha256"])
        self.assertNotIn(str(self.source), json.dumps(config))

    def test_a_bound_record_that_is_gone_refuses_in_words_and_creates_nothing(self) -> None:
        self.store.store(self.source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION)
        execution_id = self._qualified(self._tool())
        from unittest.mock import patch
        with patch("forgecommand.environment_saga._record_from_connection", side_effect=lambda connection, *a, **k: None):
            with self.assertRaises(AgentToolStoreError) as caught:
                self.controller.environment_advance(execution_id)
        self.assertEqual("AGENT_TOOL_UNQUALIFIED", caught.exception.code)
        self._assert_nothing_created()
