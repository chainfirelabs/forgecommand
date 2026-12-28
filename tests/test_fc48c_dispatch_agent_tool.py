"""FC-48c: a local ACP dispatch runs ForgeCommand's stored copy of the agent tool the qualification verdict names, never the configured program, and the supervisor
rehashes that copy right before it starts the program (decision D4, D4a, S2, S8)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import unittest
from dataclasses import replace
from pathlib import Path

from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID
from forgecommand.runtime.agent_tool_store import AgentToolStore, AgentToolStoreError

from tests import fast_fixtures
from tests import test_acp_supervisor_process as supervisor_base
from tests.test_qualified_dispatch import ACP_CAPABILITY, QualifiedWorld, setUpModule as _setup_module  # noqa: F401  (the module's scratch databases)

PROGRAM_V1 = b"#!/bin/sh\necho example-agent/1.0\n"
PROGRAM_V2 = b"#!/bin/sh\necho example-agent/2.0\n"
VERSION_1 = "example-agent/1.0"
VERSION_2 = "example-agent/2.0"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def tool_of(version: str, payload: bytes) -> dict:
    return {"adapter_id": RUNTIME_ADAPTER_ID, "version": version, "sha256": hashlib.sha256(payload).hexdigest()}


class AcpDispatchWorld(QualifiedWorld):
    """A controller on the ACP transport whose configured agent program is a source file; the supervisor start is stood in for so the dispatch records can be read."""

    @staticmethod
    def policy_edit(policies: dict) -> None:
        for profile in policies["profiles"].values():
            profile["require_qualified_dispatch"] = False      # (D4a: with the gate off an unqualified verdict can still reach dispatch)

    def setUp(self) -> None:
        super().setUp()
        self.source_dir = self.root / "install"
        self.source_dir.mkdir()
        self.source = self.source_dir / "agent"
        self.source.write_bytes(PROGRAM_V1)
        self.source.chmod(0o755)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp", omp_executable=str(self.source))
        self.store = AgentToolStore(self.controller.settings.root)
        self.starts: list[dict] = []
        self.popens: list[list[str]] = []

        class Supervisor:
            pid = os.getpid()

            def poll(self):
                return None

        def popen(argv, **kwargs):
            self.popens.append(list(argv))
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING',session_id=? WHERE state='STARTING'", (f"session-{len(self.popens)}",))
            return Supervisor()

        self.controller._acp_supervisor_popen = popen
        original_create_attempt = self.controller.create_attempt

        def create_scoped_attempt(task_id):
            # The packet builder demands a plan's read scope on the ACP transport; the fixture builds the packet as the pane transport does and names the ACP capability.
            self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui")
            try:
                packet = original_create_attempt(task_id)
            finally:
                self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
            packet["read_scope"] = ["README.md"]
            worker = packet["result_template"]["worker_configuration"]
            if str(worker.get("capability_id", "")).startswith(PANE_ADAPTER_ID + ":"):
                worker["capability_id"] = ACP_CAPABILITY
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (json.dumps(packet, sort_keys=True), packet["attempt_id"]))
            return packet

        self.controller.create_attempt = create_scoped_attempt

    def qualify(self, payload: bytes = PROGRAM_V1, version: str = VERSION_1) -> object:
        """Store ``payload`` as the agent tool, make a record that names it, and activate the Fleet."""
        source = self.source_dir / f"source-{hashlib.sha256(payload).hexdigest()[:8]}"
        source.write_bytes(payload)
        source.chmod(0o755)
        stored = self.store.store(source, adapter_id=RUNTIME_ADAPTER_ID, version=version)
        self.activate({"agent_tool": tool_of(version, payload)})
        return stored

    def go(self, task_id: str = "D") -> dict:
        self.controller.add_task(task_id=task_id, repository_id="example/forgecommand", objective="edit", risk_class="LOW")
        self.controller.refresh_ready()
        return self.controller.dispatch_task(task_id)

    def refuse(self, task_id: str = "D") -> AgentToolStoreError:
        with self.assertRaises(AgentToolStoreError) as caught:
            self.go(task_id)
        return caught.exception

    def assert_nothing_owned(self, task_id: str = "D") -> None:
        self.assertEqual("READY", self.state(task_id))
        for table in ("capability_claims", "leases", "workers", "worktrees", "runtime_runs", "branches"):
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)
        self.assertEqual([], [item["status"] for item in self.controller.db.query("SELECT status FROM attempts") if item["status"] not in {"CREATED"}])
        self.assertEqual([], self.popens, "no supervisor was started")

    def supervisor_config(self, receipt: dict) -> dict:
        row = self.controller.db.query("SELECT control_socket_path FROM runtime_runs WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        return json.loads((Path(row["control_socket_path"]).parent / "supervisor.json").read_text())


class DispatchGateTests(AcpDispatchWorld):
    def test_a_qualified_verdict_launches_the_stored_copy_and_the_run_records_its_hash(self) -> None:
        stored = self.qualify()
        self.source.write_bytes(PROGRAM_V1 + b"# the configured program changed after the copy\n")       # (the source is never launched, whatever it is now)
        receipt = self.go()
        config = self.supervisor_config(receipt)
        self.assertEqual(str(stored.program), config["omp_executable"])
        self.assertEqual((stored.sha256, VERSION_1), (config["agent_tool_sha256"], config["omp_version"]))
        self.assertNotEqual(str(self.source), config["omp_executable"])
        arguments = config["launch_arguments"]
        self.assertIn(str(stored.program), arguments)
        self.assertNotIn(str(self.source), arguments)
        run = self.controller.db.query("SELECT omp_version,configuration_digest FROM runtime_runs WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        self.assertEqual(VERSION_1, run["omp_version"])
        worker = json.loads(self.controller.db.query("SELECT configuration_json FROM workers WHERE worker_id=?", (receipt["worker_id"],))[0]["configuration_json"])
        self.assertEqual({"adapter_id": RUNTIME_ADAPTER_ID, "version": VERSION_1, "sha256": stored.sha256}, worker["agent_tool"])
        self.assertEqual(1, len(self.popens))

    def test_a_stored_copy_that_changed_refuses_before_capacity_and_leaves_the_task_ready(self) -> None:
        stored = self.qualify()
        stored.program.chmod(0o700)
        stored.program.write_bytes(PROGRAM_V1 + b"# tampered\n")
        refusal = self.refuse()
        self.assertEqual("AGENT_TOOL_COPY_CHANGED", refusal.code)
        for words in ("no longer matches", "never run", "Next:"):
            self.assertIn(words, str(refusal))
        self.assert_nothing_owned()

    def test_a_missing_copy_refuses_and_says_how_to_make_one(self) -> None:
        stored = self.qualify()
        stored.directory.chmod(0o700)
        shutil.rmtree(stored.directory)
        refusal = self.refuse()
        self.assertEqual("AGENT_TOOL_COPY_MISSING", refusal.code)
        self.assertIn("qualification run", str(refusal))
        self.assert_nothing_owned()

    def test_an_incomplete_copy_refuses(self) -> None:
        stored = self.qualify()
        (stored.directory / "COMPLETE.json").unlink()
        self.assertEqual("AGENT_TOOL_COPY_INCOMPLETE", self.refuse().code)
        self.assert_nothing_owned()

    def test_no_tool_on_the_verdict_refuses_as_unqualified_whatever_the_configured_program_is(self) -> None:
        self.store.store(self.source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION_1)      # (a copy exists, but no verdict names it)
        refusal = self.refuse()                                                              # (no active Fleet: the verdict is unqualified)
        self.assertEqual("AGENT_TOOL_UNQUALIFIED", refusal.code)
        for words in ("No qualified agent tool", "never the program named in the configuration", "Next:"):
            self.assertIn(words, str(refusal))
        self.assert_nothing_owned()

    def test_a_record_that_names_no_tool_is_unqualified_too(self) -> None:
        self.activate_without_dispatch_grade({})   # FC-48f1: activation no longer accepts this record; dispatch must still refuse it
        self.assertEqual("AGENT_TOOL_UNQUALIFIED", self.refuse().code)
        self.assert_nothing_owned()

    def test_the_configured_program_alone_never_runs_work_even_with_a_matching_version(self) -> None:
        """S2: a source replaced by other bytes with the same version is not the qualified copy; dispatch runs the stored bytes or nothing."""
        stored = self.qualify()
        self.source.write_bytes(b"#!/bin/sh\necho example-agent/1.0\necho different bytes\n")       # same version output, other bytes
        receipt = self.go()
        self.assertEqual(str(stored.program), self.supervisor_config(receipt)["omp_executable"])
        self.assertEqual(PROGRAM_V1, stored.program.read_bytes())

    def test_a_switch_while_work_runs_keeps_the_running_copy_and_a_new_dispatch_takes_the_new_tool(self) -> None:
        stored_a = self.qualify()
        first = self.go("D")
        before = self.supervisor_config(first)
        source_b = self.source_dir / "agent-b"
        source_b.write_bytes(PROGRAM_V2)
        source_b.chmod(0o755)
        stored_b = self.store.store(source_b, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION_2)
        original = self.controller._acp_agent_tool
        self.controller._acp_agent_tool = lambda verdict: original(replace(verdict, agent_tool=tool_of(VERSION_2, PROGRAM_V2)))      # (a new verdict that names the other tool)
        second = self.go("E")
        after_first, after_second = self.supervisor_config(first), self.supervisor_config(second)
        self.assertEqual(before, after_first)
        self.assertEqual((str(stored_a.program), stored_a.sha256), (after_first["omp_executable"], after_first["agent_tool_sha256"]))
        self.assertEqual((str(stored_b.program), stored_b.sha256, VERSION_2), (after_second["omp_executable"], after_second["agent_tool_sha256"], after_second["omp_version"]))
        self.assertEqual(PROGRAM_V1, stored_a.program.read_bytes())

    def test_the_acp_capability_name_is_the_one_the_verdict_was_judged_for(self) -> None:
        self.qualify()
        self.assertTrue(self.verdict(capability=ACP_CAPABILITY).qualified)


class NoLiteralTests(unittest.TestCase):
    def test_the_three_dispatch_files_no_longer_name_the_pinned_version(self) -> None:
        root = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
        for name in ("dispatch.py", "acp_runtime_controller.py", "runtime/acp_supervisor.py"):
            text = (root / name).read_text(encoding="utf-8")
            self.assertNotIn("QUALIFIED_AGENT_VERSION", text, name)
            self.assertNotIn("18.0.6", text, name)


@unittest.skipIf(supervisor_base.SANDBOX_PROBLEM is not None, f"the real supervisor test needs a working sandbox: {supervisor_base.SANDBOX_PROBLEM}")
class SupervisorRehashTests(supervisor_base.RealSupervisorProcessTests):
    """The real supervisor process refuses a program that is not the bytes dispatch bound (it reuses that module's real-supervisor harness)."""

    def started(self, process) -> tuple[int, str]:
        code = process.wait(timeout=90)
        return code, (self.runner_dir / "supervisor.log").read_text(errors="replace")

    def assert_refused(self, process, *words: str) -> None:
        code, log = self.started(process)
        # P9-01: a refusal after the supervisor bound its identity is recorded on the run (FAILED, shutdown proven: no agent started) and the supervisor exits 1.
        self.assertEqual(1, code, log)
        row = self.run_row()
        evidence = json.loads(row["evidence_json"])
        self.assertEqual("FAILED", row["state"], evidence)
        self.assertTrue(evidence["runner_shutdown_proven"], evidence)
        for word in words:
            self.assertIn(word, evidence["reason"])
        self.assertFalse((self.worktree / "src" / "created.txt").exists(), "the agent never ran")
        self.assertIsNone(self.run_row()["session_id"])

    def test_the_hash_matches_so_the_supervisor_starts_the_program(self) -> None:
        self.prepare("create one file")
        self.assertEqual(hashlib.sha256(self.agent.read_bytes()).hexdigest(), json.loads(self.config_path.read_text())["agent_tool_sha256"])
        self.assertEqual(0, self.start_supervisor().wait(timeout=90), (self.runner_dir / "supervisor.log").read_text(errors="replace"))

    def test_a_copy_changed_between_dispatch_and_supervisor_start_is_refused(self) -> None:
        self.prepare("create one file")
        with self.agent.open("ab") as handle:
            handle.write(b"\n# changed after dispatch\n")
        self.assert_refused(self.start_supervisor(), "changed after dispatch")

    def test_same_version_other_bytes_never_run_work(self) -> None:
        """S2: the replacement still answers --version with the same text; only the bytes differ."""
        self.prepare("create one file")
        original = self.agent.read_bytes()
        self.agent.write_bytes(original.replace(b"fake-session", b"other-session"))
        self.assertNotEqual(original, self.agent.read_bytes())
        self.assert_refused(self.start_supervisor(), "changed after dispatch")

    def test_a_missing_or_linked_or_non_regular_program_is_refused(self) -> None:
        self.prepare("create one file")
        real = self.root / "real-agent"
        self.agent.rename(real)
        self.assert_refused(self.start_supervisor(), "missing or is not a plain file")

    def test_a_program_replaced_by_a_link_to_the_same_bytes_is_refused(self) -> None:
        self.prepare("create one file")
        real = self.root / "real-agent"
        self.agent.rename(real)
        self.agent.symlink_to(real)
        self.assert_refused(self.start_supervisor(), "missing or is not a plain file")

    def test_a_configuration_with_no_program_hash_is_refused(self) -> None:
        self.prepare("create one file")
        body = json.loads(self.config_path.read_text())
        del body["agent_tool_sha256"]
        self.config_path.unlink()
        fd = os.open(self.config_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(body, handle)
        code, log = self.started(self.start_supervisor())
        self.assertEqual(2, code, log)
        self.assertIn("missing identity fields", log)
        self.assertFalse((self.worktree / "src" / "created.txt").exists())


# The subclass inherits the harness module's own tests; this module runs only its own, so each inherited one is switched off here (it still runs in its own module).
for _name in dir(supervisor_base.RealSupervisorProcessTests):
    if _name.startswith("test_") and _name not in SupervisorRehashTests.__dict__:
        setattr(SupervisorRehashTests, _name, None)
