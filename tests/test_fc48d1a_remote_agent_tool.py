"""FC-48d1a (decision D5, job side): a remote ACP step carries the qualified agent tool {adapter_id, version, sha256}, and the worker runs only its own stored copy with that hash.

Controller: the verdict's tool is named in the packet the worker gets (and in the packet the controller stores), a verdict that names none refuses before anything is staged or owned.
Worker: no tool in the step, a program whose bytes differ, a changed or incomplete copy, and another adapter all refuse before any supervisor is configured; an intact copy is the program run."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.qualification_gate import QualificationVerdict
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.runtime.agent_tool_store import AgentToolStore, AgentToolStoreError
from forgecommand.states import TaskState
from forgecommand.worker import executor
from forgecommand.worker.executor import JobExecution, JobFailed
from tests.test_machine_dispatch import MachineFixture
from tests.worker_e2e import E2EWorld, setUpModule  # noqa: F401  (the module's scratch databases)

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")
QUALIFIED = b"#!/bin/sh\necho example-agent/1.0\n"
OTHER = b"#!/bin/sh\necho example-agent/1.0\necho other bytes\n"
VERSION = "example-agent/1.0"
SHA = hashlib.sha256(QUALIFIED).hexdigest()
TRIPLE = {"adapter_id": RUNTIME_ADAPTER_ID, "version": VERSION, "sha256": SHA}


class ControllerSide(MachineFixture):
    def setUp(self) -> None:
        super().setUp()
        self.controller.__dict__.pop("_remote_agent_tool", None)           # (the fixture's stand-in is removed: the real seam resolves the verdict)
        self.prepared: list[dict] = []
        self.adapter.prepare_inputs = lambda machine_id, *, packet, capability: self.prepared.append(packet)
        self.verdict = QualificationVerdict(False, "NO_ACTIVE_FLEET")

    def refuse(self) -> AgentToolStoreError:
        self.onboard()
        task_id = self.plan_task()
        with patch.object(self.controller, "_dispatch_verdict", lambda *_: self.verdict), self.assertRaises(AgentToolStoreError) as caught:
            self.controller.dispatch_task(task_id)
        self.task_id = task_id
        return caught.exception

    def test_a_verdict_that_names_no_tool_refuses_with_nothing_staged_or_owned(self) -> None:
        refusal = self.refuse()
        self.assertEqual("AGENT_TOOL_UNQUALIFIED", refusal.code)
        for words in ("No qualified agent tool", "never the program named in the configuration", "Next:"):
            self.assertIn(words, str(refusal))
        self.assertEqual([], self.prepared, "nothing was staged for the machine")
        self.assertEqual([], self.adapter.launches)
        self.assertEqual(TaskState.READY, self.one("SELECT state FROM tasks WHERE task_id=?", (self.task_id,))["state"])
        for table in ("capability_claims", "leases", "workers", "worktrees", "runtime_runs"):
            self.assertEqual([], self.controller.db.query(f"SELECT * FROM {table}"), table)
        self.assertEqual([], [row["status"] for row in self.controller.db.query("SELECT status FROM attempts") if row["status"] not in {"CREATED"}])

    def test_a_qualified_verdict_that_names_another_runtime_adapter_refuses_too(self) -> None:
        self.verdict = QualificationVerdict(True, "QUALIFIED", agent_tool={**TRIPLE, "adapter_id": "example-other"})
        self.assertEqual("AGENT_TOOL_UNQUALIFIED", self.refuse().code)
        self.assertEqual([], self.prepared)

    def test_the_packet_the_machine_gets_and_the_stored_packet_carry_the_triple(self) -> None:
        self.verdict = QualificationVerdict(True, "QUALIFIED", agent_tool={**TRIPLE, "extra": "ignored"})
        self.onboard()
        task_id = self.plan_task()
        with patch.object(self.controller, "_dispatch_verdict", lambda *_: self.verdict):
            receipt = self.controller.dispatch_task(task_id)
        self.assertEqual(TaskState.RUNNING, self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"])
        self.assertEqual(1, len(self.prepared))
        self.assertEqual(TRIPLE, self.prepared[0]["result_template"]["worker_configuration"]["agent_tool"])
        stored = json.loads(self.one("SELECT task_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))["task_packet_json"])
        self.assertEqual(self.prepared[0], stored, "the record of what the worker was given is what it was given")
        digest = self.one("SELECT configuration_digest FROM runtime_runs WHERE attempt_id=?", (receipt["attempt_id"],))["configuration_digest"]
        self.assertEqual(hashlib.sha256(json.dumps(self.prepared[0], sort_keys=True).encode()).hexdigest(), digest)


class WorkerSide(unittest.TestCase):
    """The worker's own check, on the real executor method with a state folder of its own."""

    def setUp(self) -> None:
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "worker"
        self.source = Path(self.temp.name) / "install" / "agent"
        self.source.parent.mkdir()
        self.write_source(QUALIFIED)
        self.store = AgentToolStore(self.root)

    def write_source(self, payload: bytes) -> None:
        self.source.write_bytes(payload)
        self.source.chmod(0o755)

    def job(self, tool: object = TRIPLE, kind: str = "STEP") -> JobExecution:
        job = JobExecution.__new__(JobExecution)
        job.kind = kind
        job.config = SimpleNamespace(root=self.root, agent_executable=str(self.source))
        template = {} if tool is None else {"agent_tool": tool}
        job.packet = {"result_template": {"worker_configuration": template}, "directory_grants": []}
        return job

    def refuses(self, job: JobExecution) -> JobFailed:
        with patch.object(executor, "supervisor_configuration", side_effect=AssertionError("a supervisor was configured")) as configured, self.assertRaises(JobFailed) as caught:
            job._start_agent(SimpleNamespace(model_identity="example/model"))
        configured.assert_not_called()
        return caught.exception

    def test_a_step_with_no_tool_is_refused_and_nothing_is_stored(self) -> None:
        for tool in (None, {}, {"adapter_id": RUNTIME_ADAPTER_ID, "version": VERSION}, {"adapter_id": RUNTIME_ADAPTER_ID, "sha256": SHA}, "not a mapping"):
            self.assertIn("sent no qualified agent tool", str(self.refuses(self.job(tool))))
        self.assertFalse((self.root / "agent-tools").exists())

    def test_another_adapter_is_refused(self) -> None:
        self.assertIn("not one this machine runs", str(self.refuses(self.job({**TRIPLE, "adapter_id": "example-other"}))))

    def test_the_same_version_with_other_bytes_is_refused_and_no_supervisor_is_configured(self) -> None:
        self.write_source(OTHER)                              # (it still says it is the qualified version)
        message = str(self.refuses(self.job()))
        self.assertIn("AGENT_TOOL_CANDIDATE_UNAVAILABLE", message)
        self.assertIn("not the qualified one", message)

    def test_a_missing_copy_is_made_from_the_configured_program_when_its_bytes_are_the_named_ones(self) -> None:
        tool = self.job()._qualified_agent_tool(self.job().packet)
        self.assertEqual((SHA, VERSION), (tool.sha256, tool.version))
        self.assertEqual(self.root / "agent-tools" / SHA / "agent", tool.program)
        self.assertEqual(QUALIFIED, tool.program.read_bytes())
        self.assertNotEqual(self.source, tool.program)

    def test_an_intact_copy_is_the_program_run_whatever_the_configured_program_is_now(self) -> None:
        stored = self.store.store(self.source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION)
        self.write_source(OTHER)
        tool = self.job()._qualified_agent_tool(self.job().packet)
        self.assertEqual((stored.program, SHA), (tool.program, tool.sha256))
        self.assertEqual(QUALIFIED, tool.program.read_bytes())

    def test_a_changed_copy_is_refused_and_stays_exactly_as_found(self) -> None:
        stored = self.store.store(self.source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION)
        stored.program.chmod(0o700)
        stored.program.write_bytes(QUALIFIED + b"# tampered\n")
        self.assertIn("no longer matches", str(self.refuses(self.job())))
        self.assertEqual(QUALIFIED + b"# tampered\n", stored.program.read_bytes(), "never repaired from the configured program")
        with self.assertRaises(AgentToolStoreError) as caught:
            self.store.lookup(SHA)
        self.assertEqual("AGENT_TOOL_COPY_CHANGED", caught.exception.code)

    def test_an_incomplete_copy_is_refused_and_not_repaired(self) -> None:
        stored = self.store.store(self.source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION)
        (stored.directory / "COMPLETE.json").unlink()
        self.refuses(self.job())
        self.assertFalse((stored.directory / "COMPLETE.json").exists())


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class WholePath(E2EWorld):
    def test_a_real_step_runs_the_workers_stored_copy_named_by_the_controller(self) -> None:
        seen: list[dict] = []
        real = executor.supervisor_configuration

        def record(**kwargs):
            seen.append({key: kwargs[key] for key in ("agent_executable", "agent_version", "agent_tool_sha256")})
            return real(**kwargs)

        self.make_ready_machine()
        sha = hashlib.sha256(self.agent.read_bytes()).hexdigest()
        with patch.object(executor, "supervisor_configuration", record):
            task_id = self.plan_step("named-tool")
            self.pump(lambda: self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'") != [], message="the step to come home verified")
        self.assertEqual([{"agent_executable": str(self.worker_root / "agent-tools" / sha / self.agent.name), "agent_version": "omp/18.0.6", "agent_tool_sha256": sha}], seen)
        packet = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.assertEqual({"adapter_id": RUNTIME_ADAPTER_ID, "version": "omp/18.0.6", "sha256": sha}, packet["result_template"]["worker_configuration"]["agent_tool"])


if __name__ == "__main__":
    unittest.main()
