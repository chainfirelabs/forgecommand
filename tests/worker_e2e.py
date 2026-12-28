"""The whole path, for real: a controller, the real worker listener on 127.0.0.1, the real worker code in its own state folder, the real supervisor and sandbox, and a stand-in agent
program and model endpoint.  Used by the Stage 18a end-to-end tests."""
from __future__ import annotations

import contextlib
import http.server
import json
import os
import shutil
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.documents import Documents
from forgecommand.pull_adapter import PullAdapter
from forgecommand.qualification_gate import QualificationVerdict
from forgecommand.service import run_maintenance_cycle
from forgecommand.worker import main as worker_main
from forgecommand.worker.config import WorkerConfig, WorkerEndpoint, load_config
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker_listener import WorkerListener
from forgecommand.worker_service import WorkerService
from tests import fast_fixtures
from tests.agent_tool_seam import stand_in_remote_agent_tool
from tests.test_machine_dispatch import REPOSITORY, MachineFixture

AGENT_SOURCE = Path(__file__).with_name("fake_agent.py")
MODEL_IDENTITY = "example-provider/example-model"
SERVED_MODEL = "example-model"
MACHINE = "example-machine"


class FakeModelServer:
    """A model endpoint that only answers the model list, like a server being healthy."""

    def __init__(self, host: str = "127.0.0.1") -> None:
        served = SERVED_MODEL

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = json.dumps({"data": [{"id": served}]}).encode()
                self.send_response(200 if self.path.startswith("/v1/models") else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        self.server = http.server.ThreadingHTTPServer((host, 0), Handler)
        self.url = f"http://{host}:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def setUpModule() -> None:   # noqa: N802 - used by the test modules that import this world
    fast_fixtures.use_scratch_databases()


class E2EWorld(MachineFixture):
    """A controller with the pull adapter installed and the worker listener running; a worker can be enrolled, approved and started."""

    agent_mode = "normal"
    lease_seconds = 120

    def setUp(self) -> None:
        super().setUp()
        self.controller.machine_adapter = PullAdapter(self.controller.db, self.controller.settings.runtime_dir, git=self.controller.git, registry=self.controller.registry,
                                                      documents=lambda: Documents(self.controller.db, lambda: self.controller.settings))
        self.adapter = self.controller.machine_adapter
        verdict = patch("forgecommand.qualification_gate.qualified_capability", lambda *args, **kwargs: QualificationVerdict(True, "QUALIFIED", agent_tool=self.qualified_tool()))
        verdict.start()
        self.addCleanup(verdict.stop)
        self.model = FakeModelServer()
        self.addCleanup(self.model.stop)
        from forgecommand.activity import ActivityStore
        self.service = WorkerService(self.controller.db, self.controller.enrollment, self.controller.settings.runtime_dir, activity=ActivityStore(self.controller.db))
        self.listener = WorkerListener(self.service, self.controller.enrollment, self.controller.enrollment.authority, listen="127.0.0.1:0", names=["worker.example.test"]).start()
        self.addCleanup(self.listener.stop)
        self.worker_root = Path(self.temp.name) / "worker-state"
        self.agent = Path(self.temp.name) / "agent" / "fake-agent"
        self.agent.parent.mkdir()
        self.agent.write_text(AGENT_SOURCE.read_text().replace('MODE = "normal"', f'MODE = "{self.agent_mode}"'))
        self.agent.chmod(0o755)
        stand_in_remote_agent_tool(self.controller, self.agent, version="omp/18.0.6")      # (FC-48d1a: the step names the stand-in agent's version and hash)
        self.runner: WorkerRunner | None = None
        self.runner_thread: threading.Thread | None = None
        self.addCleanup(self.stop_worker)
        # a stopping worker is not held up by a long wait for work, and the lease and heartbeat are short enough for a test
        for target, value in (("forgecommand.worker.runner.POLL_WAIT_SECONDS", 2), ("forgecommand.worker.runner.HEARTBEAT_SECONDS", 1), ("forgecommand.worker_service.LEASE_SECONDS", self.lease_seconds)):
            patcher = patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    # ---- the worker
    def worker_config(self) -> WorkerConfig:
        return WorkerConfig(root=self.worker_root, controller=f"127.0.0.1:{self.listener.port}", concurrency=1, agent_executable=str(self.agent),
                            endpoints=(WorkerEndpoint(name="local-model", url=self.model.url, model_identity=MODEL_IDENTITY, served_model_id=SERVED_MODEL, context_capacity=65536,
                                                      max_output_tokens=8192, supports_developer_role=True, supports_multiple_system_messages=True),))

    def qualified_tool(self) -> dict[str, str]:
        """FC-48d2b: the agent tool the stand-in qualification names (a cluster's machine test binds it): the stand-in agent's own bytes and version."""
        import hashlib
        return {"adapter_id": "omp-acp", "version": "omp/18.0.6", "sha256": hashlib.sha256(self.agent.read_bytes()).hexdigest()}

    def enroll_worker(self, machine_id: str = MACHINE) -> None:
        config = self.worker_config()
        config.save()
        issued = self.controller.create_enrollment_code(machine_id, actor="admin")
        import io
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = worker_main.main(["--root", str(self.worker_root), "--json", "enroll", "--controller", f"127.0.0.1:{self.listener.port}", "--code", issued["code"]])
        self.assertEqual(0, code, output.getvalue())

    def approve(self, *, trust_zone: str = "managed") -> None:
        self.controller.approve_machine(MACHINE, actor="operator", admin=trust_zone == "managed", trust_zone=trust_zone, repositories=[REPOSITORY], concurrency=1)

    def start_worker(self) -> WorkerRunner:
        config = load_config(self.worker_root)
        self.runner = WorkerRunner(config, quick_self_test=True)
        self.runner_thread = threading.Thread(target=self.runner.run_forever, daemon=True)
        self.runner_thread.start()
        return self.runner

    def blackout(self, down: bool) -> None:
        """Cut (or restore) every connection the running worker makes to the controller."""
        from forgecommand.worker.client import ControllerUnreachable
        assert self.runner is not None
        if down:
            self._real_client = self.runner.client

            def unreachable():
                raise ControllerUnreachable("the network is down (test)")
            self.runner.client = unreachable
        else:
            self.runner.client = self._real_client

    def run_state(self, task_id: str) -> str | None:
        """The state of the agent's run for a task in the worker's own ledger."""
        attempt = self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))
        if not attempt or self.runner is None:
            return None
        rows = self.runner.ledger.query("SELECT state FROM runtime_runs WHERE attempt_id=?", (attempt[0][0],))
        return None if not rows else str(rows[0]["state"])

    def worker_job(self, job_id: str):
        assert self.runner is not None
        return self.runner.jobs.get(job_id)

    def ledger_state(self, job_id: str) -> str | None:
        assert self.runner is not None
        rows = self.runner.ledger.query("SELECT state FROM jobs WHERE job_id=?", (job_id,))
        return None if not rows else str(rows[0]["state"])

    def stop_worker(self) -> None:
        if self.runner is not None:
            self.runner.stop()
            for job in list(self.runner.jobs.values()):
                job.release_requested.set()
            if self.runner_thread is not None:
                self.runner_thread.join(timeout=30)
            for job in list(self.runner.jobs.values()):
                with contextlib.suppress(Exception):
                    job.stop_requested.set()
                    job.stop_agent()
                job.thread.join(timeout=10)
            self.runner = None

    # ---- driving the controller as its maintenance loop does
    def pump(self, until, *, seconds: float = 90.0, message: str = "the condition") -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            run_maintenance_cycle(self.controller)
            if until():
                return
            time.sleep(0.4)
        self.fail(f"timed out waiting for {message}")

    def machine_row(self) -> dict:
        return dict(self.controller.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (MACHINE,))[0])

    def make_ready_machine(self, *, trust_zone: str = "managed") -> None:
        """Enroll, approve, run the test job through the real worker, and wait until the machine is approved."""
        self.enroll_worker()
        self.approve(trust_zone=trust_zone)
        self.start_worker()
        self.pump(lambda: self.machine_row()["state"] == "APPROVED", message="the machine's test job to pass")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET cost_rank=1 WHERE machine_id=?", (MACHINE,))

    # ---- steps
    def plan_step(self, name: str, goal: str = "change one bounded file", *, checks: tuple[str, ...] = ("python3 -m py_compile feature.py",), path: str = "feature.py") -> str:
        from datetime import UTC, datetime
        from forgecommand.contracts import TaskBrief
        from forgecommand.orchestration import PlanSpec
        brief = TaskBrief.legacy(task_id=name, repository_id=REPOSITORY, objective=goal, write_scope=[path], checks=list(checks), created_at=datetime.now(UTC).isoformat(),
                                 submitter_identity="planner/identity")
        spec = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "planner/identity", "brief_digest": brief.digest, "repository_id": brief.repository_id,
            "nodes": [{
                "node_id": "change", "task_type": "implementation", "title": goal[:80], "objective": brief.goal, "dependencies": [], "read_scope": [path], "write_scope": [path],
                "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation", "minimum_context": 32768, "slots": 1, "checks": list(checks), "required_inputs": ["brief"],
                "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "bounded candidate"}],
            }],
        })
        submitted = self.controller.submit_objective(
            brief, risk_class="LOW", plan_spec=spec,
            structured_invocation={"request_digest": "a" * 64, "output_digest": "b" * 64, "mode": "CODEX", "planner_identity": "planner/identity", "model_identity": "model", "fallback_from": None})
        task_id = str(self.controller.db.query("SELECT task_id FROM plan_nodes WHERE plan_id=?", (submitted["plan_id"],))[0]["task_id"])
        self.controller.refresh_ready()
        return task_id

    def task_state(self, task_id: str) -> str:
        return str(self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def job(self, task_id: str) -> dict:
        return dict(self.controller.db.query("SELECT * FROM worker_jobs WHERE task_id=? ORDER BY offered_at DESC", (task_id,))[0])
