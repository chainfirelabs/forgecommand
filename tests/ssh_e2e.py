"""The whole SSH path, for real: a controller, its SSH sessions (the system's OpenSSH client), a real OpenSSH server started by the test with a forced command, the real worker code behind that
command (its own state folder), and a stand-in agent program and model endpoint.  Used by the Stage 18c tests."""
from __future__ import annotations

import json
import os
import shutil
import sys
import threading
import unittest
from pathlib import Path

from forgecommand.key_service import KeyService
from forgecommand.kube_adapter import build_machine_adapter
from forgecommand.ssh_sessions import SshSessionManager
from forgecommand.worker.config import WorkerConfig, WorkerEndpoint
from tests.ssh_world import FORCED_COMMAND, NEEDS_SSH, TestSshd, private_key_body
from tests.worker_e2e import MACHINE, MODEL_IDENTITY, SERVED_MODEL, E2EWorld, setUpModule  # noqa: F401

NEEDS = bool(shutil.which("git") and os.path.exists("/usr/bin/bwrap") and NEEDS_SSH)
KEY_NAME = "ssh-key-one"


@unittest.skipUnless(NEEDS, "OpenSSH (sshd, ssh, ssh-keygen), git and bubblewrap are needed")
class SshWorld(E2EWorld):
    """A controller with the router chain (Kubernetes -> SSH -> pull) installed, a test OpenSSH server, and an SSH machine that can be added, checked, approved and run."""

    forced_extra = ""

    def setUp(self) -> None:
        super().setUp()
        self.controller.machine_adapter = build_machine_adapter(self.controller)
        self.adapter = self.controller.machine_adapter
        self.ssh_dir = Path(self.temp.name) / "sshd"
        self.test_config = Path(self.temp.name) / "forced-command.json"
        self.test_config.write_text(json.dumps(self.forced_configuration()), encoding="utf-8")
        self.worker_root = Path(self.temp.name) / "ssh-worker-state"
        self.sshd = TestSshd(self.ssh_dir, forced_command=self.forced_command()).start()
        self.addCleanup(self.sshd.stop)
        self.manager: SshSessionManager | None = None
        self.addCleanup(self.stop_sessions)

    # ---- the pieces
    def forced_configuration(self) -> dict:
        """What the test's forced command is told (see ``ssh_forced_command.py``): nothing by default."""
        return {}

    def forced_command(self) -> str:
        return f"{sys.executable} {FORCED_COMMAND} --test-config {self.test_config} --root {self.worker_root} stdio"

    def write_worker_config(self) -> None:
        WorkerConfig(root=self.worker_root, concurrency=1, agent_executable=str(self.agent),
                     endpoints=(WorkerEndpoint(name="local-model", url=self.model.url, model_identity=MODEL_IDENTITY, served_model_id=SERVED_MODEL, context_capacity=65536, max_output_tokens=8192,
                                               supports_developer_role=True, supports_multiple_system_messages=True),)).save()

    def keys(self):
        return KeyService(self.controller.db, state_dir=Path(self.controller.settings.database).parent).store

    def store_key(self, name: str = KEY_NAME, *, hosts: tuple[str, ...] = ("127.0.0.1",), path: Path | None = None) -> None:
        self.keys().add(name, source="encrypted", hosts=list(hosts), value=private_key_body(path or self.ssh_dir / "user_key"), actor="admin", entered_via="command-line", presence="workstation",
                        purpose="ssh")

    def add_machine(self, machine_id: str = MACHINE, **changes) -> dict:
        self.write_worker_config()
        if self.keys().get(KEY_NAME) is None:
            self.store_key()
        options = {"host": "127.0.0.1", "port": self.sshd.port, "user": self.sshd.user, "key_name": KEY_NAME, "host_key": self.sshd.host_public, "host_key_fingerprint": None,
                   "actor": "admin", "reason": "a test machine"}
        options.update(changes)
        return self.controller.ssh_add(machine_id, **options)

    def start_sessions(self) -> SshSessionManager:
        service = self.service
        self.manager = SshSessionManager(self.controller.db, self.controller.enrollment, service, self.controller.ssh_machines, self.controller.ssh_connector())
        self.controller.ssh_sessions_manager = self.manager
        self.manager.sync()
        return self.manager

    def stop_sessions(self) -> None:
        if self.manager is not None:
            self.manager.stop()
            self.manager = None

    def session_row(self, machine_id: str = MACHINE) -> dict | None:
        rows = self.controller.db.query("SELECT * FROM ssh_sessions WHERE machine_id=? ORDER BY started_at DESC, rowid DESC LIMIT 1", (machine_id,))
        return dict(rows[0]) if rows else None

    def wait_connected(self, seconds: float = 60.0) -> None:
        import time
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            row = self.session_row()
            if row is not None and row["state"] == "CONNECTED":
                return
            time.sleep(0.2)
        self.fail(f"no session opened: {self.session_row()}")

    def approve_ssh(self, *, trust_zone: str = "managed") -> None:
        self.controller.approve_machine(MACHINE, actor="operator", admin=trust_zone == "managed", trust_zone=trust_zone, repositories=[self.repository_id], concurrency=1)

    @property
    def repository_id(self) -> str:
        from tests.test_machine_dispatch import REPOSITORY
        return REPOSITORY

    def make_ready_ssh_machine(self, *, trust_zone: str = "managed") -> None:
        """Add the machine, check it, approve it, let its test job run over the session, and wait until it is approved."""
        self.add_machine()
        checked = self.controller.ssh_check(MACHINE, actor="admin")
        self.assertTrue(checked["passed"], checked)
        self.approve_ssh(trust_zone=trust_zone)
        self.start_sessions()
        self.pump(lambda: self.machine_row()["state"] == "APPROVED", seconds=120, message="the machine's test job to pass over SSH")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET cost_rank=1 WHERE machine_id=?", (MACHINE,))

    def report_body(self, **changes) -> dict:
        """What a worker's report says: facts, a self-test that passes, the one model endpoint, and the unit state of the services its own list allows."""
        body = {"facts": {"os": "linux", "arch": "x86_64", "cpu_cores": 8, "memory_mib": 32768, "gpu_count": 0, "worker_version": "0.1.0", "hostname_label": "example-host",
                          "toolchains": [{"name": "python", "version": "3.12.3"}], "agent_tool": {"adapter_id": "omp-acp", "version": "example-agent/1.0", "sha256": "a" * 64}},
                "self_test": {name: {"ok": True, "detail": "ok"} for name in ("sandbox", "network", "read_only_root", "git", "model_runtime")},
                "endpoints": [{"name": "local-model", "model_identity": MODEL_IDENTITY, "served_model_id": SERVED_MODEL, "healthy": True, "context_capacity": 65536}],
                "services": [{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model", "active": "active", "main_pid": 1000, "since": "2026-10-14T00:00:00"}]}
        body.update(changes)
        return body

    def send_report(self, **changes) -> dict:
        """The worker's report arrives (through the same service method a session or the listener calls)."""
        machine = self.controller.enrollment.session_machine(MACHINE)
        return self.service.report(machine, self.report_body(**changes))

    def approve_without_session(self) -> None:
        """An approved SSH machine without running its test job over a session: the check and the test are recorded as passed (the approval flow itself is tested elsewhere), the way
        ``approve_directly`` does for the listener's worker."""
        self.add_machine()
        self.send_report()
        stored = self.controller.ssh_machines.current(MACHINE)
        self.controller.ssh_machines.record_check(MACHINE, stored, "CHECK", "PASSED", {"findings": []}, actor="admin")
        approval = {"trust_zone": "restricted", "repositories": [self.repository_id], "concurrency": 1, "network_zone": "private-lan", "approved_by": "operator", "approved_at": "t", "kind": "SSH",
                    "config_version": 1, "config_digest": stored.digest, "host_key_fingerprint": stored.config.host_key.fingerprint}
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING' WHERE machine_id=?", (json.dumps(approval), MACHINE))
        job_id = self.fabricated_job("mt-approval", "MACHINE_TEST", "FINISHED")
        self.controller.complete_machine_approval(MACHINE, {"passed": True, "job_id": job_id, "checks": [{"name": "fabricated", "ok": True, "detail": "the test"}]})
        self.controller._refresh_machine_capabilities(MACHINE, force=True)
        self.assertEqual("APPROVED", self.machine_row()["state"])
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET cost_rank=1 WHERE machine_id=?", (MACHINE,))      # (steps go to the machine, as in the other end-to-end worlds)

    def fabricated_job(self, job_id: str, kind: str, state: str, *, endpoint: str = "local-model") -> str:
        """A job row in the given state without a worker behind it (so a test can say 'a step is running on this endpoint')."""
        from forgecommand.pull_adapter import job_directory, write_private
        adapter = self.controller.machine_adapter.pull
        directory = job_directory(self.controller.settings.runtime_dir, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700, exist_ok=True)
        (directory / "artifacts").mkdir(mode=0o700, exist_ok=True)
        digest, size = write_private(directory / "inputs" / "packet", b'{"packet": true}')
        with self.controller.db.transaction() as connection:
            adapter.create_job(connection, job_id=job_id, kind=kind, machine_id=MACHINE, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name=endpoint, base_sha="a" * 40,
                               packet_sha256=digest, inputs=[{"name": "packet", "sha256": digest, "bytes": size}], documents_delivered=False)
            for step in {"OFFERED": (), "GRANTED": ("GRANTED",), "ACCEPTED": ("GRANTED", "ACCEPTED"), "FINISHED": ("GRANTED", "ACCEPTED", "FINISHED")}.get(state, (state,)):
                if step == "FINISHED":
                    connection.execute("UPDATE worker_jobs SET state='FINISHED',manifest_json='{}',manifest_digest=?,finished_at='2026-10-14T00:00:00+00:00' WHERE job_id=?", ("c" * 64, job_id))
                else:
                    connection.execute("UPDATE worker_jobs SET state=?,lease_expires_at='2999-01-01T00:00:00+00:00' WHERE job_id=?", (step, job_id))
        return job_id

    def cut_session(self) -> None:
        """Drop the session as a network failure would: the SSH client process is killed, so the worker's standard input ends."""
        assert self.manager is not None
        thread = self.manager.threads[MACHINE]
        connection = thread.connection
        assert connection is not None
        connection.opened.process.kill()

    # the E2E world's own worker is not used here
    def stop_worker(self) -> None:  # noqa: D401 - nothing runs in this process
        return None
