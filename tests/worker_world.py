"""Shared fixtures for the Stage 18a worker tests: a controller database, the machine authority (real OpenSSL), reports and requests like a worker's."""
from __future__ import annotations

import copy
import shutil
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand.database import Database
from forgecommand.enrollment import Enrollment
from forgecommand.machine_ca import MachineAuthority
from forgecommand.worker.identity import WorkerIdentity

OPENSSL = shutil.which("openssl")


def check(ok: bool = True, detail: str = "") -> dict:
    return {"ok": ok, "detail": detail}


def good_report(**changes: object) -> dict:
    """A worker's report as the protocol shapes it: facts, a self-test that passes, and one model endpoint."""
    report = {
        "facts": {"os": "linux", "arch": "x86_64", "cpu_cores": 8, "memory_mib": 32768, "gpu_count": 0, "worker_version": "0.1.0", "hostname_label": "example-host",
                  "toolchains": [{"name": "python", "version": "3.12.3"}, {"name": "git", "version": "2.43.0"}]},
        "self_test": {"sandbox": check(True, "the sandbox starts"), "network": check(True, "verified"), "read_only_root": check(True, "the system folders are read-only"),
                      "git": check(True, "git works"), "model_runtime": check(True, "the agent program is installed")},
        "endpoints": [{"name": "local-model", "model_identity": "example-provider/example-model", "served_model_id": "example-model", "healthy": True,
                       "context_capacity": 65536}],
    }
    report.update(copy.deepcopy(changes))
    return report


def request_for(root: Path, *, replace_key: bool = True) -> str:
    return WorkerIdentity(root).make_request()


class AuthorityWorld(unittest.TestCase):
    """A scratch controller database with a clock the test can move, and a machine authority in its state directory."""

    def setUp(self) -> None:
        if OPENSSL is None:
            self.skipTest("the OpenSSL command-line tool is not installed")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"
        self.state.mkdir()
        self.now = datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=1)   # certificates carry the system's dates and are judged on this clock: it starts just after the real time, so the authority and leaves made during setup are already valid
        self.db = Database(self.state / "controller.sqlite3")
        self.db.migrate()
        self.authority = MachineAuthority(self.state)
        self.enrollment = Enrollment(self.db, self.authority, clock=lambda: self.now)

    def advance(self, **delta: int) -> None:
        self.now += timedelta(**delta)

    def worker_dir(self, name: str = "worker") -> Path:
        return Path(self.temp.name) / name / "identity"

    def enroll(self, machine_id: str = "example-machine", *, report: dict | None = None, name: str = "worker") -> tuple[dict, WorkerIdentity]:
        issued = self.enrollment.create_code(machine_id, actor="admin")
        identity = WorkerIdentity(self.worker_dir(name))
        request = identity.make_request()
        answer = self.enrollment.enroll(issued["code"], request, report or good_report())
        identity.store_authority(answer["authority_pem"], issued["authority_fingerprint"])
        identity.store_certificate(answer["certificate_pem"])
        return answer, identity

    @staticmethod
    def certificate_text(pem: str) -> str:
        return subprocess.run(["openssl", "x509", "-noout", "-text"], input=pem.encode(), capture_output=True, check=True).stdout.decode()


class ListenerWorld(AuthorityWorld):
    """The real worker listener on 127.0.0.1 (an ephemeral port), a real TLS client, and the controller's database behind it."""

    def setUp(self) -> None:
        super().setUp()
        from forgecommand.worker.client import ControllerClient
        from forgecommand.worker_listener import WorkerListener
        from forgecommand.worker_service import WorkerService
        self.ControllerClient = ControllerClient
        self.runtime = self.state / "runtime"
        self.runtime.mkdir()
        self.service = WorkerService(self.db, self.enrollment, self.runtime, clock=lambda: self.now)
        self.listener = WorkerListener(self.service, self.enrollment, self.authority, listen="127.0.0.1:0", names=["worker.example.test"]).start()
        self.addCleanup(self.listener.stop)
        self.port = self.listener.port

    def client(self, identity=None, *, verify: bool = True, name: str = "127.0.0.1"):
        """A client for the listener; with an enrolled identity it presents that machine's certificate."""
        if identity is None:
            return self.ControllerClient("127.0.0.1", self.port, authority_path=self.authority.certificate_path if verify else None, verify=verify, server_name=name)
        return self.ControllerClient("127.0.0.1", self.port, authority_path=identity.authority_path, certificate_path=identity.certificate_path, key_path=identity.key_path, server_name=name)

    def approve_directly(self, machine_id: str = "example-machine", *, concurrency: int = 2, trust_zone: str = "restricted") -> None:
        """Skip the test job: the machine is APPROVED in the database (the approval flow itself is tested elsewhere)."""
        import json
        approval = {"trust_zone": trust_zone, "repositories": ["acme/app"], "concurrency": concurrency, "network_zone": "private-lan", "approved_by": "admin", "approved_at": "t"}
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PASSED',state='APPROVED' WHERE machine_id=?", (json.dumps(approval), machine_id))

    def offer_job(self, machine_id: str = "example-machine", job_id: str = "mt-job-1", *, kind: str = "MACHINE_TEST", state: str = "OFFERED",
                  task_id: str | None = None, attempt_id: str | None = None, lease_id: str | None = None) -> None:
        from forgecommand.pull_adapter import PullAdapter, job_directory, write_private
        adapter = PullAdapter(self.db, self.runtime, clock=lambda: self.now)
        directory = job_directory(self.runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700, exist_ok=True)
        (directory / "artifacts").mkdir(mode=0o700, exist_ok=True)
        digest, size = write_private(directory / "inputs" / "packet", b'{"packet": true}')
        with self.db.transaction() as connection:
            adapter.create_job(connection, job_id=job_id, kind=kind, machine_id=machine_id, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name="local-model",
                               base_sha="a" * 40, packet_sha256=digest, inputs=[{"name": "packet", "sha256": digest, "bytes": size}], documents_delivered=False,
                               task_id=task_id, attempt_id=attempt_id, lease_id=lease_id)
            for step in {"ACCEPTED": ("GRANTED", "ACCEPTED")}.get(state, () if state == "OFFERED" else (state,)):
                connection.execute("UPDATE worker_jobs SET state=? WHERE job_id=?", (step, job_id))
