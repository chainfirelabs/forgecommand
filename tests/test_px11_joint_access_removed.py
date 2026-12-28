"""FC-PX-11 W2c-4, the joint run: an access removal that cuts an input download mid-stream, between this controller and the PINNED worker (FC_PX11_WORKER_TREE, for example a detached
checkout of the worker commit; else this checkout, which after the merge is both trees; read-only, never modified).

The worker half runs in a child process importing ``forgecommand`` from the worker tree; this process is the controller.  The child drives the worker's real ``JobExecution.download_inputs``
(its real client underneath: ``ControllerClient`` over real TLS 1.3, or ``StdioClient`` over real frames on real pipes to the real ``SessionConnection``) and reports, for each attempt, the
reason the worker would record.  Its writes are slowed (never parked) so the removal lands while the stream runs.  Attempt 1 is cut mid-stream by the removal; attempt 2 is the same
input asked again.

What the pinned worker does (79eb69aa): it names the removal only when the answer's HEAD is 409 access_removed.  It does not read an ABORT's reason and it does not ask again after a
mid-stream cut, so attempt 1 is reported as an unreachable controller; the tests that pin "the worker reports the plain access-removed reason for the cut itself" are expected failures until
the worker reads the controller's signal (the decision is recorded in results/px11-w2c4.md).  The test is skipped, named, when the worker tree is not reachable, and fails instead under FC_PX11_REQUIRE_JOINT=1 (the gate; tests/px11_joint.py).
"""
from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand.access_fence import AccessCause
from forgecommand.pull_adapter import PullAdapter, job_directory, write_private
from forgecommand.ssh_sessions import SessionConnection
from forgecommand.worker.stdio import HELLO, Channel
from tests.ssh_e2e import MACHINE, SshWorld, setUpModule  # noqa: F401  (the module-level scratch setup)
from tests.test_worker_stdio import FakeProcess
from tests import px11_joint
from tests.worker_world import ListenerWorld

WORKER_TREE = px11_joint.worker_tree()      # (FC_PX11_WORKER_TREE, else this checkout: the merged commit is both trees)
MIB = 1 << 20
SIZE = 16 * MIB

CHILD = r'''
import json, os, sys, threading, time
from pathlib import Path
from types import SimpleNamespace
from forgecommand.worker import client as client_module, stdio as stdio_module
from forgecommand.worker.executor import JobAborted, JobExecution

cfg = json.loads(sys.argv[1])
aborts = []
real_put = stdio_module._Incoming.put
def put(self, kind, value=None):
    if kind == "abort":
        aborts.append(value)
    return real_put(self, kind, value)
stdio_module._Incoming.put = put

if cfg["transport"] == "tls":
    client = client_module.ControllerClient("127.0.0.1", cfg["port"], authority_path=cfg["authority"], certificate_path=cfg["certificate"], key_path=cfg["key"], server_name="127.0.0.1")
else:
    channel = stdio_module.Channel(os.fdopen(cfg["read"], "rb"), os.fdopen(cfg["write"], "wb", buffering=0))
    client = stdio_module.StdioClient(channel, timeout=10.0)
    client.start("0.1.0")

real_fdopen = os.fdopen
said = threading.Event()
class Slow:
    def __init__(self, handle): self.h = handle
    def write(self, data):
        if not said.is_set():
            said.set(); print("WROTE", flush=True)
        time.sleep(0.01)
        return self.h.write(data)
    def __enter__(self): return self
    def __exit__(self, *a): return self.h.__exit__(*a)
    def __getattr__(self, name): return getattr(self.h, name)
def fdopen(fd, mode="r", *a, **k):
    h = real_fdopen(fd, mode, *a, **k)
    return Slow(h) if "w" in mode else h
os.fdopen = fdopen

directory = Path(cfg["dir"])
(directory / "inputs").mkdir(exist_ok=True)
job = SimpleNamespace(grant={"inputs": [{"name": "bundle", "sha256": cfg["sha256"], "bytes": cfg["bytes"]}]}, job_id=cfg["job"], directory=directory, transfers=0,
                      runner=SimpleNamespace(stopping=threading.Event()), _repository_id=lambda: cfg["pair"], stop_waiting=lambda: False)
attempts = []
for attempt in (1, 2):
    try:
        JobExecution.download_inputs(job, client)
        attempts.append({"reason": None})
    except JobAborted as exc:
        attempts.append({"reason": str(exc), "cause": type(exc.__cause__).__name__})
print("RESULT " + json.dumps({"attempts": attempts, "aborts": aborts, "plain": client_module.ACCESS_REMOVED_REASON, "partial": (directory / "inputs" / "bundle").exists()}), flush=True)
'''


def reachable() -> bool:
    client = WORKER_TREE / "src" / "forgecommand" / "worker" / "client.py"
    return client.is_file() and "AccessRemovedByController" in client.read_text(encoding="utf-8")


class JointRun:
    """The child process and its conversation, for either transport."""

    def __init__(self, case: unittest.TestCase, config: dict, *, pass_fds: tuple[int, ...] = ()) -> None:
        self.directory = tempfile.TemporaryDirectory()
        case.addCleanup(self.directory.cleanup)
        script = Path(self.directory.name) / "child.py"
        script.write_text(CHILD)
        work = Path(self.directory.name) / "job"
        work.mkdir()
        env = {**os.environ, "PYTHONPATH": str(WORKER_TREE / "src")}
        self.process = subprocess.Popen([sys.executable, str(script), json.dumps({**config, "dir": str(work)})], stdout=subprocess.PIPE, text=True, env=env, cwd=self.directory.name,
                                        pass_fds=pass_fds)
        case.addCleanup(self.stop)

    def stop(self) -> None:
        self.process.kill()
        self.process.wait(10)
        self.process.stdout.close()

    def line(self) -> str:
        return self.process.stdout.readline().strip()

    def result(self) -> dict:
        while True:
            line = self.line()
            if not line:
                raise AssertionError("the worker child ended without a result")
            if line.startswith("RESULT "):
                return json.loads(line[len("RESULT "):])


@px11_joint.joint(reachable(), f"the pinned worker tree ({WORKER_TREE}) with AccessRemovedByController is not reachable: set FC_PX11_WORKER_TREE")
class JointTlsAccessRemovedTests(ListenerWorld):
    def run_cut(self) -> dict:
        _answer, identity = self.enroll()
        self.approve_directly()
        self.service.enrollment.access.job_repository = lambda job_id: "acme/app"
        self.service.enrollment.access.state_dir = None
        job_id = "joint-cut-tls"
        directory = job_directory(self.runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700)
        packet_digest, packet_size = write_private(directory / "inputs" / "packet", b'{"repository_id": "acme/app"}')
        digest, size = write_private(directory / "inputs" / "bundle", os.urandom(1024) * (SIZE // 1024))
        adapter = PullAdapter(self.db, self.runtime, clock=lambda: self.now)
        raw = sqlite3.connect(self.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")
        adapter.create_job(raw, job_id=job_id, kind="STEP", machine_id="example-machine", dispatch_id=job_id, runner_id="runner-1", endpoint_name="local-model", base_sha="a" * 40,
                           packet_sha256=packet_digest, inputs=[{"name": "packet", "sha256": packet_digest, "bytes": packet_size}, {"name": "bundle", "sha256": digest, "bytes": size}],
                           documents_delivered=False, task_id="t", attempt_id="a", lease_id="l")
        raw.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (job_id,))
        raw.commit()
        raw.close()
        run = JointRun(self, {"transport": "tls", "port": self.port, "authority": str(identity.authority_path), "certificate": str(identity.certificate_path), "key": str(identity.key_path),
                              "job": job_id, "sha256": digest, "bytes": size, "pair": "acme/app"})
        self.assertEqual("WROTE", run.line())
        self.service.remove_access(AccessCause.REPOSITORY_REMOVED, "example-machine", ["acme/app"], actor="admin", reason="test")
        result = run.result()
        sys.stderr.write(f"PX11-JOINT access-removed tls {json.dumps(result)}\n")
        return result

    def test_the_cut_ends_the_download_and_the_next_request_is_reported_with_the_plain_reason(self) -> None:
        result = self.run_cut()
        first, second = result["attempts"]
        self.assertIsNotNone(first["reason"], "the stream was cut, not completed")
        self.assertFalse(result["partial"], "nothing partial is left")
        self.assertEqual(result["plain"], second["reason"], "the next request for the input: 409 access_removed, the worker's plain reason")
        self.assertEqual("AccessRemovedByController", second["cause"])

    def test_the_cut_itself_is_reported_with_the_plain_reason(self) -> None:
        """Expected to fail against worker 79eb69aa: a TLS cut is a closed connection after the head, and that worker neither asks again nor reads any signal for it."""
        first = self.run_cut()["attempts"][0]
        self.assertEqual("AccessRemovedByController", first["cause"])


@px11_joint.joint(reachable(), f"the pinned worker tree ({WORKER_TREE}) with AccessRemovedByController is not reachable: set FC_PX11_WORKER_TREE")
class JointSshAccessRemovedTests(SshWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_machine()
        to_controller_r, to_controller_w = os.pipe()
        to_worker_r, to_worker_w = os.pipe()
        self.controller_channel = Channel(os.fdopen(to_controller_r, "rb"), os.fdopen(to_worker_w, "wb", buffering=0))
        self.child_fds = (to_worker_r, to_controller_w)
        self.addCleanup(self.close_channel)
        self.stopping = threading.Event()
        self.addCleanup(self.stopping.set)

    def close_channel(self) -> None:
        self.controller_channel.close()
        for handle in (self.controller_channel.writer, self.controller_channel.reader):
            with contextlib.suppress(OSError, ValueError):
                handle.close()

    def open_session(self) -> None:
        """After the child started: read its hello, answer it, and run the session (as SessionWorld does, with the worker in the child)."""
        for descriptor in self.child_fds:
            os.close(descriptor)
        frame = self.controller_channel.read_frame()
        self.assertEqual(HELLO, frame[0])
        hello = self.controller_channel.parse_head(frame[2])
        opened = SimpleNamespace(channel=self.controller_channel, process=FakeProcess(), key_file=None, hello=hello)
        self.connection = SessionConnection(opened, MACHINE, self.controller.enrollment, self.service, stopping=self.stopping)
        self.connection.greet()
        thread = threading.Thread(target=self.connection.run, daemon=True)
        thread.start()
        self.addCleanup(self.connection.close)

    def run_cut(self) -> dict:
        self.assertTrue(self.controller.ssh_check(MACHINE, actor="admin")["passed"])      # (the standing a real machine has when it is handed an input: checked and approved)
        self.approve_ssh()
        self.controller.enrollment.access.state_dir = None
        job_id = self.fabricated_job("joint-cut-ssh", "MACHINE_TEST", "GRANTED")
        digest, size = write_private(job_directory(self.controller.settings.runtime_dir, job_id) / "inputs" / "bundle", os.urandom(1024) * (SIZE // 1024))
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes) VALUES(?,?,?,?)", (job_id, "bundle", digest, size))
        run = JointRun(self, {"transport": "ssh", "read": self.child_fds[0], "write": self.child_fds[1], "job": job_id, "sha256": digest, "bytes": size, "pair": None},
                       pass_fds=self.child_fds)
        self.open_session()
        self.assertEqual("WROTE", run.line())
        self.controller.enrollment.access.remove(AccessCause.QUARANTINE, MACHINE, actor="admin", reason="test")
        result = run.result()
        sys.stderr.write(f"PX11-JOINT access-removed ssh {json.dumps(result)}\n")
        return result

    def test_the_cut_carries_the_reason_and_the_next_request_is_reported_with_the_plain_reason(self) -> None:
        result = self.run_cut()
        first, second = result["attempts"]
        self.assertIsNotNone(first["reason"], "the stream was cut, not completed")
        self.assertIn("access_removed", result["aborts"], "the ABORT that cut the stream reached the worker with the reason access_removed")
        self.assertFalse(result["partial"], "nothing partial is left")
        self.assertEqual(result["plain"], second["reason"], "the next request for the input on the same channel: 409 access_removed, the worker's plain reason")
        self.assertEqual("AccessRemovedByController", second["cause"])

    def test_the_cut_itself_is_reported_with_the_plain_reason(self) -> None:
        """Expected to fail against worker 79eb69aa: it receives the ABORT's reason but does not read it (``_chunk`` raises a plain ControllerUnreachable) and does not ask again."""
        first = self.run_cut()["attempts"][0]
        self.assertEqual("AccessRemovedByController", first["cause"])


if __name__ == "__main__":
    unittest.main()
