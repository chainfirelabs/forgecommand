"""FC-PX-11 W2c-4: an access removal is visible to the worker as such, on both transports.

* a refusal for a removed access answers 409 with the error code ``access_removed`` (every other refusal keeps its own code);
* an ssh/stdio input stream cut by a removal is aborted with the reason ``access_removed``;
* after a removal cut a download (and released the job), the next request for that input is answered 409 ``access_removed``, with no new channel.

Real frames over real pipes through the real ``SessionConnection`` for SSH/stdio, and a real TLS 1.3 connection to the real ``WorkerListener`` for TLS.  The pinned worker's side is
``tests/test_px11_joint_access_removed.py``.
"""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import ssl
import threading
import time
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from forgecommand.access_fence import ACCESS_REMOVED_CODE, AccessCause, AccessRemoved, ChunkDeadline, PreconditionChanged
from forgecommand.errors import ConductorError
from forgecommand.project_cache import ACCESS_RELEASE_PREFIX
from forgecommand.pull_adapter import PullAdapter, job_directory, write_private
from forgecommand.worker.stdio import ABORT, ControllerUnreachable
from forgecommand.worker_routes import describe_failure
from forgecommand.worker_service import WorkerRefusal
from tests.ssh_e2e import setUpModule  # noqa: F401  (the module-level scratch setup)
from tests.test_project_cache_controller import MACHINE, REPO
from tests.test_project_cache_fence import FenceWorld, Flight, Receiver
from tests.test_worker_stdio import SessionWorld
from tests.worker_world import ListenerWorld

MIB = 1 << 20


class RefusalCodeTests(unittest.TestCase):
    def test_an_access_removal_answers_409_access_removed(self) -> None:
        status, body = describe_failure(AccessRemoved("This machine's access to this repository was removed."))
        self.assertEqual(409, status)
        self.assertEqual("access_removed", body["error"]["code"])
        self.assertEqual("access_removed", ACCESS_REMOVED_CODE)
        self.assertIn("removed", body["error"]["message"])

    def test_every_other_refusal_keeps_its_code(self) -> None:
        self.assertEqual((409, "refused"), (lambda answer: (answer[0], answer[1]["error"]["code"]))(describe_failure(ChunkDeadline("slow"))))
        self.assertEqual((409, "refused"), (lambda answer: (answer[0], answer[1]["error"]["code"]))(describe_failure(PreconditionChanged("changed"))))
        self.assertEqual((409, "refused"), (lambda answer: (answer[0], answer[1]["error"]["code"]))(describe_failure(ConductorError("other"))))
        self.assertEqual((409, "lease_gone"), (lambda answer: (answer[0], answer[1]["error"]["code"]))(describe_failure(WorkerRefusal(409, "lease_gone", "gone"))))

    def test_the_schema_describes_the_refusal_body_and_its_code(self) -> None:
        shipped = json.loads((Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "schemas" / "worker-protocol-v1.schema.json").read_text(encoding="utf-8"))
        validator = Draft202012Validator({"$ref": "#/$defs/errorAnswer", "$defs": shipped["$defs"]})
        validator.validate(describe_failure(AccessRemoved("removed"))[1])
        validator.validate(describe_failure(WorkerRefusal(409, "lease_gone", "gone"))[1])
        self.assertIn("access_removed", shipped["$defs"]["errorCode"]["examples"])
        self.assertFalse(validator.is_valid({"schema_version": "1.0", "error": {"code": "Access Removed", "message": "x"}}))


class NextRequestTests(FenceWorld):
    """What the controller answers the request after a removal (the routes and the service, both transports share them)."""

    def setUp(self) -> None:
        super().setUp()
        self.access.state_dir = None

    def test_a_job_released_by_a_removal_answers_its_next_input_request_access_removed(self) -> None:
        job = self.big_job("job-next", mib=1)
        result = self.access.remove(AccessCause.REPOSITORY_REMOVED, MACHINE, [REPO], actor="admin", reason="test")
        self.assertEqual([job], result["released"])
        proof = self.db.query("SELECT state,stop_proof FROM worker_jobs WHERE job_id=?", (job,))[0]
        self.assertTrue(str(proof["stop_proof"]).startswith(ACCESS_RELEASE_PREFIX), proof["stop_proof"])
        receiver = Receiver(Flight())
        with self.assertRaises(AccessRemoved) as raised:
            self.routes.emit_input(self.ssh, self.route(job), receiver)
        self.assertFalse(receiver.started, "nothing was sent")
        self.assertEqual((409, "access_removed"), (lambda answer: (answer[0], answer[1]["error"]["code"]))(describe_failure(raised.exception)))

    def test_a_job_stopped_for_any_other_reason_still_answers_lease_gone(self) -> None:
        job = self.big_job("job-other", mib=1, state="STOPPED")
        with self.assertRaises(WorkerRefusal) as raised:
            self.routes.emit_input(self.ssh, self.route(job), Receiver(Flight()))
        self.assertEqual("lease_gone", raised.exception.code)

    def test_an_accepted_job_whose_repository_was_removed_is_refused_access_removed_before_the_first_byte(self) -> None:
        job = self.big_job("job-held", mib=1)
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='ACCEPTED' WHERE job_id=?", (job,))      # (accepted: a removal does not release it)
        self.access.remove(AccessCause.REPOSITORY_REMOVED, MACHINE, [REPO], actor="admin", reason="test")
        receiver = Receiver(Flight())
        with self.assertRaises(AccessRemoved) as raised:
            self.routes.emit_input(self.ssh, self.route(job), receiver)
        self.assertFalse(receiver.started)
        self.assertEqual("access_removed", describe_failure(raised.exception)[1]["error"]["code"])


class SshCutTests(SessionWorld):
    """SSH/stdio: a removal while the input streams cuts it with an ABORT that names it, and the next request for that input is answered 409 access_removed on the same channel."""

    SIZE = 24 * MIB

    def staged_input(self, job_id: str, name: str, data: bytes) -> tuple[str, int]:
        digest, size = write_private(job_directory(self.controller.settings.runtime_dir, job_id) / "inputs" / name, data)
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes) VALUES(?,?,?,?)", (job_id, name, digest, size))
        return digest, size

    def cut(self, cause: AccessCause) -> tuple[list[bytes], BaseException | None, str]:
        """Stream a large input, commit ``cause`` once bytes have arrived, and return (the ABORT payloads the controller sent, what the download raised, the job id)."""
        self.approve_for_input()
        self.controller.enrollment.access.state_dir = None
        job = self.fabricated_job("job-cut", "MACHINE_TEST", "GRANTED")
        digest, size = self.staged_input(job, "bundle", os.urandom(1024) * (self.SIZE // 1024))
        aborts: list[bytes] = []
        real_send = self.connection.channel.send

        def spy(kind: int, stream: int, payload: bytes = b"", *, bulk: bool = False, deadline: float | None = None) -> None:
            if kind == ABORT:
                aborts.append(payload)
            real_send(kind, stream, payload, bulk=bulk, deadline=deadline)
        self.connection.channel.send = spy      # type: ignore[method-assign]
        self.addCleanup(setattr, self.connection.channel, "send", real_send)
        target = Path(self.temp.name) / "cut"
        raised: list[BaseException] = []

        def download() -> None:
            try:
                self.client.download(f"/worker/v1/jobs/{job}/inputs/bundle", target, expected_sha256=digest, expected_bytes=size, max_bytes=size + 1)
            except BaseException as exc:  # noqa: BLE001
                raised.append(exc)
        thread = threading.Thread(target=download, daemon=True)
        thread.start()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not (target.exists() and target.stat().st_size > 0):
            time.sleep(0.002)
        self.assertTrue(target.exists() or raised, "the download was under way")
        self.controller.enrollment.access.remove(cause, MACHINE, actor="admin", reason="test")
        thread.join(30)
        return aborts, raised[0] if raised else None, job

    def test_a_removal_mid_stream_aborts_the_stream_with_the_reason_access_removed(self) -> None:
        aborts, raised, job = self.cut(AccessCause.QUARANTINE)
        self.assertIsInstance(raised, ControllerUnreachable, "the stream was cut, not completed")
        self.assertIn(b"access_removed", aborts, aborts)
        self.assertFalse((Path(self.temp.name) / "cut").exists(), "nothing partial is left")
        answer = self.client.request("GET", f"/worker/v1/jobs/{job}/inputs/bundle")
        self.assertEqual(409, answer.status)
        self.assertEqual("access_removed", answer.json()["error"]["code"])
        self.assertFalse(self.connection.channel.closed.is_set(), "the same channel answered: no new channel")

    def test_a_cut_for_another_reason_keeps_the_plain_abort(self) -> None:
        """A stalled receiver ends on the chunk deadline: the ABORT carries no removal reason."""
        from forgecommand.ssh_sessions import StdioInputSink
        self.approve_for_input()
        job = self.fabricated_job("job-stall", "MACHINE_TEST", "GRANTED")
        self.staged_input(job, "bundle", os.urandom(3 * MIB))
        aborts: list[bytes] = []
        real_send = self.connection.channel.send

        def spy(kind: int, stream: int, payload: bytes = b"", *, bulk: bool = False, deadline: float | None = None) -> None:
            if kind == ABORT:
                aborts.append(payload)
            real_send(kind, stream, payload, bulk=bulk, deadline=deadline)
        self.connection.channel.send = spy      # type: ignore[method-assign]
        self.addCleanup(setattr, self.connection.channel, "send", real_send)
        real_write = StdioInputSink.write

        def stalled(sink: StdioInputSink, chunk: bytes, deadline: float) -> None:
            if sink.started and getattr(sink, "sent_one", False):
                raise ChunkDeadline("The machine did not take a chunk in time; the transfer was ended.")
            sink.sent_one = True        # type: ignore[attr-defined]
            real_write(sink, chunk, deadline)
        StdioInputSink.write = stalled      # type: ignore[method-assign]
        self.addCleanup(setattr, StdioInputSink, "write", real_write)
        with self.assertRaises(ControllerUnreachable):
            self.client.download(f"/worker/v1/jobs/{job}/inputs/bundle", Path(self.temp.name) / "stall", expected_sha256="0" * 64, expected_bytes=3 * MIB, max_bytes=3 * MIB + 1)
        time.sleep(0.2)
        self.assertTrue(aborts, "the stream was aborted")
        self.assertNotIn(b"access_removed", aborts)


class TlsCutTests(ListenerWorld):
    """TLS: a removal cuts the download (the connection closes); the worker's next request for that input is answered 409 access_removed."""

    def test_after_a_mid_stream_cut_the_next_request_is_answered_access_removed(self) -> None:
        _answer, identity = self.enroll()
        self.approve_directly()
        self.service.enrollment.access.job_repository = lambda job_id: "acme/app"
        self.service.enrollment.access.state_dir = None
        job_id = "job-tls-cut"
        directory = job_directory(self.runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700)
        packet_digest, packet_size = write_private(directory / "inputs" / "packet", b'{"repository_id": "acme/app"}')
        bundle_digest, bundle_size = write_private(directory / "inputs" / "bundle", os.urandom(1024) * (16 * 1024))
        adapter = PullAdapter(self.db, self.runtime, clock=lambda: self.now)
        raw = sqlite3.connect(self.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")
        adapter.create_job(raw, job_id=job_id, kind="STEP", machine_id="example-machine", dispatch_id=job_id, runner_id="runner-1", endpoint_name="local-model", base_sha="a" * 40,
                           packet_sha256=packet_digest, inputs=[{"name": "packet", "sha256": packet_digest, "bytes": packet_size}, {"name": "bundle", "sha256": bundle_digest, "bytes": bundle_size}],
                           documents_delivered=False, task_id="t", attempt_id="a", lease_id="l")
        raw.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (job_id,))
        raw.commit()
        raw.close()
        context = ssl.create_default_context(cafile=str(identity.authority_path))
        context.load_cert_chain(str(identity.certificate_path), str(identity.key_path))

        def connect() -> ssl.SSLSocket:
            plain = socket.create_connection(("127.0.0.1", self.port), timeout=10)
            return context.wrap_socket(plain, server_hostname="127.0.0.1")
        path = f"/worker/v1/jobs/{job_id}/inputs/bundle"
        connection = connect()
        connection.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        received = 0
        deadline = time.monotonic() + 10
        while received < 2 * MIB and time.monotonic() < deadline:
            received += len(connection.recv(65536))
        self.assertGreater(received, 0)
        self.service.remove_access(AccessCause.REPOSITORY_REMOVED, "example-machine", ["acme/app"], actor="admin", reason="test")
        try:
            while True:
                data = connection.recv(65536)
                if not data:
                    break
                received += len(data)
        except (OSError, ssl.SSLError):
            pass
        connection.close()
        self.assertLess(received, bundle_size, "the stream was cut")
        again = connect()
        again.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        answer = b""
        try:
            while True:
                data = again.recv(65536)
                if not data:
                    break
                answer += data
        except (OSError, ssl.SSLError):
            pass
        again.close()
        head, _, body = answer.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 409") or head.startswith(b"HTTP/1.0 409"), head[:80])
        self.assertEqual("access_removed", json.loads(body.decode())["error"]["code"])


if __name__ == "__main__":
    unittest.main()
