"""FC-PX-11 W1b-I: the worker reads the controller's access-removed signal for an input download cut mid-stream (controller c22cf939, W2c-4).

SSH/stdio: the ABORT that cuts an input stream carries the reason; exactly ``access_removed`` is an ``AccessRemovedByController`` (the plain reason in the job's records), an empty or any other reason stays
``ControllerUnreachable``.  TLS: a cut says nothing, so the worker asks for the input ONCE more; a 409 ``access_removed`` answer names the removal, any other answer keeps today's ``ControllerUnreachable``.  A complete
body with a wrong digest is real corruption and is never asked again.  Nothing partial is left in any case.

TLS: a real TLS 1.3 scratch server on a scratch port (never 8765 or 8000) answering a scripted sequence, the real ``ControllerClient``.  SSH: a scripted controller over real frames on real pipes, the real ``StdioClient``.
"""
from __future__ import annotations

import contextlib
import json
import os
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from forgecommand.worker.client import ACCESS_REMOVED_REASON, AccessRemovedByController, ControllerClient, ControllerUnreachable
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobAborted, JobExecution
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.stdio import ABORT, DATA, HELLO, PROTOCOL, REQUEST, RESPONSE, Channel, StdioClient
from tests import test_px11_worker_access_removed as removed
from tests import test_px11_worker_receive_bound as bound

PAYLOAD, DIGEST = removed.PAYLOAD, removed.DIGEST
REMOVED_BODY, REFUSED_BODY = removed.REMOVED_BODY, removed.REFUSED_BODY


def setUpModule() -> None:
    bound.setUpModule()


def tearDownModule() -> None:
    bound.tearDownModule()


class Sequence(removed.Scripted):
    """A scratch HTTPS server answering the n-th GET with the n-th scripted answer (the last repeats): ``("cut", n)`` a 200 head and n body bytes then a close, ``("full", body)`` a 200 with that body,
    ``(status, body)`` a refusal.  ``requests`` counts the GETs it read."""

    def __init__(self, *answers: tuple[Any, Any]) -> None:
        self.answers = list(answers)
        self.requests = 0
        self.close_after: int | None = None          # (stop listening after this many answers: the retry finds no controller)
        self.count_lock = threading.Lock()
        super().__init__()

    def _serve(self, connection: socket.socket) -> None:
        try:
            tls = self.context.wrap_socket(connection, server_side=True)
            request = b""
            while b"\r\n\r\n" not in request:
                piece = tls.recv(4096)
                if not piece:
                    return
                request += piece
            with self.count_lock:
                index = self.requests
                self.requests += 1
            kind, value = self.answers[min(index, len(self.answers) - 1)]
            if kind == "cut":
                tls.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(PAYLOAD)}\r\nContent-Type: application/octet-stream\r\n\r\n".encode() + PAYLOAD[:value])
            elif kind == "full":
                tls.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(value)}\r\nContent-Type: application/octet-stream\r\n\r\n".encode() + value)
            else:
                data = value if isinstance(value, bytes) else json.dumps(value).encode()
                tls.sendall(f"HTTP/1.1 {kind} X\r\nContent-Length: {len(data)}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".encode() + data)
            tls.close()
        except (OSError, ssl.SSLError):
            pass
        finally:
            connection.close()
            if self.close_after is not None and self.requests >= self.close_after:
                self.close()


class TlsCutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.target = self.directory / "input"

    def serve(self, *answers: tuple[Any, Any]) -> Sequence:
        source = Sequence(*answers)
        self.addCleanup(source.close)
        return source

    def client(self, source: Sequence) -> ControllerClient:
        return ControllerClient("127.0.0.1", source.port, authority_path=Path(bound.CERT_DIR.name) / "cert.pem", server_name="127.0.0.1", timeout=10.0)      # type: ignore[union-attr]

    def fetch(self, source: Sequence) -> BaseException | None:
        try:
            self.client(source).download("/input", self.target, expected_sha256=DIGEST, expected_bytes=len(PAYLOAD), max_bytes=len(PAYLOAD) + 1)
        except ControllerUnreachable as exc:
            return exc
        return None

    def test_a_cut_then_409_access_removed_is_the_removal_with_the_plain_reason(self) -> None:
        source = self.serve(("cut", 100 * 1024), (409, REMOVED_BODY))
        outcome = self.fetch(source)
        self.assertIsInstance(outcome, AccessRemovedByController, outcome)
        self.assertEqual(ACCESS_REMOVED_REASON, str(outcome))
        self.assertEqual(2, source.requests, "the cut input was asked for once more")
        self.assertFalse(self.target.exists(), "nothing partial is left")

    def test_a_cut_then_any_other_answer_keeps_todays_error(self) -> None:
        for label, second in (("409 other code", (409, REFUSED_BODY)), ("409 not json", (409, b"nope")), ("403 same code", (403, REMOVED_BODY)), ("500", (500, REMOVED_BODY)),
                              ("200 full body", ("full", PAYLOAD))):
            with self.subTest(label):
                source = self.serve(("cut", 1000), second)
                outcome = self.fetch(source)
                self.assertIs(type(outcome), ControllerUnreachable, outcome)
                self.assertEqual(2, source.requests)
                self.assertFalse(self.target.exists())

    def test_a_cut_twice_is_one_extra_request_only(self) -> None:
        source = self.serve(("cut", 1000), ("cut", 1000), (409, REMOVED_BODY))
        outcome = self.fetch(source)
        self.assertIs(type(outcome), ControllerUnreachable, outcome)
        self.assertEqual(2, source.requests, "never more than one extra request per cut")
        self.assertFalse(self.target.exists())

    def test_a_cut_with_no_controller_for_the_retry_keeps_todays_error(self) -> None:
        source = self.serve(("cut", 1000))
        source.close_after = 1
        outcome = self.fetch(source)
        self.assertIs(type(outcome), ControllerUnreachable, outcome)
        self.assertFalse(self.target.exists())

    def test_a_complete_body_with_a_bad_digest_is_a_digest_failure_and_not_asked_again(self) -> None:
        wrong = bytes(len(PAYLOAD))
        source = self.serve(("full", wrong), (409, REMOVED_BODY))
        outcome = self.fetch(source)
        self.assertIs(type(outcome), ControllerUnreachable, outcome)
        self.assertIn("does not match the digest", str(outcome))
        self.assertEqual(1, source.requests, "real corruption is not asked again")
        self.assertFalse(self.target.exists())

    def test_a_complete_correct_body_is_one_request(self) -> None:
        source = self.serve(("full", PAYLOAD))
        self.assertIsNone(self.fetch(source))
        self.assertEqual(PAYLOAD, self.target.read_bytes())
        self.assertEqual(1, source.requests)

    def test_the_job_records_the_plain_reason_for_a_cut_then_409(self) -> None:
        source = self.serve(("cut", 100 * 1024), (409, REMOVED_BODY))
        root = self.directory / "worker"
        root.mkdir()
        config = WorkerConfig(root=root, controller="127.0.0.1:1", machine_id="machine-1")
        config.jobs_dir.mkdir()
        runner = WorkerRunner(config)
        self.addCleanup(runner.stopping.set)
        client = removed.RecordingClient("127.0.0.1", source.port, authority_path=Path(bound.CERT_DIR.name) / "cert.pem", server_name="127.0.0.1", timeout=10.0)      # type: ignore[union-attr]
        runner.client = lambda: client      # type: ignore[method-assign]
        runner.single_job = True
        grant = {"job_id": "job-1", "kind": "STEP", "dispatch_id": "d", "runner_id": "r", "attempt_id": None, "lease_id": None, "packet_sha256": DIGEST, "base_sha": "b" * 40,
                 "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "e", "inputs": [{"name": "packet", "sha256": DIGEST, "bytes": len(PAYLOAD)}]}
        job = JobExecution(runner, grant)
        with self.assertLogs("forgecommand", level="INFO") as logs:
            job.start()
            self.assertTrue(job.finished.wait(20))
        self.assertEqual("RELEASED", job.state)
        self.assertTrue(any(ACCESS_REMOVED_REASON in line for line in logs.output), logs.output)
        with job.ledger.transaction() as connection:
            note = connection.execute("SELECT note FROM jobs WHERE job_id=?", ("job-1",)).fetchone()[0]
        self.assertEqual(ACCESS_REMOVED_REASON, note)
        self.assertEqual([("/worker/v1/jobs/job-1/stopped", {"proof": ACCESS_REMOVED_REASON, "kind": "failed"})], client.posts)
        self.assertFalse((job.directory / "inputs" / "packet").exists())

    def run_job(self, source: Sequence, *, single_job: bool) -> tuple[JobExecution, Any, list[str]]:
        """Run one whole job against ``source`` with the recording client; return the job, the client (its ``posts``) and the log lines."""
        root = self.directory / "worker"
        root.mkdir()
        config = WorkerConfig(root=root, controller="127.0.0.1:1", machine_id="machine-1")
        config.jobs_dir.mkdir()
        runner = WorkerRunner(config)
        self.addCleanup(runner.stopping.set)
        client = removed.RecordingClient("127.0.0.1", source.port, authority_path=Path(bound.CERT_DIR.name) / "cert.pem", server_name="127.0.0.1", timeout=10.0)      # type: ignore[union-attr]
        runner.client = lambda: client      # type: ignore[method-assign]
        runner.single_job = single_job
        grant = {"job_id": "job-1", "kind": "STEP", "dispatch_id": "d", "runner_id": "r", "attempt_id": None, "lease_id": None, "packet_sha256": DIGEST, "base_sha": "b" * 40,
                 "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "e", "inputs": [{"name": "packet", "sha256": DIGEST, "bytes": len(PAYLOAD)}]}
        job = JobExecution(runner, grant)
        with self.assertLogs("forgecommand", level="INFO") as logs:
            job.start()
            self.assertTrue(job.finished.wait(20))
        return job, client, logs.output

    def note(self, job: JobExecution) -> str:
        with job.ledger.transaction() as connection:
            return connection.execute("SELECT note FROM jobs WHERE job_id=?", ("job-1",)).fetchone()[0]

    def test_a_body_cut_short_releases_the_job_and_tells_the_controller_nothing(self) -> None:
        """P1-10 worker half: the cut is asked about once more (an answer that is not the removal), and the job is released to be handed out again."""
        source = self.serve(("cut", 1000), (500, REMOVED_BODY))
        job, client, lines = self.run_job(source, single_job=False)
        self.assertEqual("RELEASED", job.state, "a cut input releases the job on the worker")
        self.assertIn("the controller hands the job out again", self.note(job))
        self.assertTrue(any("the controller hands the job out again" in line for line in lines), lines)
        self.assertEqual([], client.posts, "a worker that holds more than one job sends no stopped or failed post for a cut input")
        self.assertFalse(job.directory.exists() and (job.directory / "inputs" / "packet").exists(), "no partial input is left")

    def test_a_full_body_with_a_wrong_sha256_releases_the_job_and_tells_the_controller_nothing(self) -> None:
        source = self.serve(("full", bytes(len(PAYLOAD))), (409, REMOVED_BODY))
        job, client, _lines = self.run_job(source, single_job=False)
        self.assertEqual("RELEASED", job.state)
        self.assertIn("the controller hands the job out again", self.note(job))
        self.assertIn("does not match the digest", self.note(job))
        self.assertEqual(1, source.requests, "real corruption is not asked about again")
        self.assertEqual([], client.posts, "a wrong digest sends no stopped or failed post either")
        self.assertFalse((job.directory / "inputs" / "packet").exists())

    def test_a_single_job_pod_tells_the_controller_once_that_the_step_failed_before_it_ran(self) -> None:
        source = self.serve(("cut", 1000), (500, REMOVED_BODY))
        job, client, _lines = self.run_job(source, single_job=True)
        self.assertEqual("RELEASED", job.state)
        self.assertEqual(1, len(client.posts), client.posts)
        path, body = client.posts[0]
        self.assertEqual("/worker/v1/jobs/job-1/stopped", path)
        self.assertEqual("failed", body["kind"])
        self.assertIn("the controller hands the job out again", body["proof"])


class ScriptedSession:
    """The controller half of a session over real pipes: it answers the hello, then each input request with a 200 head, ``sent`` bytes and an ABORT carrying ``reason`` (or, with ``before_head``, only the ABORT)."""

    def __init__(self, case: unittest.TestCase, *, reason: bytes, sent: int = 64 * 1024, before_head: bool = False) -> None:
        to_controller_r, to_controller_w = os.pipe()
        to_worker_r, to_worker_w = os.pipe()
        self.controller = Channel(os.fdopen(to_controller_r, "rb"), os.fdopen(to_worker_w, "wb", buffering=0))
        self.worker = Channel(os.fdopen(to_worker_r, "rb"), os.fdopen(to_controller_w, "wb", buffering=0))
        self.reason, self.sent, self.before_head = reason, sent, before_head
        self.requests = 0
        self.loop = threading.Thread(target=self._loop, daemon=True)
        self.loop.start()
        self.client = StdioClient(self.worker, timeout=10.0)
        self.client.start("0.1.0")
        case.addCleanup(self.close)

    def _loop(self) -> None:
        with contextlib.suppress(Exception):
            while True:
                frame = self.controller.read_frame()
                if frame is None:
                    return
                kind, stream, _payload = frame
                if kind == HELLO:
                    self.controller.send_json(HELLO, 0, {"protocol": PROTOCOL, "role": "controller"})
                elif kind == REQUEST:
                    self.requests += 1
                    if not self.before_head:
                        self.controller.send_json(RESPONSE, stream, {"status": 200, "headers": {}, "body_bytes": len(PAYLOAD)})
                        for offset in range(0, self.sent, 16 * 1024):
                            self.controller.send(DATA, stream, PAYLOAD[offset:min(offset + 16 * 1024, self.sent)])
                    self.controller.send(ABORT, stream, self.reason)

    def close(self) -> None:
        """Both writers end first (each reader then sees the end of its pipe and its thread returns); a reader is closed only once no thread is blocked in it."""
        for channel in (self.worker, self.controller):
            channel.close()
        self.client.ended.wait(10)
        self.loop.join(10)
        for channel in (self.worker, self.controller):
            for handle in (channel.writer, channel.reader):
                with contextlib.suppress(OSError, ValueError):
                    handle.close()


class SshAbortTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = Path(self.tmp.name) / "input"

    def fetch(self, session: ScriptedSession) -> BaseException | None:
        try:
            session.client.download("/worker/v1/jobs/j/inputs/bundle", self.target, expected_sha256=DIGEST, expected_bytes=len(PAYLOAD), max_bytes=len(PAYLOAD) + 1)
        except ControllerUnreachable as exc:
            return exc
        return None

    def test_an_abort_saying_access_removed_is_the_removal_and_leaves_no_file(self) -> None:
        session = ScriptedSession(self, reason=b"access_removed")
        outcome = self.fetch(session)
        self.assertIsInstance(outcome, AccessRemovedByController, outcome)
        self.assertEqual(ACCESS_REMOVED_REASON, str(outcome))
        self.assertEqual(1, session.requests, "the reason is in the ABORT: nothing is asked again")
        self.assertFalse(self.target.exists())

    def test_an_abort_before_the_head_saying_access_removed_is_the_removal(self) -> None:
        outcome = self.fetch(ScriptedSession(self, reason=b"access_removed", before_head=True))
        self.assertIsInstance(outcome, AccessRemovedByController, outcome)
        self.assertFalse(self.target.exists())

    def test_an_empty_or_other_abort_stays_controller_unreachable(self) -> None:
        for reason in (b"", b"access_removed ", b"Access_Removed", b"access_removed_later", b"refused", b"\xff\xfe"):
            with self.subTest(reason=reason):
                outcome = self.fetch(ScriptedSession(self, reason=reason))
                self.assertIs(type(outcome), ControllerUnreachable, outcome)
                self.assertFalse(self.target.exists())
        outcome = self.fetch(ScriptedSession(self, reason=b"", before_head=True))
        self.assertIs(type(outcome), ControllerUnreachable, outcome)

    def test_the_job_reason_for_an_abort_access_removed_is_the_plain_reason(self) -> None:
        session = ScriptedSession(self, reason=b"access_removed")
        directory = Path(self.tmp.name) / "job"
        (directory / "inputs").mkdir(parents=True)
        job = SimpleNamespace(grant={"inputs": [{"name": "bundle", "sha256": DIGEST, "bytes": len(PAYLOAD)}]}, job_id="j", directory=directory, transfers=0,
                              runner=SimpleNamespace(stopping=threading.Event()), _repository_id=lambda: None, stop_waiting=lambda: False)
        with self.assertRaises(JobAborted) as caught:
            JobExecution.download_inputs(job, session.client)      # type: ignore[arg-type]
        self.assertEqual(ACCESS_REMOVED_REASON, str(caught.exception))
        self.assertIsInstance(caught.exception.__cause__, AccessRemovedByController)
        self.assertFalse((directory / "inputs" / "bundle").exists())


if __name__ == "__main__":
    unittest.main()
