"""FC-PX-11 W1b-H: an input download the controller ends because this machine's access was removed is reported as that, not as an unreachable controller.

The rule (worker/client.py ``refusal_is_access_removal``): the answer's head is status 409 and its JSON body is ``{"error": {"code": "access_removed", ...}}``, on either transport.  Everything else keeps today's
``ControllerUnreachable`` (a closed connection, any other status or code).  W1b-I: an SSH ABORT carrying exactly ``access_removed`` is the removal too, and a TLS cut is asked once more (test_px11_worker_w1bi).  The new type is a ``ControllerUnreachable``, so the partial file is still removed; the job's records (its ledger note, the
worker log, the single-job stop notice) carry ``ACCESS_REMOVED_REASON``.

TLS: a real TLS 1.3 scratch server on a scratch port (never 8765 or 8000), the real ``ControllerClient`` and the real ``JobExecution``.  SSH: the controller half is the REAL ``SessionConnection`` of the controller tree
(see test_px11_joint_27f_ssh), the worker half the real ``StdioClient``; skipped, named, when that tree is not reachable.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand.worker.client import ACCESS_REMOVED_REASON, AccessRemovedByController, ControllerClient, ControllerUnreachable
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobExecution
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.stdio import StdioClient
from tests import test_px11_joint_27f_ssh as joint
from tests import test_px11_worker_receive_bound as bound

REASON = "access to this project was removed for this machine; the job was released without using an attempt"
PAYLOAD = os.urandom(300 * 1024)
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()
REMOVED_BODY = {"schema_version": "1.0", "error": {"code": "access_removed", "message": "This machine's access to this repository was removed."}}
REFUSED_BODY = {"schema_version": "1.0", "error": {"code": "refused", "message": "something else"}}


def setUpModule() -> None:
    bound.setUpModule()


def tearDownModule() -> None:
    bound.tearDownModule()


class Scripted:
    """A scratch HTTPS server that answers every GET the same scripted way: ``refuse`` (status, body), or ``cut`` (a 200 head, part of the body, then the connection is closed)."""

    def __init__(self, *, status: int = 200, body: dict[str, Any] | bytes | None = None, cut_after: int | None = None) -> None:
        self.status, self.body, self.cut_after = status, body, cut_after
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(f"{bound.CERT_DIR.name}/cert.pem", f"{bound.CERT_DIR.name}/key.pem")      # type: ignore[union-attr]
        self.context = context
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        assert self.port not in bound.FORBIDDEN_PORTS
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection: socket.socket) -> None:
        try:
            tls = self.context.wrap_socket(connection, server_side=True)
            request = b""
            while b"\r\n\r\n" not in request:
                piece = tls.recv(4096)
                if not piece:
                    return
                request += piece
            if self.cut_after is not None:
                tls.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(PAYLOAD)}\r\nContent-Type: application/octet-stream\r\n\r\n".encode() + PAYLOAD[:self.cut_after])
            else:
                data = self.body if isinstance(self.body, bytes) else json.dumps(self.body).encode()
                tls.sendall(f"HTTP/1.1 {self.status} X\r\nContent-Length: {len(data)}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".encode() + data)
            tls.close()
        except (OSError, ssl.SSLError):
            pass
        finally:
            connection.close()

    def close(self) -> None:
        self.listener.close()


class RecordingClient(ControllerClient):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.posts: list[tuple[str, dict[str, Any]]] = []

    def post_json(self, path: str, body: Any):      # type: ignore[no-untyped-def,override]
        self.posts.append((path, dict(body)))
        raise ControllerUnreachable("not needed")


class TlsAccessRemovedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)

    def client(self, source: Scripted, cls: type = ControllerClient) -> Any:
        return cls("127.0.0.1", source.port, authority_path=Path(bound.CERT_DIR.name) / "cert.pem", server_name="127.0.0.1", timeout=10.0)      # type: ignore[union-attr]

    def fetch(self, source: Scripted) -> Path:
        target = self.directory / "input"
        self.client(source).download("/input", target, expected_sha256=DIGEST, expected_bytes=len(PAYLOAD), max_bytes=len(PAYLOAD) + 1)
        return target

    def test_a_409_access_removed_head_is_the_new_type_and_leaves_no_file(self) -> None:
        source = Scripted(status=409, body=REMOVED_BODY)
        self.addCleanup(source.close)
        with self.assertRaises(AccessRemovedByController) as caught:
            self.fetch(source)
        self.assertIsInstance(caught.exception, ControllerUnreachable)
        self.assertEqual(REASON, str(caught.exception))
        self.assertEqual(ACCESS_REMOVED_REASON, REASON)
        self.assertFalse((self.directory / "input").exists())

    def test_any_other_refusal_keeps_todays_error(self) -> None:
        for label, status, body in (("409 other code", 409, REFUSED_BODY), ("409 not json", 409, b"nope"), ("403 same code", 403, REMOVED_BODY), ("500", 500, REMOVED_BODY)):
            with self.subTest(label):
                source = Scripted(status=status, body=body)
                self.addCleanup(source.close)
                with self.assertRaises(ControllerUnreachable) as caught:
                    self.fetch(source)
                self.assertNotIsInstance(caught.exception, AccessRemovedByController)
                self.assertIn("refused to hand over an input", str(caught.exception))
                self.assertFalse((self.directory / "input").exists())

    def test_a_connection_dropped_mid_body_is_still_controller_unreachable_and_leaves_no_file(self) -> None:
        source = Scripted(cut_after=100 * 1024)
        self.addCleanup(source.close)
        with self.assertRaises(ControllerUnreachable) as caught:
            self.fetch(source)
        self.assertNotIsInstance(caught.exception, AccessRemovedByController)
        self.assertFalse((self.directory / "input").exists(), "no partial input is left behind")

    def job(self, source: Scripted) -> tuple[JobExecution, RecordingClient]:
        root = self.directory / "worker"
        root.mkdir()
        config = WorkerConfig(root=root, controller="127.0.0.1:1", machine_id="machine-1")
        config.jobs_dir.mkdir()
        runner = WorkerRunner(config)
        self.addCleanup(runner.stopping.set)
        client = self.client(source, RecordingClient)
        runner.client = lambda: client      # type: ignore[method-assign]
        runner.single_job = True
        grant = {"job_id": "job-1", "kind": "STEP", "dispatch_id": "d", "runner_id": "r", "attempt_id": None, "lease_id": None, "packet_sha256": DIGEST, "base_sha": "b" * 40,
                 "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "e", "inputs": [{"name": "packet", "sha256": DIGEST, "bytes": len(PAYLOAD)}]}
        return JobExecution(runner, grant), client

    def test_the_job_says_the_plain_reason_in_its_log_record_and_stop_notice(self) -> None:
        source = Scripted(status=409, body=REMOVED_BODY)
        self.addCleanup(source.close)
        job, client = self.job(source)
        with self.assertLogs("forgecommand", level="INFO") as logs:
            job.start()
            self.assertTrue(job.finished.wait(20))
        self.assertEqual("RELEASED", job.state)
        self.assertTrue(any(REASON in line for line in logs.output), logs.output)
        self.assertFalse(any("could not be fetched" in line for line in logs.output), logs.output)
        with job.ledger.transaction() as connection:
            note = connection.execute("SELECT note FROM jobs WHERE job_id=?", ("job-1",)).fetchone()[0]
        self.assertEqual(REASON, note)
        self.assertEqual([("/worker/v1/jobs/job-1/stopped", {"proof": REASON, "kind": "failed"})], client.posts)
        self.assertFalse((job.directory / "inputs" / "packet").exists())

    def test_an_unreachable_controller_keeps_the_fetch_wording_in_the_records(self) -> None:
        source = Scripted(cut_after=1000)
        self.addCleanup(source.close)
        job, client = self.job(source)
        job.start()
        self.assertTrue(job.finished.wait(20))
        with job.ledger.transaction() as connection:
            note = connection.execute("SELECT note FROM jobs WHERE job_id=?", ("job-1",)).fetchone()[0]
        self.assertIn("an input could not be fetched", note)
        self.assertNotIn("removed", note)


SEAM = r'''
if os.environ.get("FC_W1BH_SEAM"):
    # The one-line controller change this worker's rule needs (see the result file): the failure description of an AccessRemoved keeps its own code.  Not in the controller tree; applied to the child's imported module only.
    from forgecommand import worker_routes
    from forgecommand.access_fence import AccessRemoved
    _real_describe = worker_routes.describe_failure
    def _describe(exc):
        if isinstance(exc, AccessRemoved):
            return exc.status, {"schema_version": "1.0", "error": {"code": exc.code, "message": str(exc)}}
        return _real_describe(exc)
    worker_routes.describe_failure = _describe
'''
REPO_REMOVAL = """    elif word == "REMOVE_REPO":
        world.access.remove(AccessCause.REPOSITORY_REMOVED, SSH_MACHINE, {REPO}, actor="admin", reason="test")
        say("REMOVED", reason=connection.ended_because)
    elif word == "REMOVE_REPO_JOB_HELD":
        # The removal also releases the machine's offered job in the same commit (WITHDRAWN/STOPPED, and the ledger forbids moving it back), so a request for it meets 409 lease_gone before any access check.  To exercise
        # the access check's own refusal at the head (an AccessRemoved), a second job is staged for the machine AFTER the committed removal, still GRANTED; nothing else is changed.
        world.access.remove(AccessCause.REPOSITORY_REMOVED, SSH_MACHINE, {REPO}, actor="admin", reason="test")
        held = world.big_job("joint-held", mib=cfg["mib"], machine=SSH_MACHINE)
        row = world.db.query("SELECT sha256,bytes FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (held,))[0]
        say("REMOVED", job=held, sha256=row["sha256"], bytes=row["bytes"])
    elif word == "QUIT":"""
CHILD = joint.CHILD.replace("cfg = json.loads(sys.argv[1])", SEAM + "\ncfg = json.loads(sys.argv[1])", 1).replace('    elif word == "QUIT":', REPO_REMOVAL, 1)
assert "REMOVE_REPO" in CHILD and "FC_W1BH_SEAM" in CHILD


@unittest.skipUnless(joint.reachable(), joint.SKIP)
class SshAccessRemovedTests(joint.JointSshBase):
    MIB = 8
    SEAM_APPLIED = False

    def setUp(self) -> None:
        patcher = patch.object(joint, "CHILD", CHILD)
        patcher.start()
        self.addCleanup(patcher.stop)
        environment = patch.dict(os.environ, {"FC_W1BH_SEAM": "1"} if self.SEAM_APPLIED else {}, clear=False)
        environment.start()
        self.addCleanup(environment.stop)
        super().setUp()

    def download(self, client: StdioClient, ready: dict, name: str) -> BaseException | None:
        try:
            client.download(f"/worker/v1/jobs/{ready['job']}/inputs/bundle", self.directory / name, expected_sha256=ready["sha256"], expected_bytes=ready["bytes"], max_bytes=ready["bytes"] + 1, pair="acme/app")
        except BaseException as exc:  # noqa: BLE001 - the type is asserted by the caller
            return exc
        return None

    def remove_repository(self, held: bool = False) -> dict:
        """Commit the removal of the repository; with ``held`` also return the (GRANTED) job staged after it."""
        self.control.sendall(b"REMOVE_REPO_JOB_HELD\n" if held else b"REMOVE_REPO\n")
        head, values = self.reply()
        self.assertEqual("REMOVED", head)
        return values


class SshAsTheControllerIsToday(SshAccessRemovedTests):
    """The controller tree from W2c-4 (c22cf939; FC_PX11_CONTROLLER_TREE): a removed access is answered 409 ``access_removed`` (also for a job the removal released: its next input request), so the worker reports the
    removal.  A machine whose state left APPROVED is still refused 403 (``MachineRefused``) before that check, which is not ``access_removed``: today's ``ControllerUnreachable``."""

    def test_repository_removal_before_the_request_is_a_409_access_removed(self) -> None:
        client, ready = self.start_client()
        self.remove_repository()      # (the removal releases the job in its own commit; its next input request is answered access_removed)
        outcome_probe = client.request("GET", f"/worker/v1/jobs/{ready['job']}/inputs/bundle")
        self.assertEqual((409, "access_removed"), (outcome_probe.status, json.loads(outcome_probe.body)["error"]["code"]))
        outcome = self.download(client, ready, "in-repo")
        self.assertIsInstance(outcome, AccessRemovedByController, outcome)
        self.assertEqual(REASON, str(outcome))
        self.assertFalse((self.directory / "in-repo").exists())

    def test_a_held_job_with_the_repository_removed_is_a_409_access_removed(self) -> None:
        client, ready = self.start_client()
        ready = self.remove_repository(held=True)
        answer = client.request("GET", f"/worker/v1/jobs/{ready['job']}/inputs/bundle")
        self.assertEqual((409, "access_removed"), (answer.status, json.loads(answer.body)["error"]["code"]))
        outcome = self.download(client, ready, "in-held")
        self.assertIsInstance(outcome, AccessRemovedByController, outcome)
        self.assertFalse((self.directory / "in-held").exists())

    def test_machine_revoke_before_the_request_is_a_403_not_access_removed(self) -> None:
        client, ready = self.start_client()
        self.control.sendall(b"REVOKE\n")
        self.assertEqual("REVOKED", self.reply()[0])
        outcome = self.download(client, ready, "in-revoke")
        self.assertIs(type(outcome), ControllerUnreachable, outcome)
        self.assertIn("status 403", str(outcome))
        self.assertFalse((self.directory / "in-revoke").exists())


class SshWithTheControllerSeamApplied(SshAccessRemovedTests):
    """The same real session with the one-line controller change applied inside the child only: the 409 head then carries ``access_removed`` and the worker reports the removal."""

    SEAM_APPLIED = True

    def test_repository_removal_before_the_request_is_the_new_type_over_the_real_session(self) -> None:
        client, ready = self.start_client()
        ready = self.remove_repository(held=True)
        outcome = self.download(client, ready, "in-head")
        self.assertIsInstance(outcome, AccessRemovedByController, outcome)
        self.assertEqual(REASON, str(outcome))
        self.assertFalse((self.directory / "in-head").exists())


class SshMidStream(SshAccessRemovedTests):
    """A removal that commits after the head cuts the stream with an ABORT; from W2c-4 (c22cf939) that ABORT carries ``access_removed`` and the worker (W1b-I) reads it: the cut itself is the removal."""

    MIB = 24

    def test_a_cut_mid_stream_is_the_removal_and_leaves_no_file(self) -> None:
        client, ready = self.start_client()
        target = self.directory / "in-full"
        outcome: dict[str, Any] = {}
        thread = threading.Thread(target=lambda: outcome.setdefault("error", self.download(client, ready, "in-full")), daemon=True)
        thread.start()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            with self.lock:
                if self.arrived >= 256 * 1024:
                    break
            time.sleep(0.002)
        self.remove_repository()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(outcome.get("error"), AccessRemovedByController, outcome)
        self.assertEqual(REASON, str(outcome["error"]))
        self.assertFalse(target.exists(), "no partial input is left behind")


if __name__ == "__main__":
    unittest.main()
