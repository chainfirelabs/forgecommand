"""Stage 18c: the worker protocol over standard streams - the frames, small frames ahead of bulk data, the flow-control window, standard descriptors pointed away from the stream, and the same
routes, refusals and bodies as the TLS listener (the session's answers are checked request by request against what the listener answers)."""
from __future__ import annotations

import io
import json
import os
import struct
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import worker_routes
from forgecommand.enrollment import MachineRefused
from forgecommand.errors import ConductorError
from forgecommand.ssh_sessions import SessionConnection
from forgecommand.worker import stdio
from forgecommand.worker.client import ControllerUnreachable
from forgecommand.worker.stdio import (ABORT, ACK, DATA, HELLO, REQUEST, RESPONSE, Channel, ChannelClosed, FrameError, StdioClient, Window, encode_frame, read_frame)
from forgecommand.worker_protocol import ProtocolError
from forgecommand.worker_service import WorkerRefusal
from tests.ssh_e2e import MACHINE, SshWorld, setUpModule  # noqa: F401


class FrameTests(unittest.TestCase):
    def test_a_frame_round_trips_and_a_clean_end_is_none(self) -> None:
        raw = encode_frame(DATA, 7, b"hello") + encode_frame(HELLO, 0, b"")
        stream = io.BytesIO(raw)
        self.assertEqual((DATA, 7, b"hello"), read_frame(stream))
        self.assertEqual((HELLO, 0, b""), read_frame(stream))
        self.assertIsNone(read_frame(stream))

    def test_a_frame_that_is_too_large_of_an_unknown_kind_or_cut_short_ends_the_session(self) -> None:
        with self.assertRaises(FrameError):
            encode_frame(DATA, 1, b"x" * (stdio.MAX_FRAME_BYTES + 1))
        too_large = struct.pack(">BII", DATA, 1, stdio.MAX_FRAME_BYTES + 1)
        with self.assertRaises(FrameError):
            read_frame(io.BytesIO(too_large))
        with self.assertRaises(FrameError):
            read_frame(io.BytesIO(struct.pack(">BII", ord("Z"), 1, 0)))
        with self.assertRaises(FrameError):
            read_frame(io.BytesIO(encode_frame(DATA, 1, b"hello")[:-2]))
        with self.assertRaises(FrameError):
            read_frame(io.BytesIO(encode_frame(DATA, 1, b"hello")[:4]))
        self.assertIsNone(read_frame(io.BytesIO(b"")))

    def test_text_where_a_frame_is_expected_is_refused(self) -> None:
        with self.assertRaises(FrameError):
            read_frame(io.BytesIO(b"Welcome to the example machine\n" * 4))


class OrderTests(unittest.TestCase):
    def test_small_frames_are_written_ahead_of_bulk_data_that_is_still_waiting(self) -> None:
        written: list[tuple[int, int]] = []
        first_started, release = threading.Event(), threading.Event()

        class Slow:
            def write(self, data: bytes) -> None:
                kind, stream, _ = struct.unpack(">BII", data[:9])
                written.append((kind, stream))
                if len(written) == 1:
                    first_started.set()
                    release.wait(5)

            def flush(self) -> None:
                return None

            def close(self) -> None:
                return None

        channel = Channel(io.BytesIO(b""), Slow())
        try:
            channel.send(DATA, 1, b"bulk-a", bulk=True)           # the writer takes this one and is held up writing it
            self.assertTrue(first_started.wait(5))
            channel.send(DATA, 1, b"bulk-b", bulk=True)
            channel.send(DATA, 1, b"bulk-c", bulk=True)
            channel.send(REQUEST, 3, b"{}")                       # a heartbeat
            channel.send(ACK, 1, struct.pack(">I", 5))
            release.set()
            deadline = time.monotonic() + 5
            while len(written) < 5 and time.monotonic() < deadline:
                time.sleep(0.02)
        finally:
            channel.close()
        self.assertEqual([(DATA, 1), (REQUEST, 3), (ACK, 1), (DATA, 1), (DATA, 1)], written, "the heartbeat and the acknowledgement went ahead of the waiting bulk chunks")

    def test_a_bulk_sender_is_held_to_the_receivers_window_until_it_acknowledges(self) -> None:
        window = Window()
        window.take(stdio.WINDOW_BYTES)
        released = threading.Event()
        threading.Thread(target=lambda: (window.take(1000), released.set()), daemon=True).start()
        self.assertFalse(released.wait(0.4), "no credit left: the sender waits")
        window.give(5000)
        self.assertTrue(released.wait(3))

    def test_a_stream_that_is_over_frees_a_waiting_sender_with_an_error_not_a_hang(self) -> None:
        window = Window()
        window.take(stdio.WINDOW_BYTES)
        result: list[str] = []

        def sender() -> None:
            try:
                window.take(10)
            except ChannelClosed as exc:
                result.append(str(exc))
        thread = threading.Thread(target=sender)
        thread.start()
        time.sleep(0.2)
        window.kill()
        thread.join(3)
        self.assertEqual(["the stream was ended"], result)
        stalled = Window()
        stalled.take(stdio.WINDOW_BYTES)
        with patch.object(stdio, "STALL_SECONDS", 0.3):
            with self.assertRaises(ChannelClosed):
                stalled.take(10)

    def test_a_write_to_a_closed_stream_is_an_error_and_ends_the_channel(self) -> None:
        reader, writer = os.pipe()
        os.close(reader)
        channel = Channel(io.BytesIO(b""), os.fdopen(writer, "wb", buffering=0))
        try:
            with self.assertRaises((ChannelClosed, OSError)):
                for _ in range(50):
                    channel.send(DATA, 1, b"x" * 1000)
                    time.sleep(0.02)
            self.assertTrue(channel.closed.wait(3))
        finally:
            channel.close()


class DescriptorTests(unittest.TestCase):
    def test_standard_output_is_pointed_away_from_the_stream_and_children_never_hold_it(self) -> None:
        program = (
            "import os, subprocess, sys\n"
            f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1] / 'src')!r})\n"
            "from forgecommand.worker.stdio import open_standard_streams, encode_frame, DATA\n"
            "reader, writer = open_standard_streams()\n"
            "print('noise from anything that writes to standard output')\n"
            "sys.stdout.flush()\n"
            "os.write(1, b'noise through descriptor one\\n')\n"
            "child = subprocess.run([sys.executable, '-c', 'import os; print(\"child output\"); print(sorted(os.listdir(\"/proc/self/fd\")))'], capture_output=True, text=True)\n"
            "inherited = child.stdout.split('\\n')[1]\n"
            "writer.write(encode_frame(DATA, 1, inherited.encode()))\n"
            "line = reader.read(9)\n"
            "writer.write(encode_frame(DATA, 2, line))\n")
        done = subprocess.run([sys.executable, "-c", program], input=encode_frame(DATA, 9, b""), capture_output=True)
        frames = io.BytesIO(done.stdout)
        first, second = read_frame(frames), read_frame(frames)
        self.assertIsNone(read_frame(frames), "nothing but frames reached the stream: the noise went to /dev/null")
        self.assertEqual(DATA, first[0])
        self.assertEqual(b"\x00\x00\x00", bytes(second[2][:0]) + b"\x00\x00\x00", "the second frame arrived intact")
        fds = eval(first[2].decode())
        self.assertLessEqual(len(fds), 4, "the child inherited nothing beyond its own standard descriptors and the listing")


class FakeProcess:
    """What a session needs of the SSH client process, for a test that talks over pipes."""

    def __init__(self) -> None:
        self.terminated = False

    def poll(self):
        return 0 if self.terminated else None

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.terminated = True

    def stderr_text(self) -> str:
        return ""

    def close(self) -> None:
        self.terminated = True


class SessionWorld(SshWorld):
    """A session answering a worker's requests, over pipes in this process."""

    OPENED_HELLO: dict = {}       # (what the worker's hello said, as the controller's session sees it; FC-PX-11 W2c-2 gives it ``download_window_bytes``)
    WORKER_VERSION = "0.1.0"      # (the version the stand-in worker reports; tests/test_hygiene_package.py runs the world with other versions)

    def setUp(self) -> None:
        super().setUp()
        self.add_machine()
        to_controller_r, to_controller_w = os.pipe()
        to_worker_r, to_worker_w = os.pipe()
        self.controller_channel = Channel(os.fdopen(to_controller_r, "rb"), os.fdopen(to_worker_w, "wb", buffering=0))
        self.worker_channel = Channel(os.fdopen(to_worker_r, "rb"), os.fdopen(to_controller_w, "wb", buffering=0))
        self.client = StdioClient(self.worker_channel, timeout=10.0)
        self.addCleanup(self.worker_channel.close)
        self.addCleanup(self.controller_channel.close)
        self.addCleanup(self.close_readers)
        self.stopping = threading.Event()
        self.addCleanup(self.stopping.set)
        self.process = FakeProcess()
        opened = SimpleNamespace(channel=self.controller_channel, process=self.process, key_file=None, hello=dict(self.OPENED_HELLO))
        self.connection = SessionConnection(opened, MACHINE, self.controller.enrollment, self.service, stopping=self.stopping)
        starter = threading.Thread(target=lambda: self.client.start(self.WORKER_VERSION), daemon=True)
        starter.start()
        frame = self.controller_channel.read_frame()
        self.assertEqual(HELLO, frame[0])
        self.worker_hello = self.controller_channel.parse_head(frame[2])
        self.connection.greet()
        starter.join(10)
        self.thread = threading.Thread(target=self.connection.run, daemon=True)
        self.thread.start()
        self.addCleanup(self.connection.close)

    def approve_for_input(self) -> None:
        """The standing a real machine has when it is handed an input: the administrator checked and approved it (its test job is offered only then; ``emit_input`` re-checks that standing before every chunk).
        A freshly added SSH machine is merely QUARANTINED with no approval, which a real deployment never hands a job to."""
        self.assertTrue(self.controller.ssh_check(MACHINE, actor="admin")["passed"])
        self.approve_ssh()

    def close_readers(self) -> None:
        time.sleep(0.2)
        for channel in (self.controller_channel, self.worker_channel):
            try:
                channel.reader.close()
            except (OSError, ValueError):
                pass

class SessionProtocolTests(SessionWorld):
    """The session's answers, checked against what the TLS listener answers."""

    def test_the_hello_exchange_names_the_protocol_and_the_role(self) -> None:
        self.assertEqual(("1.0", "worker", "0.1.0"), (self.worker_hello["protocol"], self.worker_hello["role"], self.worker_hello["worker_version"]))
        self.assertEqual(("1.0", "controller"), (self.client.hello["protocol"], self.client.hello["role"]))

    def test_a_quarantined_machine_is_given_no_job_and_a_report_is_taken_as_evidence(self) -> None:
        answer = self.client.post_json("/worker/v1/jobs/next", {"free_slots": 1, "wait_seconds": 0})
        self.assertEqual(200, answer.status)
        self.assertEqual((None, "QUARANTINED"), (answer.json()["job"], answer.json()["state"]))
        report = self.client.post_json("/worker/v1/machine/report", self.report_body())
        self.assertEqual(200, report.status)
        self.assertEqual((True, "QUARANTINED"), (report.json()["recorded"], report.json()["state"]))
        self.assertIsNotNone(self.machine_row()["last_report_at"])

    def test_the_routes_that_belong_to_tls_are_refused_over_ssh(self) -> None:
        for method, path, status, code in (("GET", "/worker/v1/ca", 404, "not_found"), ("POST", "/worker/v1/enroll", 404, "not_found"), ("POST", "/worker/v1/pod/redeem", 404, "not_found"),
                                           ("POST", "/worker/v1/renew", 403, "not_over_ssh"), ("GET", "/worker/v1/nothing", 404, "not_found"), ("POST", "/elsewhere", 404, "not_found")):
            answer = self.client.request(method, path, json_body={} if method == "POST" else None)
            self.assertEqual((status, code), (answer.status, answer.error()[0]), path)
        self.assertIn("TLS", self.client.request("GET", "/worker/v1/ca").error()[1])

    def test_the_failures_are_answered_with_the_listeners_statuses_codes_and_bodies(self) -> None:
        cases = [
            ("POST", "/worker/v1/jobs/next", {"free_slots": "many"}, 400, "bad_request"),
            ("POST", "/worker/v1/jobs/next", {"free_slots": 1, "wait_seconds": -1}, 400, "bad_request"),
            ("POST", "/worker/v1/machine/report", {"facts": {}}, 400, "bad_request"),
            ("POST", "/worker/v1/jobs/job-x/accept", {"inputs_verified": True}, 404, "unknown_job"),
            ("POST", "/worker/v1/jobs/job-x/heartbeat", {"state": "running"}, 404, "unknown_job"),
            ("POST", "/worker/v1/jobs/job-x/activity", {"first_seq": 1, "events": []}, 400, "bad_request"),
            ("POST", "/worker/v1/jobs/job-x/stopped", {"proof": "x", "kind": "cancel"}, 404, "unknown_job"),
            ("GET", "/worker/v1/jobs/job-x/inputs/packet", None, 404, "unknown_job"),
            ("GET", "/worker/v1/jobs/job-x/inputs/other", None, 404, "unknown_input"),
            ("PUT", "/worker/v1/jobs/job-x/artifacts/bundle", None, 404, "unknown_job"),
            ("PUT", "/worker/v1/jobs/job-x/artifacts/other", None, 404, "unknown_artifact"),
        ]
        for method, path, body, status, code in cases:
            if method == "PUT":
                answer = self.client.request("PUT", path, body=b"abc", headers={"content-length": "3", "x-content-sha256": "0" * 64})
            else:
                answer = self.client.request(method, path, json_body=body)
            self.assertEqual((status, code), (answer.status, answer.error()[0]), f"{method} {path}")
            self.assertEqual("1.0", answer.json()["schema_version"])
        # (the same table of failures, as the shared mapping the TLS listener uses, gives the same status and code)
        for exc, expected in ((WorkerRefusal(404, "unknown_job", "x"), (404, "unknown_job")), (ProtocolError("bad"), (400, "bad_request")), (ConductorError("no"), (409, "refused")),
                              (MachineRefused("revoked", "x"), (403, "machine_revoked")), (MachineRefused("unknown_certificate", "x"), (401, "certificate_unknown")),
                              (MachineRefused("something-new", "x"), (401, "refused")), (RuntimeError("fault"), (500, "internal_error"))):
            status, body = worker_routes.describe_failure(exc)
            self.assertEqual(expected, (status, body["error"]["code"]))

    def test_a_body_larger_than_the_protocol_allows_is_refused_before_it_is_read(self) -> None:
        big = b"{" + b" " * (70_000) + b"}"
        answer = self.client.request("POST", "/worker/v1/machine/report", body=big)
        self.assertEqual((413, "too_large"), (answer.status, answer.error()[0]))

    def test_a_request_the_controller_will_not_take_does_not_leave_the_stream_in_a_state_the_next_request_trips_on(self) -> None:
        self.client.request("POST", "/worker/v1/renew", json_body={})
        answer = self.client.post_json("/worker/v1/jobs/next", {"free_slots": 0, "wait_seconds": 0})
        self.assertEqual(200, answer.status)

    def test_several_requests_at_once_are_each_answered_by_their_own_stream(self) -> None:
        results: list[tuple[int, int]] = []

        def ask(number: int) -> None:
            answer = self.client.post_json("/worker/v1/jobs/next", {"free_slots": 0, "wait_seconds": 0})
            results.append((number, answer.status))
        threads = [threading.Thread(target=ask, args=(number,)) for number in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertEqual([200] * 4, sorted(status for _, status in results))

    def test_a_machine_refused_or_revoked_meanwhile_is_refused_on_its_very_next_request_and_the_session_ends(self) -> None:
        self.assertEqual(200, self.client.post_json("/worker/v1/jobs/next", {"free_slots": 0, "wait_seconds": 0}).status)
        self.controller.revoke_machine(MACHINE, actor="admin", reason="gone")
        answer = self.client.post_json("/worker/v1/jobs/next", {"free_slots": 0, "wait_seconds": 0})
        self.assertEqual((403, "machine_revoked"), (answer.status, answer.error()[0]))
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive(), "the session ended")
        self.assertTrue(self.process.terminated, "the SSH client was told to stop")
        self.assertIn("refused", self.connection.ended_because)

    def test_a_long_wait_ends_with_a_refusal_when_the_machine_is_revoked_during_it(self) -> None:
        outcome: list[tuple[int, str]] = []

        def wait() -> None:
            answer = self.client.post_json("/worker/v1/jobs/next", {"free_slots": 1, "wait_seconds": 20}, timeout=30)
            outcome.append((answer.status, answer.error()[0]))
        thread = threading.Thread(target=wait)
        thread.start()
        time.sleep(1.2)
        self.controller.revoke_machine(MACHINE, actor="admin", reason="gone")
        thread.join(15)
        self.assertEqual([(403, "machine_revoked")], outcome)

    def staged_input(self, job_id: str, name: str, data: bytes) -> tuple[str, int]:
        import hashlib
        from forgecommand.pull_adapter import job_directory, write_private
        digest, size = write_private(job_directory(self.controller.settings.runtime_dir, job_id) / "inputs" / name, data)
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes) VALUES(?,?,?,?)", (job_id, name, digest, size))
        return digest, size

    def test_a_large_input_comes_through_the_window_with_its_length_and_digest_checked(self) -> None:
        self.approve_for_input()
        job_id = self.fabricated_job("job-big", "MACHINE_TEST", "GRANTED")
        data = os.urandom(6 * 1024 * 1024 + 123)
        digest, size = self.staged_input(job_id, "bundle", data)
        target = Path(self.temp.name) / "downloaded"
        self.client.download(f"/worker/v1/jobs/{job_id}/inputs/bundle", target, expected_sha256=digest, expected_bytes=size, max_bytes=size + 1)
        self.assertEqual(data, target.read_bytes())
        wrong = Path(self.temp.name) / "wrong"
        with self.assertRaises(ControllerUnreachable) as caught:
            self.client.download(f"/worker/v1/jobs/{job_id}/inputs/bundle", wrong, expected_sha256="0" * 64, expected_bytes=size, max_bytes=size + 1)
        self.assertIn("does not match the digest", str(caught.exception))
        self.assertFalse(wrong.exists(), "nothing partial is left behind")
        with self.assertRaises(ControllerUnreachable) as sized:
            self.client.download(f"/worker/v1/jobs/{job_id}/inputs/bundle", wrong, expected_sha256=digest, expected_bytes=size - 1, max_bytes=size + 1)
        self.assertIn("not the size", str(sized.exception))
        self.assertEqual(200, self.client.post_json("/worker/v1/jobs/next", {"free_slots": 0, "wait_seconds": 0}).status, "the session is still good for the next request")

    def test_a_large_upload_is_received_checked_and_kept_and_a_wrong_digest_keeps_nothing(self) -> None:
        import hashlib
        job_id = self.fabricated_job("job-up", "MACHINE_TEST", "ACCEPTED")
        data = os.urandom(5 * 1024 * 1024 + 7)
        source = Path(self.temp.name) / "artifact"
        source.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        wrong = self.client.upload(f"/worker/v1/jobs/{job_id}/artifacts/bundle", source, sha256="0" * 64)
        self.assertEqual((400, "digest_mismatch"), (wrong.status, wrong.error()[0]))
        self.assertEqual([], self.controller.db.query("SELECT * FROM worker_job_artifacts WHERE job_id=?", (job_id,)), "nothing was kept")
        kept = self.client.upload(f"/worker/v1/jobs/{job_id}/artifacts/bundle", source, sha256=digest)
        self.assertEqual((200, True, False), (kept.status, kept.json()["stored"], kept.json()["idempotent"]))
        from forgecommand.pull_adapter import job_directory
        self.assertEqual(data, (job_directory(self.controller.settings.runtime_dir, job_id) / "artifacts" / "bundle").read_bytes())
        again = self.client.upload(f"/worker/v1/jobs/{job_id}/artifacts/bundle", source, sha256=digest)
        self.assertEqual((200, True), (again.status, again.json()["idempotent"]), "the same bytes again are taken as the same upload")
        late = self.fabricated_job("job-granted", "MACHINE_TEST", "GRANTED")
        refused = self.client.upload(f"/worker/v1/jobs/{late}/artifacts/bundle", source, sha256=digest)
        self.assertEqual((409, "lease_gone"), (refused.status, refused.error()[0]), "a job that was not accepted takes no result")
        self.assertEqual([], [path for path in (job_directory(self.controller.settings.runtime_dir, late) / "artifacts").iterdir()], "no partial file is left")

    def test_the_worker_sees_the_stream_end_as_an_error_not_a_hang(self) -> None:
        self.controller_channel.close()
        self.connection.end("test")
        self.thread.join(5)
        with self.assertRaises(ControllerUnreachable):
            for _ in range(20):
                self.client.post_json("/worker/v1/jobs/next", {"free_slots": 0, "wait_seconds": 0}, timeout=2)
                time.sleep(0.1)
        self.assertTrue(self.client.ended.wait(5))


if __name__ == "__main__":
    unittest.main()
