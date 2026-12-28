"""FC-PX-11 W2c-3: an ssh/stdio machine's input goes through the same per-chunk fence as the mutual-TLS path (contract r3c, test 27f is TLS and SSH/stdio).

Real frames over real pipes through the real ``StdioInputSink`` and ``WorkerRoutes.emit_input``; the receiver reads at full speed (it is NOT parked), so what the old 4 MiB machine poll would
have let through is visible.  An access removal is committed while the stream runs; the bytes that reach the worker after its commit must stay within one chunk (1 MiB).
"""
from __future__ import annotations

import contextlib
import os
import threading
import time
import unittest

from forgecommand.access_fence import CHUNK_BYTES, AccessCause, AccessRemoved
from forgecommand.ssh_sessions import StdioInputSink
from forgecommand.worker.stdio import DATA, RESPONSE, Channel
from tests.test_project_cache_controller import REPO
from tests.test_project_cache_fence import FenceWorld

MIB = 1 << 20


class SshFenceTests(FenceWorld):
    def setUp(self) -> None:
        super().setUp()
        self.access.state_dir = None
        to_controller_r, to_controller_w = os.pipe()
        to_worker_r, to_worker_w = os.pipe()
        self.controller_channel = Channel(os.fdopen(to_controller_r, "rb"), os.fdopen(to_worker_w, "wb", buffering=0))
        self.worker_channel = Channel(os.fdopen(to_worker_r, "rb"), os.fdopen(to_controller_w, "wb", buffering=0))
        self.addCleanup(self.close_pipes)
        self.received = 0
        self.received_at_commit: list[int] = []
        self.access.listeners.append(lambda machine_id, repositories: self.received_at_commit.append(self.received))

    def close_pipes(self) -> None:
        """End both channels, close the write ends (the reader threads then see end of file), wait for them, and only then close the read ends (closing a reader another thread is blocked in hangs)."""
        for channel in (self.controller_channel, self.worker_channel):
            channel.close()
        time.sleep(0.1)
        for channel in (self.controller_channel, self.worker_channel):
            with contextlib.suppress(OSError, ValueError):
                channel.writer.close()
        for thread in self.threads:
            thread.join(timeout=5)
        for channel in (self.controller_channel, self.worker_channel):
            with contextlib.suppress(OSError, ValueError):
                channel.reader.close()

    def worker_reads(self, stream: int, delay: float = 0.0) -> threading.Thread:
        """The worker's end: read every DATA frame at full speed and acknowledge it (the window then refills)."""
        def run() -> None:
            while True:
                try:
                    frame = self.worker_channel.read_frame()
                except (OSError, ValueError):
                    return
                if frame is None:
                    return
                kind, _, payload = frame
                if kind == DATA:
                    self.received += len(payload)
                    if delay:
                        time.sleep(delay)
                    self.worker_channel.acknowledge(stream, len(payload))
        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()
        return thread

    def controller_reads_acks(self) -> None:
        def run() -> None:
            while True:
                try:
                    frame = self.controller_channel.read_frame()
                except (OSError, ValueError):
                    return
                if frame is None:
                    return
                if frame[0] != RESPONSE and len(frame[2]) == 4:
                    self.controller_channel.acknowledged(frame[1], frame[2])
        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()

    def stream_ssh(self, machine: dict, job_id: str, errors: list, window_bytes: int = 128 * 1024) -> threading.Thread:
        stream = 7
        window = self.controller_channel.open_window(stream, credit=window_bytes)
        sink = StdioInputSink(self.controller_channel, stream, window, min(60_000, window_bytes))
        self.worker_reads(stream)
        self.controller_reads_acks()

        def run() -> None:
            try:
                self.routes.emit_input(machine, self.route(job_id), sink, None)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                self.controller_channel.close_window(stream)
        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()
        return thread

    def quarantined_machine(self) -> dict:
        self.enroll(machine_id="quarantined-one", name="worker-q")
        self.enrollment.approve("quarantined-one", actor="admin", admin=True, trust_zone="restricted", repositories=[REPO], concurrency=1)
        sha = self.db.query("SELECT cert_sha256 FROM machine_certificates WHERE machine_id='quarantined-one'")[0][0]
        return self.enrollment.authenticate(sha)

    def wait_for_bytes(self, count: int) -> None:
        deadline = time.monotonic() + 20
        while self.received < count and time.monotonic() < deadline:
            time.sleep(0.002)
        self.assertGreaterEqual(self.received, count, "the stream was under way")

    def run_cause(self, cause: AccessCause) -> None:
        repositories = [REPO] if cause is AccessCause.REPOSITORY_REMOVED else None
        if cause is AccessCause.REFUSAL:
            machine = self.quarantined_machine()
            job = self.big_job("job-s", mib=24, repository=None, machine="quarantined-one", kind="MACHINE_TEST")
        else:
            machine = self.ssh
            job = self.big_job("job-s", mib=24)
        errors: list = []
        thread = self.stream_ssh(machine, job, errors)
        self.wait_for_bytes(256 * 1024)
        remover, outcome = self.remove_in_thread(cause, machine["machine_id"], repositories, actor="admin", reason="test")
        remover.join(20)
        thread.join(20)
        self.assertNotIn("error", outcome, outcome)
        self.assertEqual(1, len(self.received_at_commit))
        time.sleep(0.3)      # (frames already on the pipe arrive)
        after = self.received - self.received_at_commit[0]
        self.assertLessEqual(after, CHUNK_BYTES, f"{after} bytes reached the worker after the commit")
        self.assertLessEqual(after, MIB)
        self.assertLess(self.received, 24 * MIB, "the stream was cut short")
        self.assertTrue(errors and isinstance(errors[0], AccessRemoved), errors)

    def test_repository_access_removed_stops_the_stream_while_the_machine_stays_approved(self) -> None:
        self.run_cause(AccessCause.REPOSITORY_REMOVED)
        self.assertEqual("APPROVED", self.db.query("SELECT state FROM machine_identities WHERE machine_id=?", (self.ssh["machine_id"],))[0][0], "only the repository was removed; the old machine poll would miss it")

    def test_machine_leaves_approved(self) -> None:
        self.run_cause(AccessCause.LEFT_APPROVED)

    def test_quarantine(self) -> None:
        self.run_cause(AccessCause.QUARANTINE)

    def test_refusal(self) -> None:
        self.run_cause(AccessCause.REFUSAL)

    def test_re_enrollment(self) -> None:
        self.run_cause(AccessCause.RE_ENROLLMENT)

    def test_certwd_withdrawal(self) -> None:
        self.run_cause(AccessCause.CERTWD_WITHDRAWAL)

    def test_an_untouched_stream_delivers_every_byte(self) -> None:
        job = self.big_job("job-ok", mib=3)
        errors: list = []
        self.stream_ssh(self.ssh, job, errors).join(30)
        time.sleep(0.2)
        self.assertEqual([], errors)
        self.assertEqual(3 * MIB, self.received)

    def test_a_stalled_receiver_ends_the_stream_within_the_chunk_deadline_and_does_not_hold_the_fence(self) -> None:
        job = self.big_job("job-stall", mib=3)
        stream = 7
        window = self.controller_channel.open_window(stream, credit=64 * 1024)      # (nobody reads or acknowledges)
        sink = StdioInputSink(self.controller_channel, stream, window, 60_000)
        started = time.monotonic()
        with self.assertRaises(Exception) as raised:
            self.routes.emit_input(self.ssh, self.route(job), sink, None)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual("ChunkDeadline", type(raised.exception).__name__)
        done, outcome = self.remove_in_thread(AccessCause.LEFT_APPROVED, self.ssh["machine_id"], None, actor="admin", reason="test")
        done.join(10)
        self.assertNotIn("error", outcome, outcome)


if __name__ == "__main__":
    unittest.main()
