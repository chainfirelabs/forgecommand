"""FC-PX-11 W2c-5: a fenced ssh/stdio emission is bounded by the chunk deadline in EVERY wait it makes, including the wait for room in the channel's bulk queue.

A peer whose transport stalls without closing (the channel's writer thread is blocked in ``write``, the bulk queue never drains, the channel is not closed) used to hold the pair fence
forever: ``StdioInputSink.write`` bounded only the wait for window credit, then ``Channel.send(..., bulk=True)`` waited with no limit.  Now the sink passes the chunk's one limit to the send,
a stall raises ``ChunkDeadline``, the fence is released and an access removal waiting on it completes (ECO-D-105's bounded residual).  An unfenced bulk send (no deadline) waits as before.

The last class measures open point (2): how many bytes reach a worker after a removal commits when the transport buffers what the controller hands it (as ssh does), for a peer that advertised
128 KiB and for one that advertised no download window.  W2c-6 fixed the latter: it was sent under the 4 MiB bulk window (~4.07-4.13 MB arrived after the commit); now it is sent under
UNADVERTISED_WINDOW_BYTES (256 KiB), so one stream, and four streams of one pair together, deliver at most 1 MiB after the commit.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import threading
import time
import unittest
from collections import deque

from forgecommand.access_fence import CHUNK_BYTES, AccessCause, AccessRemoved, ChunkDeadline
from forgecommand.ssh_sessions import StdioInputSink, download_window_for
from forgecommand.worker.stdio import ABORT, BULK_QUEUE, DATA, RESPONSE, WINDOW_BYTES, Channel, ChannelClosed, ChannelStalled
from tests.test_project_cache_controller import REPO
from tests.test_project_cache_fence import DEADLINE, FenceWorld, HeldSink, LockedDatabaseWorld

MIB = 1 << 20
STREAM = 7


class StalledWriter:
    """A transport whose writes block until ``release`` is set (``pause`` seconds each once released, when given): the other end stopped reading but never closed."""

    def __init__(self, pause: float | None = None) -> None:
        self.release = threading.Event()
        self.entered = threading.Event()        # (set once the writer thread is blocked in its first write: from then on frames only queue)
        self.pause = pause
        self.written = 0

    def write(self, frame: bytes) -> int:
        if self.pause is not None:
            time.sleep(self.pause)
        else:
            self.entered.set()
            self.release.wait(60)
        self.written += len(frame)
        return len(frame)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.release.set()


class StalledWriterTests(FenceWorld):
    def stalled_channel(self, pause: float | None = None) -> tuple[Channel, StalledWriter]:
        writer = StalledWriter(pause)
        channel = Channel(io.BytesIO(b""), writer)      # type: ignore[arg-type]

        def end() -> None:
            writer.release.set()
            channel.close()
        self.addCleanup(end)
        return channel, writer

    @staticmethod
    def wait_until_stalled(writer: StalledWriter) -> None:
        """The writer is blocked in its first frame; what was sent after it only queues (the bulk queue holds BULK_QUEUE frames, then a bulk send waits)."""
        assert writer.entered.wait(5), "the writer took its first frame"
        time.sleep(0.1)

    def test_a_stalled_transport_ends_the_chunk_with_chunk_deadline_within_the_deadline(self) -> None:
        channel, _ = self.stalled_channel()
        sink = StdioInputSink(channel, STREAM, channel.open_window(STREAM), 60_000)      # (4 MiB of credit: only the bulk queue can hold it up)
        started = time.monotonic()
        with self.assertRaises(ChunkDeadline):
            sink.write(b"x" * CHUNK_BYTES, DEADLINE)
        elapsed = time.monotonic() - started
        self.assertGreaterEqual(elapsed, DEADLINE * 0.9)
        self.assertLess(elapsed, DEADLINE + 0.5, "the bulk-queue wait is bounded by the chunk deadline")
        self.assertFalse(channel.closed.is_set(), "a stall is not an end of the session")

    def test_the_limit_is_shared_by_every_frame_of_the_chunk_not_reset_for_each(self) -> None:
        channel, _ = self.stalled_channel(pause=0.1)      # (the writer drains, slowly: each frame alone fits the deadline, the chunk's eighteen do not)
        sink = StdioInputSink(channel, STREAM, channel.open_window(STREAM), 60_000)
        started = time.monotonic()
        with self.assertRaises(ChunkDeadline):
            sink.write(b"x" * CHUNK_BYTES, DEADLINE)
        self.assertLess(time.monotonic() - started, DEADLINE + 0.5)

    def test_a_stalled_transport_releases_the_pair_fence_and_a_removal_completes_promptly(self) -> None:
        channel, writer = self.stalled_channel()
        job = self.big_job("job-stalled", mib=6)
        sink = StdioInputSink(channel, STREAM, channel.open_window(STREAM), 60_000)
        outcome: dict = {}

        def emit() -> None:
            started = time.monotonic()
            try:
                self.routes.emit_input(self.ssh, self.route(job), sink, None)
            except BaseException as exc:  # noqa: BLE001
                outcome["error"] = exc
            outcome["seconds"] = time.monotonic() - started
        emitter = threading.Thread(target=emit, daemon=True)
        self.threads.append(emitter)
        emitter.start()
        self.wait_until_stalled(writer)
        self.assertTrue(emitter.is_alive() and not outcome, "the emission is waiting on the bulk queue, the pair fence held")
        remover, removal = self.remove_in_thread(AccessCause.LEFT_APPROVED, self.ssh["machine_id"], None, actor="admin", reason="test")
        remover.join(DEADLINE + 3)
        self.assertFalse(remover.is_alive(), "the removal waited on a fence held by a stalled transport")
        self.assertNotIn("error", removal, removal)
        self.assertLess(removal["seconds"], DEADLINE + 1.0)
        emitter.join(5)
        self.assertIsInstance(outcome.get("error"), ChunkDeadline)
        self.assertLess(outcome["seconds"], DEADLINE + 1.0)
        taken = threading.Event()

        def take() -> None:
            with self.access.fences.exclusive(self.ssh["machine_id"], [self.service.job_repository(job) or ""]):
                taken.set()
        threading.Thread(target=take, daemon=True).start()
        self.assertTrue(taken.wait(1.0), "the pair fence is free")
        started = time.monotonic()
        with contextlib.suppress(ChannelClosed):
            channel.send(ABORT, STREAM, b"")          # (what the session's except path sends: the urgent queue, no wait, even with the writer stalled)
        self.assertLess(time.monotonic() - started, 0.1)

    def test_an_unfenced_bulk_send_without_a_deadline_still_waits_and_returns_once_the_queue_drains(self) -> None:
        channel, writer = self.stalled_channel()
        for _ in range(BULK_QUEUE + 1):           # (one is taken by the blocked writer, the rest fill the queue)
            channel.send(DATA, STREAM, b"y" * 1000, bulk=True)
            writer.entered.wait(5)
        self.wait_until_stalled(writer)
        outcome: dict = {}

        def send() -> None:
            try:
                channel.send(DATA, STREAM, b"z" * 1000, bulk=True)
                outcome["sent"] = True
            except BaseException as exc:  # noqa: BLE001
                outcome["error"] = exc
        sender = threading.Thread(target=send, daemon=True)
        self.threads.append(sender)
        sender.start()
        sender.join(1.5)
        self.assertTrue(sender.is_alive(), "with no deadline the send waits past one condition wait, as before")
        writer.release.set()
        sender.join(5)
        self.assertEqual({"sent": True}, outcome)

    def test_a_deadline_already_past_raises_channel_stalled_only_when_the_queue_is_full(self) -> None:
        channel, writer = self.stalled_channel()
        past = time.monotonic() - 1
        channel.send(DATA, STREAM, b"a", bulk=True, deadline=past)      # (room: queued, no wait, the deadline is not consulted)
        self.wait_until_stalled(writer)
        for _ in range(BULK_QUEUE):
            channel.send(DATA, STREAM, b"a", bulk=True, deadline=past)
        with self.assertRaises(ChannelStalled):
            channel.send(DATA, STREAM, b"a", bulk=True, deadline=past)
        self.assertFalse(issubclass(ChannelStalled, ChannelClosed), "a stall must not be swallowed as a quiet end of the session")


class LockedDatabaseSshTests(LockedDatabaseWorld):
    """S1, the ssh twin: the session's per-chunk re-authentication (``enrollment.session_machine``, with its contact-stamp write) and ``check_pair`` meet a locked database."""

    def test_s1_a_locked_database_ends_an_ssh_stream_with_chunk_deadline_and_the_removal_commits_in_time(self) -> None:
        with self.db.transaction() as connection:       # (an SSH machine: no certificate; the session speaks for it; never contacted, so the check also writes its contact stamp)
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json) VALUES('ssh-one','SSH','APPROVED','PASSED','t','t',?)",
                               (json.dumps({"trust_zone": "restricted", "repositories": [REPO], "concurrency": 1, "network_zone": "private-lan", "approved_by": "admin", "approved_at": "t"}),))
        machine = {**self.enrollment.session_machine("ssh-one"), "transport": "ssh"}
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET last_contact_at=NULL WHERE machine_id='ssh-one'")
        job = self.big_job("job-locked-ssh", mib=6, machine="ssh-one")
        writer = StalledWriter(pause=0.0)       # (a transport that drains: only the database can hold the chunk up)
        channel = Channel(io.BytesIO(b""), writer)      # type: ignore[arg-type]

        def end() -> None:
            writer.release.set()
            channel.close()
        self.addCleanup(end)
        sink = StdioInputSink(channel, STREAM, channel.open_window(STREAM), 60_000)
        self.run_locked(machine, job, HeldSink(sink), lambda: self.enrollment.session_machine("ssh-one"))


class BufferedTransportResidualTests(FenceWorld):
    """Open point (2): a transport that buffers without limit between the controller's channel and the worker (an ssh client, the SSH channel, TCP, sshd), delivering at a steady rate.  The
    worker acknowledges what it consumes, so what sits in the transport is bounded only by the window the controller sends under."""

    def setUp(self) -> None:
        super().setUp()
        self.access.state_dir = None
        to_controller_r, to_controller_w = os.pipe()
        to_worker_r, to_worker_w = os.pipe()
        self.controller_channel = Channel(os.fdopen(to_controller_r, "rb"), os.fdopen(to_worker_w, "wb", buffering=0))
        self.worker_channel = Channel(os.fdopen(to_worker_r, "rb"), os.fdopen(to_controller_w, "wb", buffering=0))
        self.addCleanup(self.close_pipes)
        self.transit: deque[int] = deque()
        self.in_transit = 0
        self.delivered = 0
        self.per_stream: dict[int, int] = {}
        self.stop = threading.Event()
        self.delivered_at_commit: list[int] = []
        self.in_transit_at_commit: list = []    # (what the transport was holding when the commit landed: the premise of the non-vacuity check, independent of how fast it drains afterwards)
        self.flowing = threading.Event()        # (set: the worker consumes everything; cleared by the test until the commit has been measured: the worker then keeps the LAST frame in the transport, so "the transport held data at the commit" holds by construction, not by timing.  Acknowledgements of the other frames keep flowing, so the sender is not stalled into a ChunkDeadline)
        self.flowing.set()
        self.addCleanup(self.flowing.set)
        self.access.listeners.append(lambda machine_id, repositories: (self.delivered_at_commit.append(self.delivered), self.in_transit_at_commit.append(self.in_transit), self.flowing.set()))

    def close_pipes(self) -> None:
        self.stop.set()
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

    def start(self, target) -> None:
        thread = threading.Thread(target=target, daemon=True)
        self.threads.append(thread)
        thread.start()

    def relay(self) -> None:
        """The transport takes every frame at once and keeps it."""
        while True:
            try:
                frame = self.worker_channel.read_frame()
            except (ChannelClosed, OSError, ValueError):
                return
            if frame is None:
                return
            if frame[0] == DATA:
                self.transit.append((frame[1], len(frame[2])))
                self.in_transit += len(frame[2])

    def deliver(self) -> None:
        """The worker consumes a frame every 10 ms and acknowledges it."""
        while not self.stop.is_set():
            if not self.transit or (len(self.transit) < 2 and not self.flowing.is_set()):
                time.sleep(0.002)
                continue
            time.sleep(0.01)
            if not self.transit or (len(self.transit) < 2 and not self.flowing.is_set()):      # (the hold began while this frame was in its 10 ms: leave the last frame in the transport)
                continue
            stream, size = self.transit.popleft()
            self.in_transit -= size
            self.delivered += size
            self.per_stream[stream] = self.per_stream.get(stream, 0) + size
            self.worker_channel.acknowledge(stream, size)

    def acks(self) -> None:
        while True:
            try:
                frame = self.controller_channel.read_frame()
            except (ChannelClosed, OSError, ValueError):
                return
            if frame is None:
                return
            if frame[0] != RESPONSE and len(frame[2]) == 4:
                self.controller_channel.acknowledged(frame[1], frame[2])

    def residual_after_removal(self, hello: dict, streams: int = 1) -> int:
        """Send ``streams`` inputs of one (machine, repository) pair at once, each under the window and frame step the session derives from ``hello`` (``download_window_for``, what
        ``SessionConnection`` uses), remove the machine's access once the transport holds most of a window, and return how many bytes reached the worker after the removal committed (all streams)."""
        window_bytes, step, _ = download_window_for(hello)
        numbers = [STREAM + 2 * index for index in range(streams)]
        sinks = {}
        for number in numbers:
            window = self.controller_channel.open_window(number, credit=window_bytes)
            sinks[number] = StdioInputSink(self.controller_channel, number, window, step)
        jobs = {number: self.big_job(f"job-buffered-{window_bytes}-{number}", mib=24 if streams == 1 else 16) for number in numbers}
        for target in (self.relay, self.deliver, self.acks):
            self.start(target)
        errors: list = []
        completed: list = []        # (streams whose whole input was released: the G1 emission mutex is not FIFO, so under load some streams can finish before a starved one moves)

        def emit(number: int) -> None:
            try:
                self.routes.emit_input(self.ssh, self.route(jobs[number]), sinks[number], None)
                completed.append(number)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                self.controller_channel.close_window(number)
        for number in numbers:
            self.start(lambda number=number: emit(number))
        filled = min(window_bytes * 3 // 4, 3 * MIB)
        limit = time.monotonic() + 30
        while (self.in_transit < filled or self.delivered < 256 * 1024 or len(self.per_stream) < streams) and time.monotonic() < limit:
            time.sleep(0.005)
        self.assertGreaterEqual(self.in_transit, filled, "the transport filled to the window")
        self.assertEqual(streams, len(self.per_stream), "every stream was moving at the removal")
        self.flowing.clear()        # (keep the last frame in the transport until the commit listener has measured it)
        remover, removal = self.remove_in_thread(AccessCause.LEFT_APPROVED, self.ssh["machine_id"], None, actor="admin", reason="test")
        remover.join(10)
        self.flowing.set()          # (a removal that never committed must not leave the transport held)
        self.assertNotIn("error", removal, removal)
        limit = time.monotonic() + 20
        while (self.transit or self.in_transit or len(errors) + len(completed) < streams) and time.monotonic() < limit:
            time.sleep(0.01)
        time.sleep(0.1)
        self.assertEqual(streams, len(errors) + len(completed), f"every stream ended: {errors}, completed {completed}")
        self.assertGreaterEqual(len(errors), 1, "at least one stream was cut by the removal (the measurement is not vacuous)")
        if completed:
            print(f"\n[residual] {len(completed)} of {streams} streams completed before the removal (the emission mutex is not FIFO); the other {len(errors)} were cut")
        self.assertTrue(all(isinstance(error, AccessRemoved) for error in errors), errors)
        self.assertEqual(1, len(self.delivered_at_commit))
        return self.delivered - self.delivered_at_commit[0]

    def test_an_advertised_window_keeps_the_residual_within_one_chunk(self) -> None:
        after = self.residual_after_removal({"download_window_bytes": 128 * 1024})
        print(f"\n[open point 2] advertised 128 KiB window: {after} bytes reached the worker after the commit")
        self.assertLessEqual(after, CHUNK_BYTES)

    def test_no_advertised_window_keeps_the_residual_within_one_mib(self) -> None:
        """W2c-6 (open point 2 FIXED): a peer that advertises no ``download_window_bytes`` is sent under UNADVERTISED_WINDOW_BYTES (256 KiB), not the 4 MiB bulk window (which let ~4.1 MB
        arrive after the commit), so at most one window, well under ECO-D-114's 1 MiB, reaches the worker after the removal."""
        window_bytes, _, advertised = download_window_for({"protocol": "1.0", "role": "worker"})
        self.assertFalse(advertised)
        self.assertLess(window_bytes, WINDOW_BYTES)
        after = self.residual_after_removal({"protocol": "1.0", "role": "worker"})
        print(f"\n[open point 2] no advertised window ({window_bytes}-byte default): {after} bytes reached the worker after the commit")
        self.assertLessEqual(after, window_bytes)
        self.assertLessEqual(after, MIB)

    def test_four_streams_of_one_pair_without_an_advertised_window_deliver_at_most_one_mib_together_after_the_removal(self) -> None:
        """ECO-D-114's aggregate: four simultaneous inputs of the same (machine, repository) pair to a peer that advertised no window; what all four deliver after the commit is <= 1 MiB."""
        after = self.residual_after_removal({"protocol": "1.0", "role": "worker"}, streams=4)
        print(f"\n[open point 2] no advertised window, 4 streams of one pair: {after} bytes reached the worker after the commit (aggregate)")
        self.assertGreater(self.in_transit_at_commit[0], 0, "(the transport was holding data at the commit: the measurement is not vacuous)")
        self.assertLessEqual(after, MIB)

    def test_eight_streams_of_one_pair_without_an_advertised_window_deliver_at_most_one_mib_together_after_the_removal(self) -> None:
        """W2c-7 closes the 'only up to 4 streams' caveat: EIGHT simultaneous inputs of one pair to a peer that advertised no window; the aggregate after the commit is still <= 1 MiB."""
        after = self.residual_after_removal({"protocol": "1.0", "role": "worker"}, streams=8)
        print(f"\n[W2c-7] no advertised window, 8 streams of one pair: {after} bytes reached the worker after the commit (aggregate)")
        self.assertGreater(self.in_transit_at_commit[0], 0, "(the transport was holding data at the commit: the measurement is not vacuous)")
        self.assertLessEqual(after, MIB)


if __name__ == "__main__":
    unittest.main()
