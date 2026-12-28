"""FC-PX-11 S3 (Sol repair, worker side): the pair budget wait has a deadline, a download that drips is cut by the progress rule, and a job's packet is keyed by the job.

Injectable clocks only: no test sleeps to make time pass.  Real frames over real pipes (the StdioSource fixture of test_px11_worker_receive_bound.py; no network port at all).
"""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from forgecommand.worker import stdio
from forgecommand.worker.client import ControllerUnreachable
from forgecommand.worker.download_budget import (
    PAIR_BUDGET_BYTES,
    PAIRS,
    PROGRESS_FLOOR_BYTES_PER_SECOND,
    PROGRESS_WINDOW_SECONDS,
    RESERVE_WAIT_SECONDS,
    TOTAL_SLACK,
    TOTAL_MIN_SECONDS,
    WAIT_REASON,
    DownloadProgress,
    DownloadWaitEnded,
    DownloadWaitTimeout,
    PairBudgets,
    total_seconds,
)
from forgecommand.worker.executor import JobAborted
from forgecommand.worker.stdio import DATA
from tests import test_px11_worker_receive_bound as bound
from tests.test_px11_worker_cache import CacheWorld
from tests.test_px11_worker_pair_budget import RecordingClient
from tests.test_px11_worker_receive_bound import MIB, StdioSource, sha

KIB = 1024


def setUpModule() -> None:
    bound.setUpModule()


def tearDownModule() -> None:
    bound.tearDownModule()


class StepClock:
    """Every call returns the previous answer plus ``step`` (thread-safe); ``now`` can be set."""

    def __init__(self, step: float = 0.0, start: float = 1000.0) -> None:
        self.step, self.now, self.lock = step, start, threading.Lock()

    def __call__(self) -> float:
        with self.lock:
            value = self.now
            self.now += self.step
            return value


class DripSource(StdioSource):
    """A controller that sends an input one ``piece`` per DATA frame (the clock, not the test, makes the pieces "10 s apart")."""

    piece = 1

    def _send_input(self, stream: int) -> None:
        window = self.controller.open_window(stream, self.credit)
        try:
            self.controller.send_json(
                stdio.RESPONSE,
                stream,
                {"status": 200, "headers": {}, "body_bytes": len(self.payload)},
            )
            offset = 0
            while (
                offset < len(self.payload)
                and stream not in self.aborted
                and not self.revoked.is_set()
            ):
                chunk = self.payload[offset : offset + self.piece]
                window.take(len(chunk))
                self.controller.send(DATA, stream, chunk, bulk=True)
                offset += len(chunk)
        except stdio.ChannelClosed:
            return


class ProgressRuleTests(unittest.TestCase):
    def test_the_constants_are_the_conservative_ones_chosen(self) -> None:
        self.assertEqual(
            (60.0, 1024, 300.0, 1.25, 900.0),
            (
                PROGRESS_WINDOW_SECONDS,
                PROGRESS_FLOOR_BYTES_PER_SECOND,
                TOTAL_MIN_SECONDS,
                TOTAL_SLACK,
                RESERVE_WAIT_SECONDS,
            ),
        )
        self.assertEqual(300.0, total_seconds(10 * KIB))
        self.assertEqual(64 * MIB / 1024 * 1.25, total_seconds(64 * MIB))
        self.assertEqual(
            1 << 20,
            PAIR_BUDGET_BYTES,
            "ECO-D-114: the 1 MiB aggregate bound is unchanged",
        )

    def test_a_drip_of_one_byte_per_ten_seconds_is_cut_once_a_full_window_has_passed(
        self,
    ) -> None:
        clock = StepClock()
        progress = DownloadProgress(MIB, clock=clock)
        received, verdicts = 0, []
        for _ in range(12):
            clock.now += 10.0
            received += 1
            verdicts.append(progress.check(received))
        first = next(
            index for index, verdict in enumerate(verdicts) if verdict is not None
        )
        self.assertEqual(
            5, first, "cut at the first chunk 60 s after the start, not before"
        )
        self.assertIn("slower than 1024 bytes/s over 60 s", verdicts[first])

    def test_a_steady_download_just_above_the_floor_is_never_cut_by_the_window(
        self,
    ) -> None:
        clock = StepClock()
        size = 3 * MIB
        progress = DownloadProgress(size, clock=clock)
        received = 0
        while (
            received < size
        ):  # (1100 bytes/s in 1100-byte chunks one second apart, for the whole total deadline of 3 MiB: the window floor never trips)
            clock.now += 1.0
            received = min(size, received + 1100)
            if clock.now - 1000.0 > total_seconds(size):
                break
            self.assertIsNone(progress.check(received), f"cut at {received} bytes")

    def test_a_steady_1_1_kib_per_second_transfer_of_2_mib_is_not_killed_by_the_total_deadline(
        self,
    ) -> None:
        clock = StepClock()
        size = 2 * MIB
        progress = DownloadProgress(size, clock=clock)
        received = 0
        while received < size:  # (R-S5: ~1907 s at 1.1 KiB/s; the old 4 KiB/s total killed it at ~512 s)
            clock.now += 1.0
            received = min(size, received + 1126)
            self.assertIsNone(progress.check(received), f"cut at {received} bytes")
        self.assertGreater(clock.now - 1000.0, 512)
        self.assertLess(clock.now - 1000.0, total_seconds(size))

    def test_a_drip_below_the_floor_is_still_cut(self) -> None:
        clock = StepClock()
        progress = DownloadProgress(2 * MIB, clock=clock)
        received, verdict = 0, None
        while verdict is None and clock.now - 1000.0 < 600:
            clock.now += 1.0
            received += 900  # (below the 1 KiB/s floor)
            verdict = progress.check(received)
        self.assertIn("slower than 1024 bytes/s", verdict or "")

    def test_the_total_deadline_cuts_a_download_that_runs_past_it(self) -> None:
        clock = StepClock()
        size = 2 * MIB
        progress = DownloadProgress(size, clock=clock)
        clock.now += total_seconds(size) + 1.0  # (a single long pause: the total deadline answers before the window rule)
        verdict = progress.check(1024)
        self.assertIn("within its deadline", verdict or "")

    def test_a_pause_shorter_than_the_window_is_not_a_failure_when_the_window_average_holds(
        self,
    ) -> None:
        clock = StepClock()
        progress = DownloadProgress(10 * MIB, clock=clock)
        clock.now += 29.0
        self.assertIsNone(
            progress.check(200 * KIB)
        )  # (a burst after a near-timeout pause)
        clock.now += 29.0
        self.assertIsNone(progress.check(200 * KIB + 1))
        clock.now += 29.0
        self.assertIsNone(
            progress.check(260 * KIB),
            "87 s, 260 KiB: well above 1 KiB/s over the window",
        )

    def test_the_rate_samples_stay_bounded_however_many_chunks_arrive(self) -> None:
        clock = StepClock()
        progress = DownloadProgress(1 << 40, clock=clock)
        for index in range(1, 50_000):
            clock.now += 0.01
            self.assertIsNone(progress.check(index * 100_000))
        self.assertLessEqual(progress.mark_count, int(PROGRESS_WINDOW_SECONDS) + 2)


class ReserveDeadlineTests(unittest.TestCase):
    def test_four_holders_that_never_release_cannot_hold_a_waiter_past_its_deadline(
        self,
    ) -> None:
        clock = StepClock()
        budgets = PairBudgets(clock=clock)
        holders = [budgets.reserve("repo-a", budgets.limit // 4) for _ in range(4)]
        clock.step = RESERVE_WAIT_SECONDS  # (the clock jumps past the deadline on the waiter's first look: no real waiting)
        with self.assertRaises(DownloadWaitTimeout) as caught:
            budgets.reserve("repo-a", 1000)
        self.assertIsInstance(caught.exception, DownloadWaitEnded)
        self.assertNotIsInstance(caught.exception, ControllerUnreachable)
        self.assertIn(WAIT_REASON, str(caught.exception))
        self.assertIn("more than 900 s", str(caught.exception))
        self.assertEqual(
            (budgets.limit, 0), budgets.state("repo-a")[:2], "the waiter left the queue"
        )
        for holder in holders:
            holder.release()
        self.assertEqual((0, 0, 0), budgets.state("repo-a"))

    def test_an_explicit_deadline_is_honoured_and_a_reservation_that_fits_never_looks_at_it(
        self,
    ) -> None:
        clock = StepClock(step=1.0)
        budgets = PairBudgets(clock=clock)
        with budgets.reserve(
            "p", 10, deadline=0.0
        ):  # (a deadline in the past: it fits at once, so no timeout)
            full = budgets.reserve("p", budgets.limit - 10)
            with self.assertRaises(DownloadWaitTimeout):
                budgets.reserve("p", 10, deadline=clock.now)
            full.release()

    def test_two_jobs_packet_keys_do_not_queue_behind_each_other(self) -> None:
        budgets = PairBudgets(clock=StepClock(step=RESERVE_WAIT_SECONDS))
        first = budgets.reserve(("job-packet", "job-1"), budgets.limit)
        second = budgets.reserve(
            ("job-packet", "job-2"), budgets.limit
        )  # (would time out at once if it waited)
        self.assertEqual(budgets.limit, budgets.state(("job-packet", "job-1"))[0])
        self.assertEqual(budgets.limit, budgets.state(("job-packet", "job-2"))[0])
        first.release()
        second.release()


class StdioS3Tests(unittest.TestCase):
    def start(
        self,
        client: stdio.StdioClient,
        directory: Path,
        name: str,
        pair: Any,
        payload: bytes,
        outcomes: dict[str, Any],
    ) -> threading.Thread:
        def work() -> None:
            try:
                client.download(
                    "/input",
                    directory / name,
                    expected_sha256=sha(payload),
                    expected_bytes=len(payload),
                    max_bytes=64 * MIB,
                    pair=pair,
                )
                outcomes[name] = "ok"
            except (ControllerUnreachable, DownloadWaitEnded) as exc:
                outcomes[name] = exc

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        return thread

    def test_four_drip_holders_are_cut_and_release_the_pair_and_an_unrelated_packet_never_waits(
        self,
    ) -> None:
        payload = os.urandom(MIB)
        drip = DripSource(
            payload,
            confirm=stdio.DOWNLOAD_WINDOW_BYTES,
            credit=stdio.DOWNLOAD_WINDOW_BYTES,
        )
        self.addCleanup(drip.close)
        drip_client = drip.client()
        drip_client.clock = StepClock(
            step=10.0
        )  # (each byte "arrives 10 s after the last", under the 30 s silence timeout)
        normal = StdioSource(
            payload[: 20 * KIB],
            confirm=stdio.DOWNLOAD_WINDOW_BYTES,
            credit=stdio.DOWNLOAD_WINDOW_BYTES,
        )
        self.addCleanup(normal.close)
        normal_client = normal.client()
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw:
            holders = [
                self.start(
                    drip_client, Path(raw), f"d{index}", "repo-a", payload, outcomes
                )
                for index in range(4)
            ]
            self.start(
                normal_client,
                Path(raw),
                "other",
                ("job-packet", "job-other"),
                payload[: 20 * KIB],
                outcomes,
            ).join(30)
            self.assertEqual(
                "ok",
                outcomes.get("other"),
                "an unrelated job's packet fetch waited on the drip holders",
            )
            for thread in holders:
                thread.join(60)
            self.assertEqual(
                {f"d{index}" for index in range(4)},
                {name for name in outcomes if name.startswith("d")},
            )
            for index in range(4):
                error = outcomes[f"d{index}"]
                self.assertIsInstance(error, ControllerUnreachable)
                self.assertIn("slower than 1024 bytes/s", str(error))
                self.assertFalse(
                    (Path(raw) / f"d{index}").exists(), "nothing partial is left behind"
                )
        self.assertEqual(
            (0, 0), PAIRS.state("repo-a")[:2], "the drip holders released the pair"
        )

    def test_a_slow_but_steady_download_above_the_floor_completes(self) -> None:
        payload = os.urandom(MIB)
        source = StdioSource(
            payload,
            confirm=stdio.DOWNLOAD_WINDOW_BYTES,
            credit=stdio.DOWNLOAD_WINDOW_BYTES,
        )
        self.addCleanup(source.close)
        client = source.client()
        client.clock = StepClock(
            step=15.0
        )  # (one 60 000-byte chunk per "15 s": 4000 bytes/s, above the 1 KiB/s floor; 18 chunks = 270 s < the 300 s total deadline)
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw:
            self.start(client, Path(raw), "slow", "repo-s", payload, outcomes).join(60)
            self.assertEqual("ok", outcomes.get("slow"), outcomes)
            self.assertEqual(sha(payload), sha((Path(raw) / "slow").read_bytes()))

    def test_a_small_input_reserves_only_its_size_plus_one_frame(self) -> None:
        packet = os.urandom(3000)
        source = StdioSource(
            packet,
            confirm=stdio.DOWNLOAD_WINDOW_BYTES,
            credit=stdio.DOWNLOAD_WINDOW_BYTES,
        )
        self.addCleanup(source.close)
        client = source.client()
        amounts: list[int] = []
        real = PAIRS.reserve

        def spy(pair: Any, amount: int, **kwargs: Any) -> Any:
            amounts.append(amount)
            return real(pair, amount, **kwargs)

        PAIRS.reserve = spy  # type: ignore[method-assign]
        self.addCleanup(lambda: setattr(PAIRS, "reserve", real))
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw:
            self.start(
                client, Path(raw), "packet", ("job-packet", "j"), packet, outcomes
            ).join(30)
        self.assertEqual("ok", outcomes.get("packet"), outcomes)
        self.assertEqual([len(packet) + stdio.MAX_FRAME_BYTES], amounts)


class ExecutorS3Tests(CacheWorld):
    def setUp(self) -> None:
        super().setUp()
        self.recording = RecordingClient()
        self.client = self.recording  # type: ignore[assignment]
        self.source = self.project()
        self.made = 0

    def make_job(self) -> Any:
        self.made += 1
        base = self.source.commit()
        job = self.job(
            self.source.bundle(base, self.base / f"x{self.made}.bundle"),
            base,
            repository_id="repo-7",
            client=self.recording,
        )
        (job.directory / "inputs").mkdir(parents=True, exist_ok=True)
        return job

    def test_two_jobs_packet_fetches_use_their_own_keys_and_the_repository_after(
        self,
    ) -> None:
        one, two = self.make_job(), self.make_job()
        one.download_inputs(self.recording)
        two.download_inputs(self.recording)
        self.assertEqual(
            [
                ("packet", ("job-packet", one.job_id)),
                ("bundle", "repo-7"),
                ("packet", ("job-packet", two.job_id)),
                ("bundle", "repo-7"),
            ],
            self.recording.pairs,
        )
        self.assertNotEqual(one.job_id, two.job_id)

    def test_a_wait_past_its_deadline_aborts_the_job_so_the_controller_hands_it_out_again(
        self,
    ) -> None:
        job = self.make_job()

        class TimingOut(RecordingClient):
            def download(self, *_args: Any, **_kwargs: Any) -> None:
                raise DownloadWaitTimeout(RESERVE_WAIT_SECONDS)

        with self.assertRaises(JobAborted) as caught:
            job.download_inputs(TimingOut())
        message = str(caught.exception)
        self.assertIn("the controller hands the job out again", message)
        self.assertIn(WAIT_REASON, message)
        self.assertNotIn("unreachable", message.lower())
        self.assertEqual(0, job.transfers)


if __name__ == "__main__":
    unittest.main()
