"""PX-11 X2 (ECO-D-139, finding PX11-R3 S2): a single-job pod answered the controller's retryable 503 ``busy`` for an input retries with a capped exponential backoff for a bounded
total, then ends as a failed step (``/stopped`` kind ``failed``); an ordinary worker keeps today's uncharged re-offer; every other fetch error is unchanged.

TLS: a real TLS 1.3 scratch server on a scratch port (never 8765 or 8000) scripted per request, the real ``ControllerClient`` and the real ``JobExecution``; the backoff's clock, jitter
and wait are the executor's seams, replaced so the tests run fast.  The real-controller-route halves (same-input busy and the reader ceiling over a real SSH session, recovery once the
readers drain) are in ``test_px11_x2_joint_busy``.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

from forgecommand.worker import executor
from forgecommand.worker.client import ControllerClient, ControllerUnreachable, InputBusy
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobExecution
from forgecommand.worker.runner import WorkerRunner
from tests import test_px11_worker_access_removed as removed
from tests.test_px11_worker_access_removed import DIGEST, PAYLOAD, RecordingClient, Scripted

BUSY_SAME = {"schema_version": "1.0", "error": {"code": "busy", "message": "x", "reason": "same_input"}}
BUSY_CEILING = {"schema_version": "1.0", "error": {"code": "busy", "message": "x", "reason": "reader_ceiling"}}
BUSY_OLD = {"schema_version": "1.0", "error": {"code": "busy", "message": "x"}}      # (a controller from before X2: no reason)
OTHER_503 = {"schema_version": "1.0", "error": {"code": "unavailable", "message": "x"}}


def setUpModule() -> None:
    removed.setUpModule()


def tearDownModule() -> None:
    removed.tearDownModule()


class Sequence(Scripted):
    """Answers the GETs in order from ``answers`` (``(status, body)``, or ``"ok"`` for the full payload); the last answer repeats."""

    def __init__(self, answers: list) -> None:
        self.answers, self.served = list(answers), 0
        super().__init__()

    def _serve(self, connection) -> None:      # type: ignore[no-untyped-def]
        answer = self.answers[min(self.served, len(self.answers) - 1)]
        self.served += 1
        if answer == "ok":
            self.status, self.body = 200, PAYLOAD
        else:
            self.status, self.body = answer
        super()._serve(connection)


class Clock:
    """The backoff's seams: a clock that moves only by the waits, a fixed jitter, and a wait that records and can end early."""

    def __init__(self, jitter: float = 1.0, ended_after: int | None = None, on_wait=None) -> None:      # type: ignore[no-untyped-def]
        self.now, self.jitter_value, self.waits, self.ended_after, self.on_wait = 1000.0, jitter, [], ended_after, on_wait

    def install(self, job: JobExecution) -> None:
        job.busy_clock = lambda: self.now      # type: ignore[method-assign]
        job.busy_jitter = lambda: self.jitter_value      # type: ignore[method-assign]
        job.busy_wait = self.wait      # type: ignore[method-assign]

    def wait(self, seconds: float, ended) -> bool:      # type: ignore[no-untyped-def]
        self.waits.append(seconds)
        if self.on_wait is not None:
            self.on_wait(len(self.waits))
        if self.ended_after is not None and len(self.waits) >= self.ended_after:
            return True
        self.now += seconds
        return bool(ended())


class PodBusyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)

    def serve(self, answers: list) -> Sequence:
        source = Sequence(answers)
        self.addCleanup(source.close)
        return source

    def client(self, source: Scripted) -> RecordingClient:
        return RecordingClient("127.0.0.1", source.port, authority_path=Path(removed.bound.CERT_DIR.name) / "cert.pem", server_name="127.0.0.1", timeout=10.0)      # type: ignore[union-attr]

    def job(self, source: Scripted, *, single_job: bool = True, clock: Clock | None = None, accept_seconds: int | None = None) -> tuple[JobExecution, RecordingClient]:
        root = self.directory / "worker"
        root.mkdir()
        config = WorkerConfig(root=root, controller="127.0.0.1:1", machine_id="machine-1")
        config.jobs_dir.mkdir()
        runner = WorkerRunner(config)
        self.addCleanup(runner.stopping.set)
        client = self.client(source)
        runner.client = lambda: client      # type: ignore[method-assign]
        runner.single_job = single_job
        grant: dict[str, Any] = {"job_id": "job-1", "kind": "STEP", "dispatch_id": "d", "runner_id": "r", "attempt_id": None, "lease_id": None, "packet_sha256": DIGEST, "base_sha": "b" * 40,
                                 "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "e", "inputs": [{"name": "packet", "sha256": DIGEST, "bytes": len(PAYLOAD)}]}
        if accept_seconds is not None:
            grant["accept_seconds"] = accept_seconds
        job = JobExecution(runner, grant)
        (clock or Clock()).install(job)
        return job, client

    def fetch_only(self, job: JobExecution, client: Any) -> BaseException | None:
        (job.directory / "inputs").mkdir(parents=True, exist_ok=True)
        try:
            job.download_inputs(client)
        except BaseException as exc:  # noqa: BLE001 - asserted by the caller
            return exc
        return None

    def note(self, job: JobExecution) -> str:
        with job.ledger.transaction() as connection:
            return connection.execute("SELECT note FROM jobs WHERE job_id=?", ("job-1",)).fetchone()[0]

    # ---- the client says which busy it was
    def test_x2_the_client_reads_the_busy_reason_and_keeps_todays_words(self) -> None:
        for label, body, reason in (("same input", BUSY_SAME, "same_input"), ("ceiling", BUSY_CEILING, "reader_ceiling"), ("pre-X2 controller", BUSY_OLD, None)):
            with self.subTest(label):
                source = self.serve([(503, body)])
                with self.assertRaises(InputBusy) as caught:
                    self.client(source).download("/input", self.directory / "input", expected_sha256=DIGEST, expected_bytes=len(PAYLOAD), max_bytes=len(PAYLOAD) + 1)
                self.assertIsInstance(caught.exception, ControllerUnreachable)
                self.assertEqual(reason, caught.exception.reason)
                self.assertEqual("The controller refused to hand over an input (status 503).", str(caught.exception))
                self.assertFalse((self.directory / "input").exists())
        for label, status, body in (("503 other code", 503, OTHER_503), ("503 not json", 503, b"nope"), ("500 busy", 500, BUSY_SAME)):
            with self.subTest(label):
                source = self.serve([(status, body)])
                with self.assertRaises(ControllerUnreachable) as caught:
                    ControllerClient("127.0.0.1", source.port, authority_path=Path(removed.bound.CERT_DIR.name) / "cert.pem", server_name="127.0.0.1",      # type: ignore[union-attr]
                                     timeout=10.0).download("/input", self.directory / "input", expected_sha256=DIGEST, expected_bytes=len(PAYLOAD), max_bytes=len(PAYLOAD) + 1)
                self.assertNotIsInstance(caught.exception, InputBusy)

    # ---- the pod
    def test_x2_constants_are_bounded(self) -> None:
        self.assertLessEqual(executor.POD_BUSY_RETRY_SECONDS, 600.0, "at most 10 minutes")
        self.assertEqual((1.0, 30.0, 300.0), (executor.POD_BUSY_FIRST_WAIT_SECONDS, executor.POD_BUSY_MAX_WAIT_SECONDS, executor.POD_BUSY_RETRY_SECONDS))
        for _ in range(200):
            self.assertTrue(0.5 <= JobExecution.busy_jitter() < 1.0)

    def test_x2_pod_same_input_busy_then_success(self) -> None:
        source = self.serve([(503, BUSY_SAME), (503, BUSY_SAME), "ok"])
        clock = Clock(jitter=0.75)
        job, client = self.job(source, clock=clock)
        self.assertIsNone(self.fetch_only(job, client))
        self.assertEqual(PAYLOAD, (job.directory / "inputs" / "packet").read_bytes())
        self.assertEqual([0.75, 1.5], clock.waits, "capped exponential: 1 s then 2 s, each times the jitter")
        self.assertEqual(3, source.served)
        self.assertEqual([], client.posts, "nothing told to the controller")

    def test_x2_pod_backoff_is_capped_and_the_bound_ends_the_job_as_failed(self) -> None:
        source = self.serve([(503, BUSY_CEILING)])
        clock = Clock(jitter=1.0)
        job, client = self.job(source, clock=clock)
        job.start()
        self.assertTrue(job.finished.wait(30))
        self.assertEqual([1.0, 2.0, 4.0, 8.0, 16.0] + [30.0] * 8, clock.waits, "doubling to the 30 s cap, until the next wait would pass 300 s")
        self.assertLessEqual(sum(clock.waits), executor.POD_BUSY_RETRY_SECONDS)
        self.assertGreater(sum(clock.waits) + 30.0, executor.POD_BUSY_RETRY_SECONDS)
        self.assertEqual(len(clock.waits) + 1, source.served)
        self.assertEqual("RELEASED", job.state)
        self.assertTrue(job.failed_before_running)
        note = self.note(job)
        self.assertIn("stayed busy for the input packet (reader_ceiling)", note)
        self.assertEqual([("/worker/v1/jobs/job-1/stopped", {"proof": note, "kind": "failed"})], client.posts, "the pod ends as a failed step")
        self.assertFalse((job.directory / "inputs" / "packet").exists())

    def test_x2_pod_backoff_never_passes_the_accept_window(self) -> None:
        source = self.serve([(503, BUSY_SAME)])
        clock = Clock(jitter=1.0)
        job, client = self.job(source, clock=clock, accept_seconds=20)
        job._start_accept_window()
        job._accept_deadline = clock.now + 20      # (the window on the test's clock)
        outcome = self.fetch_only(job, client)
        self.assertIsInstance(outcome, executor.JobAborted)
        self.assertEqual([1.0, 2.0, 4.0, 8.0], clock.waits, "15 s of waits; the next (16 s) would pass the 20 s window")

    def test_x2_a_stop_or_a_shutdown_ends_the_wait(self) -> None:
        source = self.serve([(503, BUSY_SAME)])
        clock = Clock(on_wait=lambda count: count == 2 and job.stop_requested.set())
        job, client = self.job(source, clock=clock)
        outcome = self.fetch_only(job, client)
        self.assertIsInstance(outcome, executor.JobAborted)
        self.assertIn("stopped while an input waited", str(outcome))
        self.assertEqual(2, len(clock.waits))
        source2 = self.serve([(503, BUSY_SAME)])
        os.rename(self.directory / "worker", self.directory / "worker-1")
        clock2 = Clock(on_wait=lambda count: job2.runner.stopping.set())
        job2, client2 = self.job(source2, clock=clock2)
        self.assertIsInstance(self.fetch_only(job2, client2), executor.WorkerStopping)
        self.assertEqual(1, len(clock2.waits))

    def test_x2_the_production_wait_ends_on_a_stop(self) -> None:
        self.assertFalse(JobExecution.busy_wait(0.05, lambda: False))
        self.assertTrue(JobExecution.busy_wait(30.0, lambda: True))

    def test_x2_pod_non_busy_errors_are_unchanged(self) -> None:
        for label, answer in (("500", (500, BUSY_SAME)), ("503 not busy", (503, OTHER_503)), ("cut", None)):
            with self.subTest(label):
                if (self.directory / "worker").exists():
                    os.rename(self.directory / "worker", self.directory / f"worker-{label}")
                source = removed.Scripted(cut_after=1000) if answer is None else self.serve([answer, "ok"])
                self.addCleanup(source.close)
                clock = Clock()
                job, client = self.job(source, clock=clock)
                outcome = self.fetch_only(job, client)
                self.assertIsInstance(outcome, executor.JobAborted)
                self.assertIn("an input could not be fetched", str(outcome))
                self.assertIn("the controller hands the job out again", str(outcome))
                self.assertEqual([], clock.waits, "no backoff for anything but busy")

    # ---- the ordinary worker
    def test_x2_an_ordinary_worker_keeps_the_uncharged_re_offer_at_once(self) -> None:
        source = self.serve([(503, BUSY_SAME), "ok"])
        clock = Clock()
        job, client = self.job(source, single_job=False, clock=clock)
        job.start()
        self.assertTrue(job.finished.wait(30))
        self.assertEqual("RELEASED", job.state)
        note = self.note(job)
        self.assertIn("status 503", note)
        self.assertIn("the controller hands the job out again", note)
        self.assertEqual([], clock.waits, "no backoff")
        self.assertEqual(1, source.served)
        self.assertEqual([], client.posts, "nothing sent: the controller hands the job out again")
        self.assertFalse(getattr(job, "failed_before_running", False))


if __name__ == "__main__":
    unittest.main()
