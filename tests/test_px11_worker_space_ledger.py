"""FC-PX-11 S2 (ECO-D-121, worker side): the worker-wide free-space reservation ledger.

A job reserves its granted input bytes plus a workspace estimate against free - floor - already reserved before it downloads, and again once the packet names the repository; concurrent
accepts serialise under one lock, so together they never take the free space below the floor.  A job that does not fit is stopped with ``cause: insufficient_space`` (the controller releases
it uncharged).  Reservations come back after the clean-up and after a crash.  ``statvfs`` is injected: no test fills a disk.  No network: the stub client of the cache tests.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand.worker.executor import JobAborted, JobExecution, validate_grant
from forgecommand.worker.project_cache import CacheMiss, ProjectCache
from forgecommand.worker.space_ledger import DEFAULT_WORKSPACE_ESTIMATE_BYTES, SpaceLedger, on_disk_bytes
from tests.test_px11_worker_cache import CacheWorld, FakeClient, Simulated

GIB = 1 << 30
MIB = 1 << 20
TOTAL = 10 * GIB      # (the floor is then max(2 GiB, 10 %) = 2 GiB)
FLOOR = 2 * GIB
CONTROLLER_TREE = os.environ.get("FC_PX11_CONTROLLER_TREE", "")
REQUIRE_JOINT = os.environ.get("FC_PX11_REQUIRE_JOINT") == "1"


def disk(free: int, total: int = TOTAL) -> Any:
    return lambda _path: SimpleNamespace(f_bavail=free, f_frsize=1, f_blocks=total)


class RecordingClient(FakeClient):
    """The cache tests' stub controller, keeping each stop notice's body (thread-safe: concurrent jobs share it)."""

    def __init__(self) -> None:
        super().__init__()
        self.stopped: list[dict[str, Any]] = []
        self.lock = threading.Lock()

    def post_json(self, path: str, body: dict, *, timeout: float | None = None) -> SimpleNamespace:
        if path.rsplit("/", 1)[1] == "stopped":
            with self.lock:
                self.stopped.append(dict(body))
        return super().post_json(path, body, timeout=timeout)


class LedgerUnitTests(unittest.TestCase):
    def test_absent_estimate_is_two_gib_and_the_grant_default_is_used_when_sent(self) -> None:
        with self.subTest("absent"):
            ledger = SpaceLedger(Path(self.id()), statvfs=disk(0))
            self.assertEqual(2 * GIB, DEFAULT_WORKSPACE_ESTIMATE_BYTES)
            self.assertEqual(2 * GIB, ledger.estimate({}, None))
            self.assertEqual(2 * GIB, ledger.estimate({"workspace_estimate_default_bytes": True}, "repo-1"), "a boolean is not a number of bytes")
        self.assertEqual(3 * GIB, ledger.estimate({"workspace_estimate_default_bytes": 3 * GIB}, "repo-1"))

    def test_known_repository_size_gives_twice_it(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            ledger = SpaceLedger(Path(root), statvfs=disk(0))
            ledger.note_size("repo-1", 5000)
            self.assertEqual(10000, ledger.estimate({"workspace_estimate_default_bytes": GIB}, "repo-1"))
            self.assertEqual(GIB, ledger.estimate({"workspace_estimate_default_bytes": GIB}, "repo-2"), "another repository has no measured size")
            ledger.note_size("repo-1", 7000)      # (the last measure wins)
            self.assertEqual(14000, SpaceLedger(Path(root)).estimate({}, "repo-1"), "the measured size survives a restart")

    def test_n_concurrent_reservations_near_the_floor_never_admit_more_than_free_minus_floor(self) -> None:
        room = 3 * GIB + 512 * MIB
        ledger = SpaceLedger(Path(self.id()), statvfs=disk(FLOOR + room))
        barrier, outcomes, lock = threading.Barrier(12), {}, threading.Lock()

        def take(index: int) -> None:
            barrier.wait()
            refusal = ledger.reserve(f"job-{index}", GIB, Path("/"))
            with lock:
                outcomes[index] = refusal
        threads = [threading.Thread(target=take, args=(index,)) for index in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        admitted = [index for index, refusal in outcomes.items() if refusal is None]
        self.assertEqual(3, len(admitted))
        self.assertLessEqual(ledger.reserved(), room)
        for index, refusal in outcomes.items():
            if refusal is not None:
                self.assertIn(f"needed {GIB} bytes vs free-floor-reserved {room - 3 * GIB}", refusal)
        ledger.release(f"job-{admitted[0]}")
        self.assertIsNone(ledger.reserve("job-late", GIB, Path("/")), "a released reservation is room again")

    def test_a_reservation_never_takes_free_space_below_the_floor(self) -> None:
        ledger = SpaceLedger(Path(self.id()), statvfs=disk(FLOOR + 100))
        self.assertIsNotNone(ledger.reserve("job-1", 101, Path("/")))
        self.assertIsNone(ledger.reserve("job-1", 100, Path("/")))
        self.assertIsNone(ledger.reserve("job-1", 50, Path("/")), "a job's own reservation is replaced, not added to")
        self.assertEqual(50, ledger.reserved())
        self.assertIn("free-floor-reserved 0", SpaceLedger(Path(self.id()), statvfs=disk(FLOOR - 5)).reserve("job-2", 1, Path("/")) or "")


class SpaceWorld(CacheWorld):
    def setUp(self) -> None:
        super().setUp()
        self.client = RecordingClient()
        self.runner.client = lambda: self.client      # type: ignore[method-assign]
        self.source = self.project()
        self.sha = self.source.commit()
        self.bundle = self.source.bundle(self.sha, self.base / "cold.bundle")

    def space(self, free: int) -> SpaceLedger:
        self.runner.space = SpaceLedger(self.root, statvfs=disk(free))
        return self.runner.space

    def step(self, estimate: int | None = GIB, repository_id: str = "repo-1") -> JobExecution:
        job = self.job(self.bundle, self.sha, repository_id=repository_id)
        if estimate is not None:
            job.grant["workspace_estimate_default_bytes"] = estimate
        return job

    def inputs(self, job: JobExecution) -> int:
        return sum(int(item["bytes"]) for item in job.grant["inputs"])


class ExecutorSpaceTests(SpaceWorld):
    def test_concurrent_accepts_near_the_floor_admit_at_most_free_minus_floor_and_the_rest_say_insufficient_space(self) -> None:
        room = 3 * GIB + 256 * MIB
        ledger = self.space(FLOOR + room)
        jobs = [self.step() for _ in range(8)]
        barrier, admitted, finish, held = threading.Barrier(len(jobs)), threading.Semaphore(0), threading.Event(), []

        def hold(job: JobExecution) -> None:
            held.append(ledger.reserved())
            admitted.release()
            finish.wait(60)      # (an admitted job keeps its reservation while the others try)
            raise JobAborted("the test ends the job")

        def take(job: JobExecution) -> None:
            barrier.wait()
            job.guarded()
        with patch.object(JobExecution, "_prepare_and_start", autospec=True, side_effect=hold):
            threads = [threading.Thread(target=take, args=(job,)) for job in jobs]
            for thread in threads:
                thread.start()
            for _ in range(3):
                self.assertTrue(admitted.acquire(timeout=30), "three jobs are admitted")
            self.assertEqual(3 * GIB, ledger.reserved(), "after the downloads each admitted job holds its estimate only (its inputs are on disk)")
            self.assertLessEqual(ledger.reserved(), room)
            # Release the admitted jobs only after all five refusals are recorded; otherwise a thread
            # that has not yet reached the ledger can be admitted once the reservations come back.
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and sum(1 for body in list(self.client.stopped) if body.get("cause") == "insufficient_space") < 5:
                time.sleep(0.01)
            refusals = [body for body in list(self.client.stopped) if body.get("cause") == "insufficient_space"]
            if len(refusals) < 5:
                finish.set()
                self.fail(f"expected 5 insufficient_space stop notices before releasing the admitted jobs, saw {len(refusals)}: {self.client.stopped}")
            finish.set()
            for thread in threads:
                thread.join(60)
        self.assertTrue(all(value <= room for value in held))
        refused_bodies = [body for body in self.client.stopped if body.get("cause") == "insufficient_space"]
        self.assertEqual(5, len(refused_bodies), self.client.stopped)
        self.assertEqual(5, len(self.client.stopped), "only the refused jobs sent a stop notice")
        for body in refused_bodies:
            self.assertEqual("failed", body["kind"])
            self.assertIn("needed ", body["proof"])
            self.assertIn(" vs free-floor-reserved ", body["proof"])
        self.assertEqual(3, self.client.posts.count("accept"), "a refused job never accepts")
        self.assertEqual(0, ledger.reserved(), "every reservation came back")

    def test_an_older_controller_is_told_a_plain_failure(self) -> None:
        self.space(FLOOR + MIB)
        job = self.step(estimate=None)
        job.guarded()
        body = self.client.stopped[-1]
        self.assertEqual("failed", body["kind"])
        self.assertNotIn("cause", body, "a controller that sent no estimate member does not know the cause")
        self.assertIn(f"needed {self.inputs(job) + DEFAULT_WORKSPACE_ESTIMATE_BYTES} bytes", body["proof"], "absent estimate: 2 GiB")

    def test_reservation_returns_after_cleanup(self) -> None:
        ledger = self.space(FLOOR + 4 * GIB)
        job = self.step()
        self.drive(job)
        self.assertEqual(GIB, ledger.reserved())
        job.cleanup_files()
        self.assertEqual(0, ledger.reserved())

    def test_reservation_returns_after_a_crashed_job(self) -> None:
        ledger = self.space(FLOOR + 4 * GIB)
        job = self.step()
        with patch.object(JobExecution, "_prepare_and_start", side_effect=Simulated("crash")), self.assertRaises(Simulated):
            job.guarded()
        self.assertEqual(0, ledger.reserved())
        failing = self.step()
        with patch.object(JobExecution, "_prepare_and_start", side_effect=RuntimeError("boom")):
            failing.guarded()
        self.assertEqual(0, ledger.reserved(), "a job that failed after its reservation gives it back")

    def test_first_reservation_counts_granted_inputs_plus_the_estimate(self) -> None:
        ledger = self.space(FLOOR + 4 * GIB)
        job = self.step(estimate=None)
        seen: list[int] = []
        original = ledger.reserve

        def spy(job_id: str, needed: int, directory: Path) -> str | None:
            seen.append(needed)
            return original(job_id, needed, directory)
        ledger.reserve = spy      # type: ignore[method-assign]
        job.fetch()
        self.assertEqual([self.inputs(job) + 2 * GIB, 2 * GIB], seen)

    def test_known_repository_size_reserves_twice_it_and_the_measure_records_it(self) -> None:
        ledger = self.space(FLOOR + 4 * GIB)
        first = self.step()
        self.drive(first)
        first.workcopy.work.mkdir(exist_ok=True)
        fields = first.workspace_evidence(self.cache, "workspace_exclusive_bytes_materialized", logical=True)
        measured = fields["workspace_logical_bytes"]
        self.assertIsInstance(measured, int)
        self.assertEqual(measured, ledger.known_size("repo-1"))
        first.cleanup_files()
        second = self.step()
        second.fetch()
        self.assertEqual(2 * measured, ledger.reserved())

    def test_a_single_job_pod_does_not_reserve(self) -> None:
        ledger = self.space(0)
        self.runner.single_job = True
        try:
            self.step().fetch()
        finally:
            self.runner.single_job = False
        self.assertEqual(0, ledger.reserved())

    def test_the_estimate_member_passes_grant_validation(self) -> None:
        grant = self.step().grant
        self.assertIs(grant, validate_grant(grant))


class S2FixTests(SpaceWorld):
    """S2-FIX: the full-input download after a cache miss is reserved before it starts; jobs resumed after a restart are re-reserved before the worker takes new work."""

    def test_the_full_bundle_after_a_cache_miss_is_reserved_before_it_is_downloaded(self) -> None:
        ledger = self.space(FLOOR + GIB + 64 * MIB)      # (inputs + the 1 GiB estimate fit; the estimate + a 512 MiB full bundle does not)
        job = self.step()
        seen: list[int] = []
        original, downloads = ledger.reserve, []

        def spy(job_id: str, needed: int, directory: Path) -> str | None:
            seen.append(needed)
            return original(job_id, needed, directory)
        ledger.reserve = spy      # type: ignore[method-assign]
        download = self.client.download

        def counting(path: str, target: Path, **kwargs: Any) -> None:
            downloads.append(path.rsplit("/", 1)[1])
            download(path, target, **kwargs)
        self.client.download = counting      # type: ignore[method-assign]

        def grant_two(execution: JobExecution, _state: dict[str, Any]) -> None:
            inputs = [dict(item, bytes=512 * MIB) if item["name"] == "bundle" else item for item in execution.grant["inputs"]]
            execution.grant = {**execution.grant, "input_generation": 2, "inputs": inputs}
            execution.input_generation = 2
        first = self.inputs(job) + GIB
        with patch.object(JobExecution, "cache_context", return_value=self.context()), patch.object(ProjectCache, "begin", side_effect=CacheMiss("miss", reason="missing")), \
                patch.object(JobExecution, "_finish_rebase", autospec=True, side_effect=grant_two):
            job.guarded()
        self.assertEqual([first, GIB, 512 * MIB + GIB], seen, "the full bundle's bytes + the estimate were asked for before its download")
        self.assertEqual(["packet", "bundle"], downloads, "the full bundle was never downloaded")
        self.assertEqual(0, self.client.posts.count("accept"))
        body = self.client.stopped[-1]
        self.assertEqual(("failed", "insufficient_space"), (body["kind"], body.get("cause")))
        self.assertIn(f"needed {512 * MIB + GIB} bytes", body["proof"])
        self.assertEqual(0, ledger.reserved())

    def test_a_resumed_job_is_re_reserved_before_new_work_and_one_that_no_longer_fits_fails(self) -> None:
        job = self.step()
        self.space(FLOOR + 4 * GIB)
        self.drive(job)
        (job.directory / "run-packet.json").write_bytes((job.directory / "inputs" / "packet").read_bytes())
        with self.runner.ledger.transaction() as connection:
            connection.execute("UPDATE jobs SET state='RUNNING' WHERE job_id=?", (job.job_id,))
        for free, fits in ((FLOOR + 4 * GIB, True), (FLOOR + 100 * MIB, False)):
            with self.subTest(fits=fits):
                ledger = self.space(free)
                self.runner.jobs.clear()
                with patch.object(JobExecution, "start", autospec=True):      # (resume_jobs returns before the poll loop starts: what it holds then is what the poll sees)
                    self.runner.resume_jobs()
                resumed = self.runner.jobs[job.job_id]
                needed = max(on_disk_bytes(job.directory), GIB)
                self.assertEqual(needed, ledger.reserved(), "the resumed job holds its on-disk size or estimate before any new work")
                self.assertEqual(fits, resumed.space_refusal is None)
                if not fits:
                    self.assertIsNotNone(ledger.reserve("new-job", 1, self.config.jobs_dir), "nothing new is admitted into a resumed job's bytes")
        resumed.guarded()      # (the job thread: a RUNNING job that no longer fits ends by the mid-job failure path)
        body = self.client.stopped[-1]
        self.assertEqual("failed", body["kind"])
        self.assertNotIn("cause", body, "an accepted job's failure is not the uncharged refusal")
        self.assertIn("no longer fits above the free-space floor", body["proof"])
        self.assertEqual(0, ledger.reserved())


class JointControllerSchemaTests(unittest.TestCase):
    """The stop notice and the grant member against the controller tree's own schema (FC_PX11_CONTROLLER_TREE; Lane B e6195478)."""

    def setUp(self) -> None:
        schema = Path(CONTROLLER_TREE) / "src" / "forgecommand" / "schemas" / "worker-protocol-v1.schema.json"
        if not CONTROLLER_TREE or not schema.is_file():
            if REQUIRE_JOINT:
                self.fail(f"FC_PX11_REQUIRE_JOINT=1 but FC_PX11_CONTROLLER_TREE does not name a controller tree ({CONTROLLER_TREE or 'unset'})")
            self.skipTest("FC_PX11_CONTROLLER_TREE is not set")
        self.defs = json.loads(schema.read_text(encoding="utf-8"))["$defs"]

    def validator(self, name: str) -> Any:
        from jsonschema import Draft202012Validator
        return Draft202012Validator({"$ref": f"#/$defs/{name}", "$defs": self.defs})

    def test_the_refusal_body_and_the_grant_member_validate(self) -> None:
        body = {"proof": "insufficient space: needed 1 bytes vs free-floor-reserved 0 (free 1, floor 2, reserved 0)", "kind": "failed", "cause": "insufficient_space"}
        self.validator("stoppedRequest").validate(body)
        grant = {"job_id": "job-1", "kind": "STEP", "dispatch_id": "dispatch-1", "runner_id": "runner-1", "attempt_id": None, "lease_id": None, "packet_sha256": hashlib.sha256(b"p").hexdigest(),
                 "base_sha": "a" * 40, "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "endpoint-1", "inputs": [{"name": "packet", "sha256": "b" * 64, "bytes": 1}],
                 "workspace_estimate_default_bytes": 2 * GIB}
        self.validator("grant").validate(grant)
        self.assertIs(grant, validate_grant(grant), "the worker takes the controller's grant with the member")


if __name__ == "__main__":
    unittest.main()
