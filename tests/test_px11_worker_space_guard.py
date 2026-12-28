"""FC-PX-11 P2 (ECO-D-133, worker side): the runtime free-space guard.

Admission (the S2 space ledger) is a hard reservation bound; after admission a job's agent can write past its estimate.  The guard reconciles each running job's measured workspace with its
reservation on a fixed cadence, holds the ledger under pressure (every new reservation refused, uncharged) while free space less the projected growth is below the floor, stops the job
with the largest measured overage first, confirms every process of its agent is gone, rechecks, and stops the next only if still needed.  A guard stop builds no partial bundle; the
working copy stays in place until the controller releases it or asks for it once the pressure has cleared.

Free space is a fake ``statvfs``; measurements are a seam (the default, bounded helper is used where the test says so); the process tree is real.  No network: the cache tests' stub client.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand.worker import executor as executor_module
from forgecommand.worker import space_ledger
from forgecommand.worker.executor import InsufficientSpace, JobExecution
from forgecommand.worker.job_group import JobGroups
from forgecommand.worker import space_guard as space_guard_module
from forgecommand.worker.guard_state import STATE_NAME, StateStore, empty_body
from forgecommand.worker.space_guard import (GUARD_INTERVAL_SECONDS, GUARD_KILL_GRACE_SECONDS, GUARD_MEASURE_SECONDS, GUARD_SCAN_BUDGET_JOBS, GUARD_SIGNAL_BOUND_SECONDS,
                                             PRESSURE_RELEASE_SECONDS, RUNTIME_STOP_MARKER, SpaceGuard, assess, kill_process_tree)
from forgecommand.worker.space_ledger import SpaceLedger
from tests.test_px11_worker_cache import CacheWorld, Project
from tests.test_px11_worker_space_ledger import RecordingClient
from tests.px11_r9_schema import with_r9_fields

GIB = 1 << 30
CONTROLLER_SCHEMA = Path(__file__).parent / "fixtures" / "px11" / "worker-protocol-v1.schema.19f84e1e.json"      # (the controller schema that carries cause insufficient_space)
TOTAL = 10 * GIB      # (floor max(2 GiB, 10 %) = 2 GiB)
FLOOR = 2 * GIB


def controller_validate(body: dict[str, Any]) -> None:
    from jsonschema import Draft202012Validator
    Draft202012Validator({"$ref": "#/$defs/stoppedRequest", "$defs": json.loads(CONTROLLER_SCHEMA.read_text(encoding="utf-8"))["$defs"]}).validate(body)


class Disk:
    """A fake ``statvfs`` whose free space a test sets."""

    def __init__(self, free: int) -> None:
        self.free = free

    def __call__(self, _path: str) -> Any:
        return SimpleNamespace(f_bavail=self.free, f_frsize=1, f_blocks=TOTAL)


class FakeJob:
    def __init__(self, job_id: str, root: Path, events: list[tuple[str, str, float]]) -> None:
        self.job_id = job_id
        self.workcopy = SimpleNamespace(work=root / job_id / "work")
        self.workcopy.work.mkdir(parents=True)
        self.events = events
        self.space_stop: str | None = None

    def guardable(self) -> bool:
        return self.space_stop is None

    def stop_for_space(self, proof: str) -> bool:
        self.space_stop = proof
        self.events.append(("stop", self.job_id, time.monotonic()))
        return True


class GuardWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.disk = Disk(5 * GIB)
        self.ledger = SpaceLedger(self.root, statvfs=self.disk)
        self.events: list[tuple[str, str, float]] = []
        self.jobs: list[FakeJob] = []
        self.usage: dict[str, tuple[int | None, bool]] = {}
        self.runner = SimpleNamespace(space=self.ledger, config=SimpleNamespace(jobs_dir=self.root, root=self.root), active_jobs=lambda: list(self.jobs))
        StateStore(self.root / STATE_NAME).create(dict(empty_body(), boot_id=space_guard_module.boot_id()))      # (PX11-R6: the record a worker's first start writes, before any job folder)

    def job(self, job_id: str, reserved: int, used: int | None, complete: bool = True) -> FakeJob:
        job = FakeJob(job_id, self.root, self.events)
        self.ledger.hold(job_id, reserved)
        self.usage[job_id] = (used, complete)
        self.jobs.append(job)
        return job

    def guard(self, **kwargs: Any) -> SpaceGuard:
        def measure(job: Any) -> tuple[int | None, bool]:
            self.events.append(("measure", job.job_id, time.monotonic()))
            return self.usage[job.job_id]
        return SpaceGuard(self.runner, **{"measure": measure, **kwargs})

    def stopped(self) -> list[str]:
        return [job_id for kind, job_id, _at in self.events if kind == "stop"]


class AssessTests(unittest.TestCase):
    def test_overage_and_projection_of_a_complete_measurement(self) -> None:
        self.assertEqual((0, 3), assess(reserved=5, used=2, complete=True))      # (within estimate: no overage, its headroom may still be written)
        self.assertEqual((4, 4), assess(reserved=5, used=9, complete=True))      # (past it: the overage, and as much again projected)

    def test_an_incomplete_measurement_is_high_risk_never_zero(self) -> None:
        rank, _projected = assess(reserved=5, used=2, complete=False)
        self.assertGreaterEqual(rank, 3, "ranked as at least its full remaining headroom over its estimate")
        self.assertGreaterEqual(assess(reserved=5, used=None, complete=False)[0], 5, "nothing measured: the whole reservation counts in the stop order")
        self.assertGreater(assess(reserved=5, used=5, complete=False)[0], 0, "never 0")
        self.assertGreater(assess(reserved=5, used=9, complete=False)[0], 4)

    def test_an_incomplete_measurement_projects_no_invented_growth(self) -> None:
        for used, expected in ((2, 3), (None, 5), (0, 5), (5, 0), (9, 4)):
            projected = assess(reserved=5, used=used, complete=False)[1]
            self.assertEqual(expected, projected, f"used {used}: the partial count is a lower bound; projected is the headroom plus any lower-bound overage")
            if used is not None:
                self.assertEqual(assess(reserved=5, used=used, complete=True)[1], projected, "the same formula as a complete measurement")


class StopOrderTests(GuardWorld):
    def test_two_jobs_past_their_estimates_the_largest_overage_is_stopped_first_and_the_second_is_not_needed(self) -> None:
        self.job("job-small", GIB, GIB + GIB // 4)        # (overage 0.25 GiB)
        self.job("job-large", GIB, 2 * GIB + GIB // 2)    # (overage 1.5 GiB)
        self.disk.free = 3 * GIB + GIB // 2               # (3.5 - 1.75 projected < 2: pressure; after the large one: 3.5 - 0.25 >= 2)
        stopped = self.guard().tick()
        self.assertEqual(["job-large"], stopped)
        self.assertEqual(["job-large"], self.stopped())
        self.assertIsNotNone(self.ledger.pressure(), "free space is still under pressure until a later tick finds it clear")
        proof = self.jobs[1].space_stop or ""
        self.assertTrue(proof.startswith(RUNTIME_STOP_MARKER + "; "), proof)
        self.assertIn("partial work is kept on this machine", proof)
        self.assertLessEqual(len(proof), 380)

    def test_the_second_is_stopped_when_the_recheck_still_needs_it(self) -> None:
        self.job("job-small", GIB, GIB + GIB // 4)
        self.job("job-large", GIB, 2 * GIB + GIB // 2)
        self.disk.free = 2 * GIB + GIB // 10              # (2.1 - 0.25 < 2 after the large one: the small one too)
        rechecks: list[int] = []
        original = self.ledger.free_and_floor
        self.ledger.free_and_floor = lambda directory: (rechecks.append(1), original(directory))[1]      # type: ignore[method-assign]
        self.assertEqual(["job-large", "job-small"], self.guard().tick())
        self.assertGreaterEqual(len(rechecks), 3, "one read for the tick, then a recheck after each confirmed stop")

    def test_a_stop_is_confirmed_before_the_recheck_and_the_next_stop(self) -> None:
        order: list[str] = []
        self.job("job-a", GIB, 3 * GIB)
        self.job("job-b", GIB, 2 * GIB)
        self.disk.free = GIB
        for job in self.jobs:
            job.stop_for_space = (lambda name: lambda proof: (order.append(f"stop-{name}"), time.sleep(0.05), order.append(f"gone-{name}"), True)[-1])(job.job_id)      # type: ignore[method-assign]
        original = self.ledger.free_and_floor
        self.ledger.free_and_floor = lambda directory: (order.append("recheck"), original(directory))[1]      # type: ignore[method-assign]
        self.guard().tick()
        self.assertEqual(["recheck", "recheck", "stop-job-a", "gone-job-a", "recheck", "stop-job-b", "gone-job-b", "recheck"], order,
                         "(P4 S3: the pre-check read before measuring, the decision read after it, then a recheck after each confirmed stop)")

    def test_a_job_within_its_estimate_is_not_stopped_and_no_pressure_when_free_space_holds(self) -> None:
        self.job("job-ok", 2 * GIB, GIB)
        self.disk.free = 4 * GIB      # (4 - 1 projected >= 2)
        self.assertEqual([], self.guard().tick())
        self.assertIsNone(self.ledger.pressure())

    def test_an_incomplete_measurement_is_high_risk_and_is_stopped_before_a_smaller_measured_overage(self) -> None:
        self.job("job-measured", GIB, GIB + GIB // 2)      # (overage 0.5 GiB)
        self.job("job-unmeasured", 2 * GIB, None, complete=False)      # (overage at least its 2 GiB headroom)
        self.disk.free = 3 * GIB
        self.assertEqual("job-unmeasured", self.guard().tick()[0])

    def test_the_reservation_is_reconciled_with_the_measurement(self) -> None:
        self.job("job-a", GIB, 3 * GIB)
        self.disk.free = 9 * GIB
        self.guard().tick()
        self.assertEqual((3 * GIB, True), self.ledger.usage("job-a"))
        self.assertEqual(GIB, self.ledger.held("job-a"), "the reservation itself is not lowered by a measurement")


class PressureTests(GuardWorld):
    def test_a_tight_fit_job_whose_measurement_is_always_incomplete_is_not_a_false_stop(self) -> None:
        reserved, partial = 3 * GIB, GIB      # (a large workspace: every tick's walk hits its entry or time budget)
        self.job("job-large-repo", reserved, partial, complete=False)
        self.disk.free = FLOOR + (reserved - partial)      # (admitted at a tight fit: free - headroom is the floor)
        guard = self.guard()
        for _tick in range(4):
            self.assertEqual([], guard.tick())
            self.assertIsNone(self.ledger.pressure(), "incompleteness alone is never pressure")
        refusal = self.ledger.reserve("job-new", 1, self.root)
        self.assertFalse((refusal or "").startswith("space guard: the jobs folder is under space pressure"), refusal)
        self.assertEqual([], self.stopped())
        self.assertIsNone(self.jobs[0].space_stop)

    def test_real_pressure_stops_the_incomplete_job_first_then_the_measured_overage_and_never_one_within_its_estimate(self) -> None:
        self.job("job-ok", GIB, GIB // 2)                          # (complete, within its estimate: projected 0.5, never stopped)
        self.job("job-over", GIB, GIB + GIB // 2)                  # (complete, overage 0.5 GiB: projected 0.5)
        self.job("job-partial", 2 * GIB, GIB, complete=False)      # (incomplete within its estimate: projected 1 GiB headroom, ranked at least 1 GiB)
        self.disk.free = 2 * GIB + GIB // 5                        # (the free space dropped: 2.2 - 2.0 < 2; - 1 still < 2; - 0.5 still < 2)
        rechecks: list[int] = []
        original = self.ledger.free_and_floor
        self.ledger.free_and_floor = lambda directory: (rechecks.append(1), original(directory))[1]      # type: ignore[method-assign]
        self.assertEqual(["job-partial", "job-over"], self.guard().tick())
        self.assertEqual(4, len(rechecks), "the pre-check and the decision read of the tick (P4 S3), then a recheck after each confirmed stop")
        self.assertIsNone(self.jobs[0].space_stop, "a job measured complete within its estimate is never stopped")
        self.assertIsNotNone(self.ledger.pressure(), "the pressure is real: admissions stay blocked")
        self.assertIn("incomplete", self.jobs[2].space_stop or "")

    def test_real_pressure_stops_only_as_many_as_the_recheck_needs(self) -> None:
        self.job("job-over", GIB, GIB + GIB // 2)
        self.job("job-partial", 2 * GIB, GIB, complete=False)
        self.disk.free = 3 * GIB      # (3 - 1.5 < 2; after the incomplete one: 3 - 0.5 >= 2)
        self.assertEqual(["job-partial"], self.guard().tick())
        self.assertIsNone(self.jobs[0].space_stop)

    def test_admissions_are_refused_under_pressure_and_resume_after_it_clears(self) -> None:
        self.job("job-a", GIB, 4 * GIB)
        self.disk.free = GIB
        guard = self.guard()
        guard.tick()
        self.assertIsNotNone(self.ledger.pressure())
        refusal = self.ledger.reserve("job-new", 1, self.root)
        self.assertIsNotNone(refusal)
        self.assertTrue((refusal or "").startswith("space guard: the jobs folder is under space pressure"), refusal)
        self.assertIsNone(self.ledger.held("job-new"))
        self.disk.free = 8 * GIB      # (the controller released the stopped job's folder: space is back)
        self.jobs.clear()
        guard.tick()
        self.assertIsNone(self.ledger.pressure(), "recovery: the pressure clears")
        self.assertIsNone(self.ledger.reserve("job-new", 1, self.root), "and admissions resume")

    def test_the_monitor_never_calls_the_unbounded_walk(self) -> None:
        self.job("job-a", GIB, None)
        (self.jobs[0].workcopy.work / "file").write_bytes(b"x" * 4096)
        self.disk.free = 9 * GIB
        def refuse(*_args: Any, **_kwargs: Any) -> int:
            raise AssertionError("the guard called the unbounded on_disk_bytes walk")
        with patch.object(space_ledger, "on_disk_bytes", refuse), patch.object(executor_module, "on_disk_bytes", refuse):
            guard = SpaceGuard(self.runner)      # (the default measurement: the bounded, killable helper)
            guard.tick()
        used, complete = self.ledger.usage("job-a") or (None, False)
        self.assertTrue(complete)
        self.assertGreaterEqual(used or 0, 4096)


class BoundTests(GuardWorld):
    def test_the_guarantee_is_the_stop_signal_within_interval_plus_measure(self) -> None:
        """P3 S4 (ECO-D-138): the bound is on the stop SIGNAL (10.5 s), not on the processes being gone; the kill grace only decides DEGRADED."""
        self.assertEqual(GUARD_SIGNAL_BOUND_SECONDS, GUARD_INTERVAL_SECONDS + GUARD_MEASURE_SECONDS)
        self.assertAlmostEqual(10.5, GUARD_SIGNAL_BOUND_SECONDS)
        self.assertEqual(5.0, GUARD_KILL_GRACE_SECONDS)
        self.assertFalse(hasattr(space_guard_module, "GUARD_STOP_BOUND_SECONDS"), "no confirmed-gone bound is claimed any more")

    def test_a_hung_measurement_is_cut_at_the_bound_and_counts_as_incomplete(self) -> None:
        self.job("job-hung", GIB, 0)
        self.disk.free = 2 * GIB + GIB // 2      # (2.5 - 1 GiB headroom < 2: pressure; the hung job is stopped only because it is high risk)
        release = threading.Event()
        self.addCleanup(release.set)
        def hang(_job: Any) -> tuple[int | None, bool]:
            release.wait(30)
            return 0, True
        started = time.monotonic()
        stopped = SpaceGuard(self.runner, measure=hang, measure_seconds=0.3).tick()
        self.assertLess(time.monotonic() - started, 0.3 + 1.0)
        self.assertEqual(["job-hung"], stopped)
        self.assertEqual((None, False), self.ledger.usage("job-hung"))

    def test_measurements_of_several_jobs_run_together_so_the_tick_takes_one_bound_not_one_per_job(self) -> None:
        for index in range(4):
            self.job(f"job-{index}", GIB, 0)
        self.disk.free = 9 * GIB
        def slow(_job: Any) -> tuple[int | None, bool]:
            time.sleep(0.4)
            return 0, True
        started = time.monotonic()
        SpaceGuard(self.runner, measure=slow, measure_seconds=2.0).tick()
        self.assertLess(time.monotonic() - started, 1.2)


WRITER = r"""
import os, sys, time
target = sys.argv[1]
def write_forever():
    while True:
        with open(target, "ab") as handle:
            handle.write(b"x")
        time.sleep(0.01)
in_group = os.fork()
if in_group == 0:
    write_forever()
escaped = os.fork()
if escaped == 0:
    os.setsid()      # (leaves the leader's process group and session: a killpg of the leader does not reach it)
    grandchild = os.fork()
    if grandchild == 0:
        write_forever()
    write_forever()
print(in_group, escaped, flush=True)
time.sleep(60)
"""


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] not in ("Z", "X")
    except OSError:
        return False


class KillTreeTests(unittest.TestCase):
    def test_every_writer_of_the_tree_is_gone_not_just_the_leader_and_within_the_grace(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "written"
            leader = subprocess.Popen([sys.executable, "-c", WRITER, str(target)], stdout=subprocess.PIPE, start_new_session=True, text=True)
            self.addCleanup(lambda: leader.poll() is None and leader.kill())
            line = leader.stdout.readline() if leader.stdout else ""
            in_group, escaped = (int(value) for value in line.split())
            deadline = time.monotonic() + 5
            while (not target.exists() or target.stat().st_size < 20) and time.monotonic() < deadline:
                time.sleep(0.02)
            children = [int(pid) for pid in Path(f"/proc/{escaped}/task/{escaped}/children").read_text().split()]
            self.assertTrue(children, "the escaped writer has its own child")
            started = time.monotonic()
            self.assertTrue(kill_process_tree([leader.pid], grace=GUARD_KILL_GRACE_SECONDS))
            self.assertLess(time.monotonic() - started, GUARD_KILL_GRACE_SECONDS)
            leader.wait(timeout=5)
            for pid in (leader.pid, in_group, escaped, *children):
                self.assertFalse(_alive(pid), f"process {pid} survived")
            size = target.stat().st_size
            time.sleep(0.3)
            self.assertEqual(size, target.stat().st_size, "nothing writes any more")

    def test_nothing_to_kill_is_confirmed(self) -> None:
        self.assertTrue(kill_process_tree([], grace=0.5))
        self.assertTrue(kill_process_tree([2 ** 22 + 12345], grace=0.5))      # (a pid that does not exist)


class ExecutorWorld(CacheWorld):
    def setUp(self) -> None:
        super().setUp()
        self.client = RecordingClient()
        self.uploads: list[str] = []
        self.client.upload = lambda path, _source, *, sha256: (self.uploads.append(path.rsplit("/", 1)[1]), SimpleNamespace(status=200))[1]      # type: ignore[attr-defined]
        self.runner.space = SpaceLedger(self.root, statvfs=Disk(8 * GIB))
        StateStore(Path(self.runner.config.root) / STATE_NAME).create(dict(empty_body(), boot_id=space_guard_module.boot_id()))      # (PX11-R6: a first start's record)
        self.enable_guard()

    def enable_guard(self) -> None:
        """PX-R9 B4 (ECO-D-157): the guard is off by default on a Runner; these tests are about the guard, so it is switched on as a worker with the guard enabled would build it."""
        self.runner.stop_guard_enabled = True
        self.runner.job_groups = JobGroups(self.runner.config.root)
        self.runner.space_guard = SpaceGuard(self.runner)

    def plain_job(self) -> JobExecution:
        source = Project(self.base / "source-guard", "sha1")
        first = source.commit({"a.txt": b"one\n"})
        bundle = source.bundle(first, self.base / "full.bundle")
        job = self.job(bundle, first)
        job.grant["workspace_estimate_default_bytes"] = GIB
        return job


class GuardStopTests(ExecutorWorld):
    def running_job(self) -> JobExecution:
        job = self.plain_job()
        self.drive(job)
        (job.workcopy.work / "agent-output.txt").write_text("partial work\n", encoding="utf-8")
        (job.directory / "result").mkdir(mode=0o700, exist_ok=True)      # (as _prepare_and_start makes it)
        job.packet = {"allowed_write_scope": ["agent-output.txt"]}
        job.note("RUNNING")
        return job

    def test_a_new_job_refused_under_pressure_takes_the_uncharged_insufficient_space_path(self) -> None:
        job = self.plain_job()
        self.runner.space.set_pressure("test")
        with self.assertRaises(InsufficientSpace) as caught:
            job.reserve_space(inputs=True)
        self.assertIn("space guard: the jobs folder is under space pressure", str(caught.exception))

    def test_guard_stop_builds_no_partial_bundle_and_keeps_the_working_copy(self) -> None:
        job = self.running_job()
        self.assertTrue(job.guardable())
        made: list[str] = []
        with patch.object(job.workcopy, "make_partial", lambda **_kw: made.append("partial")), patch.object(job.workcopy, "make_bundle", lambda **_kw: made.append("bundle")):
            self.assertTrue(job.stop_for_space(f"{RUNTIME_STOP_MARKER}; free 1 bytes, floor 2; partial work is kept on this machine"))
            self.assertFalse(job.guardable(), "a stopped job is not measured or stopped again")
            self.assertIsNone(self.runner.space.held(job.job_id), "its reservation goes back: it can no longer grow")
            thread = threading.Thread(target=job.guarded_stop, daemon=True)
            thread.start()
            deadline = time.monotonic() + 10
            while job.state != "STOPPED_UNDELIVERED" and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual([], made, "no partial commit and no bundle while space is critical")
            self.assertEqual([], self.uploads)
            self.assertEqual("STOPPED_UNDELIVERED", job.state)
            self.assertTrue((job.workcopy.work / "agent-output.txt").is_file(), "the partial work stays in place")
            body = self.client.stopped[-1]
            self.assertEqual(("failed", "insufficient_space"), (body["kind"], body.get("cause")))
            self.assertTrue(body["proof"].startswith(RUNTIME_STOP_MARKER + "; "), body)
            self.assertNotIn("partial_sha256", body)
            controller_validate(body)
            self.assertEqual("holding", job.heartbeat_state())
            self.assertTrue(job.needs_heartbeat())
            job.release_requested.set()
            thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertFalse(job.workcopy.work.exists(), "release frees the space")

    def test_recover_waits_for_the_pressure_to_clear_then_hands_the_partial_work_over(self) -> None:
        job = self.running_job()
        job.stop_for_space(f"{RUNTIME_STOP_MARKER}; test")
        self.runner.space.set_pressure("test")
        made: list[str] = []
        original_partial = job.workcopy.make_partial
        with patch.object(job.workcopy, "make_partial", lambda **kw: (made.append("partial"), original_partial(**kw))[1]):
            thread = threading.Thread(target=job.guarded_stop, daemon=True)
            thread.start()
            deadline = time.monotonic() + 10
            while job.state != "STOPPED_UNDELIVERED" and time.monotonic() < deadline:
                time.sleep(0.02)
            job.recover_requested.set()
            time.sleep(1.5)
            self.assertEqual([], made, "recover under pressure waits: no partial bundle into a pressured filesystem")
            self.runner.space.set_pressure(None)
            deadline = time.monotonic() + 10
            while job.state != "RECOVERABLE" and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual(["partial"], made)
            self.assertEqual(["partial"], self.uploads)
            self.assertEqual("RECOVERABLE", job.state)
            self.assertEqual("recovered", self.client.stopped[-1]["kind"])
            self.assertNotIn("cause", self.client.stopped[-1])
            job.release_requested.set()
            thread.join(10)

    def test_an_older_controller_is_told_a_plain_failure(self) -> None:
        job = self.running_job()
        job.grant.pop("workspace_estimate_default_bytes")
        job.stop_for_space(f"{RUNTIME_STOP_MARKER}; test")
        thread = threading.Thread(target=job.guarded_stop, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while not self.client.stopped and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertNotIn("cause", self.client.stopped[-1])
        job.release_requested.set()
        thread.join(10)

    def test_the_agent_process_tree_is_killed_and_confirmed(self) -> None:
        job = self.running_job()
        with tempfile.TemporaryDirectory() as folder:
            leader = subprocess.Popen([sys.executable, "-c", WRITER, str(Path(folder) / "w")], stdout=subprocess.PIPE, start_new_session=True, text=True)
            self.addCleanup(lambda: leader.poll() is None and leader.kill())
            in_group, escaped = (int(value) for value in (leader.stdout.readline() if leader.stdout else "").split())
            job.process = leader      # type: ignore[assignment]
            self.assertTrue(job.stop_for_space(f"{RUNTIME_STOP_MARKER}; test"))
            leader.wait(timeout=5)
            for pid in (leader.pid, in_group, escaped):
                self.assertFalse(_alive(pid), f"process {pid} survived")
        job.stop_requested.set()


# ---- P3 (ECO-D-138): the qualified criterion, DEGRADED, the release of kept folders, the scan budget
FAKE_PID = 4194999      # (above any pid_max: never a real process)


class StubbornJob(FakeJob):
    """A job whose agent tree outlives SIGKILL (a process blocked in uninterruptible I/O): the stop is signalled, never confirmed."""

    def stop_for_space(self, proof: str) -> bool:
        super().stop_for_space(proof)
        self.space_stop_survivors = {FAKE_PID: "777"}
        return False


class KeptJob(FakeJob):
    """A guard-stopped job whose kept folder is released (deleted) by its own thread when the guard says so (here at once)."""

    released = False

    def release_for_space(self, why: str) -> None:
        import shutil
        self.events.append(("release", self.job_id, time.monotonic()))
        self.released_why = why
        shutil.rmtree(self.workcopy.work.parent)
        self.released = True


def blocked_table(alive: dict[int, str]) -> Any:
    """A process table in which the given pids are alive in state D (uninterruptible disk sleep) whatever signal they are sent."""
    return lambda: {pid: (1, 999999999, "D", start) for pid, start in alive.items()}


class CriterionTests(GuardWorld):
    """Test 25 (guard part) under ECO-D-138: what the guard DOES against a hostile writer: admission blocked, overage stopped in bounded steps.  The floor is NOT asserted to hold."""

    def test_25_a_hostile_writer_is_signalled_in_the_first_tick_that_sees_it_and_admission_is_blocked(self) -> None:
        job = self.job("job-hostile", GIB, 3 * GIB)
        self.job("job-quiet", GIB, GIB // 2)
        self.disk.free = GIB      # (already below the floor: the guard does not, and does not claim to, keep the floor)
        stopped = self.guard().tick()
        self.assertEqual(["job-hostile"], stopped, "one stop, the overage, in the tick that saw the pressure")
        self.assertIsNotNone(job.space_stop)
        self.assertTrue((self.ledger.reserve("job-new", 1, self.root) or "").startswith("space guard:"), "admission is blocked")
        self.disk.free = GIB // 4      # (the writer kept writing until it died: the disk went further below the floor; the guard took one more bounded step, nothing to stop)
        self.assertEqual([], self.guard().tick(), "a job within its estimate is not stopped")
        self.assertIsNotNone(self.ledger.reserve("job-new", 1, self.root))

    def test_25_many_writers_are_stopped_one_bounded_step_at_a_time_largest_first(self) -> None:
        for index, over in enumerate((5, 3, 4)):
            self.job(f"job-{index}", GIB, (1 + over) * GIB)
        self.disk.free = GIB
        stopped = self.guard().tick()
        self.assertEqual(["job-0", "job-2", "job-1"], stopped, "largest overage first; each is one step (signal, recheck)")


class DegradedTests(GuardWorld):
    def stubborn(self) -> StubbornJob:
        job = StubbornJob("job-stuck", self.root, self.events)
        self.ledger.hold(job.job_id, GIB)
        self.usage[job.job_id] = (4 * GIB, True)
        self.jobs.append(job)
        return job

    def test_a_tree_that_outlives_sigkill_puts_the_worker_in_degraded_until_it_is_gone(self) -> None:
        self.stubborn()
        self.disk.free = GIB
        guard = self.guard()
        alive = {FAKE_PID: "777"}
        with patch.object(space_guard_module, "_process_table", blocked_table(alive)):
            self.assertEqual(["job-stuck"], guard.tick(), "the stop is signalled")
            self.assertEqual(["job-stuck"], guard.degraded())
            self.assertIn("DEGRADED", self.ledger.degraded() or "")
            self.disk.free = 8 * GIB      # (space is back, but the tree is still there)
            guard.tick()
            self.assertIsNone(self.ledger.pressure())
            refusal = self.ledger.reserve("job-new", 1, self.root)
            self.assertTrue((refusal or "").startswith("space guard: this worker is DEGRADED"), refusal)
            report = guard.report() or {}
            self.assertEqual("degraded", report.get("state"))
            self.assertEqual(["job-stuck"], report.get("degraded_jobs"))
            self.assertIn("outlived SIGKILL", report.get("words", ""))
            alive.clear()      # (the blocked I/O finally returned and the kernel ended the processes)
            guard.tick()
        self.assertEqual([], guard.degraded(), "DEGRADED clears once the tree is gone")
        self.assertIsNone(self.ledger.degraded())
        self.assertIsNone(self.ledger.reserve("job-new", 1, self.root), "admissions resume")
        self.assertIsNone(guard.report())

    def test_a_worker_restart_clears_only_once_the_survivor_is_gone(self) -> None:
        self.stubborn()
        self.disk.free = GIB
        with patch.object(space_guard_module, "_process_table", blocked_table({FAKE_PID: "777"})):
            self.guard().tick()
        self.assertIsNotNone(self.ledger.degraded())
        self.disk.free = 8 * GIB
        fresh = SpaceLedger(self.root, statvfs=self.disk)      # (P4 S1: a restarted worker has a new ledger and guard, and reads the persisted survivors)
        with patch.object(space_guard_module, "_process_table", lambda: {}):      # (the survivor ended while the worker was down)
            guard = SpaceGuard(SimpleNamespace(space=fresh, config=self.runner.config, active_jobs=list))
            self.assertIsNone(fresh.reserve("job-new", 1, self.root), "reconciled: the survivor is gone, admission resumes")
        self.assertEqual([], guard.degraded())

    def test_kill_process_tree_reports_the_survivors_of_a_blocked_tree_within_its_grace(self) -> None:
        survivors: dict[int, str] = {}
        started = time.monotonic()
        with patch.object(space_guard_module, "_process_table", blocked_table({FAKE_PID: "777"})):
            self.assertFalse(kill_process_tree([FAKE_PID], grace=0.3, survivors=survivors))
        self.assertLess(time.monotonic() - started, 0.3 + 1.0, "the grace bounds the wait")
        self.assertEqual({FAKE_PID: "777"}, survivors)


class ReleaseTests(GuardWorld):
    def test_a_stopped_folder_that_alone_holds_the_disk_below_the_floor_is_released_and_admissions_resume(self) -> None:
        job = KeptJob("job-kept", self.root, self.events)
        self.ledger.hold(job.job_id, GIB)
        self.usage[job.job_id] = (4 * GIB, True)
        self.jobs.append(job)
        folder = job.workcopy.work.parent
        self.ledger.statvfs = lambda path: SimpleNamespace(f_bavail=(GIB if folder.exists() else 8 * GIB), f_frsize=1, f_blocks=TOTAL)      # (the kept folder alone holds the disk below the floor)
        now = [1000.0]
        guard = self.guard(clock=lambda: now[0], wall=lambda: 1_800_000_000.0)
        self.assertEqual(["job-kept"], guard.tick())
        self.assertTrue(folder.exists(), "the folder is kept at the stop")
        now[0] += PRESSURE_RELEASE_SECONDS - 1
        guard.tick()
        self.assertTrue(folder.exists(), "kept for the bounded pressure interval")
        self.assertIsNotNone(self.ledger.reserve("job-new", 1, self.root))
        now[0] += 1
        guard.tick()
        self.assertFalse(folder.exists(), "released: worker recovery wins over partial-work preservation")
        self.assertIn("released (deleted)", job.released_why)
        report = guard.report() or {}
        self.assertEqual([{"job_id": "job-kept", "released_at": 1_800_000_000, "why": job.released_why[:300], "by": "space-guard"}], report.get("released"))
        guard.tick()
        self.assertIsNone(self.ledger.pressure(), "the pressure clears")
        self.assertIsNone(self.ledger.reserve("job-new", 1, self.root), "and admissions resume")

    def test_pressure_that_clears_in_time_keeps_the_folder_for_the_controller(self) -> None:
        job = KeptJob("job-kept", self.root, self.events)
        self.ledger.hold(job.job_id, GIB)
        self.usage[job.job_id] = (4 * GIB, True)
        self.jobs.append(job)
        self.disk.free = GIB
        now = [0.0]
        guard = self.guard(clock=lambda: now[0])
        guard.tick()
        self.disk.free = 8 * GIB
        now[0] += 10
        guard.tick()
        now[0] += PRESSURE_RELEASE_SECONDS * 2
        guard.tick()
        self.assertTrue(job.workcopy.work.exists())
        self.assertFalse(job.released)


class ScanBudgetTests(GuardWorld):
    def measured_per_tick(self, guard: SpaceGuard, ticks: int) -> list[set[str]]:
        out: list[set[str]] = []
        for _ in range(ticks):
            mark = len(self.events)
            guard.tick()
            out.append({job_id for kind, job_id, _at in self.events[mark:] if kind == "measure"})
        return out

    def test_at_most_the_budget_is_measured_per_tick_and_every_job_within_n_ticks(self) -> None:
        for index in range(20):
            self.job(f"job-{index:02d}", GIB, 0)
        self.disk.free = 100 * GIB
        rounds = self.measured_per_tick(self.guard(), 6)
        self.assertTrue(all(len(item) <= GUARD_SCAN_BUDGET_JOBS for item in rounds), rounds)
        needed = -(-20 // GUARD_SCAN_BUDGET_JOBS)
        for start in range(len(rounds) - needed + 1):
            self.assertEqual({f"job-{index:02d}" for index in range(20)}, set().union(*rounds[start:start + needed]), "rotation: every job measured within ceil(N / budget) ticks")

    def test_an_unmeasured_job_counts_as_its_reservation_never_zero(self) -> None:
        self.job("job-a", 3 * GIB, 0)
        self.job("job-b", 3 * GIB, 0)
        self.disk.free = 7 * GIB + GIB // 2      # (both reservations: 7.5 - 6 < 2, pressure; were the unmeasured job zero: 7.5 - 3 >= 2, none)
        guard = self.guard(scan_budget=1)
        guard.tick()
        self.assertIsNotNone(self.ledger.pressure(), "the job not measured counts as its whole reservation")
        self.assertEqual(2, len([1 for kind, _job, _at in self.events if kind == "measure"]), "(P4 S3: that pressure is seen before measuring, so every job is measured)")
        self.assertEqual(1, guard.full_scans)

    def test_an_unmeasured_job_counts_as_its_last_measurement(self) -> None:
        self.job("job-a", GIB, 5 * GIB)
        self.job("job-b", GIB, 0)
        self.disk.free = 100 * GIB
        guard = self.guard(scan_budget=1)
        guard.tick()      # (job-a measured: 4 GiB over)
        self.assertEqual((5 * GIB, True), self.ledger.usage("job-a"))
        self.usage["job-a"] = (6 * GIB, True)      # (still writing)
        self.disk.free = 6 * GIB      # (6 - (job-a's last projection 4 GiB + job-b's 1 GiB) = 1 < 2: the pre-check sees pressure from job-a's LAST measurement, not zero)
        stopped = guard.tick()      # (P4 S3: so this tick measures every job, job-a included, before deciding)
        self.assertEqual((6 * GIB, True), self.ledger.usage("job-a"), "measured again in the pressure tick")
        self.assertIsNotNone(self.ledger.pressure())
        self.assertEqual(["job-a"], stopped)
        self.assertEqual(1, guard.full_scans)


class P3ExecutorTests(ExecutorWorld):
    running_job = GuardStopTests.running_job

    def test_fault_a_tree_blocked_in_io_outlives_sigkill_the_stop_is_signalled_and_the_survivors_are_handed_to_the_guard(self) -> None:
        job = self.running_job()
        job.process = SimpleNamespace(pid=FAKE_PID, poll=lambda: None)      # type: ignore[assignment]
        with patch.object(space_guard_module, "_process_table", blocked_table({FAKE_PID: "777"})), \
                patch.object(executor_module, "kill_process_tree", lambda roots, survivors=None: kill_process_tree(roots, grace=0.3, survivors=survivors)):
            self.assertFalse(job.stop_for_space(f"{RUNTIME_STOP_MARKER}; test"))
        self.assertEqual({FAKE_PID: "777"}, job.space_stop_survivors)
        self.assertIsNotNone(job.space_stop)
        self.assertIsNone(self.runner.space.held(job.job_id), "the reservation goes back; DEGRADED (the guard) blocks admission instead")
        job.process = None      # type: ignore[assignment]
        job.stop_requested.set()

    def test_release_for_space_deletes_the_kept_folder_on_the_jobs_own_path(self) -> None:
        job = self.running_job()
        job.release_for_space("space guard: released after the pressure interval")
        self.assertTrue(job.release_requested.is_set())
        job._release()
        self.assertFalse(job.workcopy.work.exists())
        self.assertEqual("RELEASED", job.state)


class RunnerWiringTests(CacheWorld):
    def setUp(self) -> None:
        super().setUp()
        self.runner.stop_guard_enabled = True      # (PX-R9 B4, ECO-D-157: off by default; these tests are about the enabled guard)
        self.runner.job_groups = JobGroups(self.runner.config.root)
        self.runner.space_guard = SpaceGuard(self.runner)

    def test_the_worker_runs_the_guard_loop_and_a_pod_does_not(self) -> None:
        self.assertIn("space-guard", [name for name, _target in self.runner.loops()])
        self.assertIsInstance(self.runner.space_guard, SpaceGuard)
        self.runner.single_job = True
        self.assertNotIn("space-guard", [name for name, _target in self.runner.loops()])
        self.assertIsNone(self.runner.space_guard_report(), "a pod reports no space guard")

    def test_the_report_carries_the_guard_field_only_when_there_is_something_to_say(self) -> None:
        self.assertIsNone(self.runner.space_guard_report())
        self.runner.space.set_pressure("free 1, floor 2, projected growth 0")
        field = self.runner.space_guard_report() or {}
        self.assertEqual("pressure", field.get("state"))
        from jsonschema import Draft202012Validator
        schema = json.loads((Path(__file__).parent / "fixtures" / "px11" / "worker-protocol-v1.schema.2a4f3eed.json").read_text(encoding="utf-8"))      # (the controller schema that carries space_guard)
        Draft202012Validator({"$ref": "#/$defs/spaceGuardReport", "$defs": with_r9_fields(schema["$defs"])}).validate(field)      # (PX-R9: the additive fields Lane D adds)
        self.assertIn("space_guard", schema["$defs"]["report"]["properties"], "a controller of this schema takes the field in its strict report")


if __name__ == "__main__":
    unittest.main()
