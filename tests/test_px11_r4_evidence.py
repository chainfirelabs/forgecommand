"""FC-PX11-R4-EVIDENCE: three external-review findings (reviews/PX11-R4-sol.md) reproduced against the space guard; since PX11-P4 (ECO-D-142) passing regressions.

Each test was an ``expectedFailure`` named after the finding that asserts the CORRECT behaviour; the P4 repair flipped them.  Each test prints its
measured numbers on a line starting ``EVIDENCE``.  Injected clocks, a fake ``statvfs``, a stubbed process table; no real sleeps, no network, no controller port.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand.worker import space_guard as space_guard_module
from forgecommand.worker.space_guard import GUARD_INTERVAL_SECONDS, GUARD_SCAN_BUDGET_JOBS, GUARD_SIGNAL_BOUND_SECONDS, PRESSURE_RELEASE_SECONDS, SpaceGuard
from forgecommand.worker.guard_state import StateError, StateStore, empty_body
from forgecommand.worker.space_ledger import SpaceLedger
from tests.test_px11_worker_space_guard import FAKE_PID, FLOOR, GIB, TOTAL, ExecutorWorld, FakeJob, GuardStopTests, GuardWorld, StubbornJob, blocked_table


def evidence(**numbers: Any) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in numbers.items()))


class PausedKeptJob(FakeJob):
    """A guard-stopped job whose own thread deletes the folder only when it gets to its release check (``gate`` set), as ``JobExecution._hand_over_kept`` does: that loop runs only after the
    stop notice POST returned.  ``release_for_space`` itself only sets the event, exactly as the real one."""

    released = False

    def __init__(self, job_id: str, root: Path, events: list[tuple[str, str, float]], gate: threading.Event) -> None:
        super().__init__(job_id, root, events)
        self.gate = gate
        self.release_requested = threading.Event()
        self.release_calls = 0

    def release_for_space(self, why: str) -> None:
        self.release_calls += 1
        self.why = why
        self.release_requested.set()

    def job_thread_step(self) -> None:
        """What the job's own thread does once it is past the stop notice."""
        if self.gate.is_set() and self.release_requested.is_set() and not self.released:
            shutil.rmtree(self.workcopy.work.parent)
            self.released = True


class KeptJob(PausedKeptJob):
    def __init__(self, job_id: str, root: Path, events: list[tuple[str, str, float]]) -> None:
        gate = threading.Event()
        gate.set()
        super().__init__(job_id, root, events, gate)


class S1RestartTests(GuardWorld):
    def restarted(self) -> tuple[SpaceLedger, SpaceGuard]:
        fresh = SpaceLedger(self.root, statvfs=self.ledger.statvfs)      # (a restart: new ledger and new guard over the same work root; both are in memory)
        runner = SimpleNamespace(space=fresh, config=self.runner.config, active_jobs=list)
        return fresh, SpaceGuard(runner, measure=lambda job: (0, True), clock=self.clock)

    def setUp(self) -> None:
        super().setUp()
        self.now = [1000.0]
        self.clock = lambda: self.now[0]

    def test_s1_restart_blocks_admission_while_degraded_survivor_lives(self) -> None:
        job = StubbornJob("job-stuck", self.root, self.events)
        self.ledger.hold(job.job_id, GIB)
        self.usage[job.job_id] = (4 * GIB, True)
        self.jobs.append(job)
        self.disk.free = GIB
        alive = {FAKE_PID: "777"}
        with patch.object(space_guard_module, "_process_table", blocked_table(alive)):
            before = self.guard(clock=self.clock)
            self.assertEqual(["job-stuck"], before.tick())
            self.assertIsNotNone(self.ledger.reserve("job-new", 1, self.root), "before the restart: refused (DEGRADED)")
            self.disk.free = 8 * GIB      # (space is back; only the survivor is the reason to refuse)
            fresh, guard = self.restarted()
            accepted = []
            for _ in range(3):
                self.now[0] += GUARD_INTERVAL_SECONDS
                guard.tick()
                accepted.append(fresh.reserve("job-new", 1, self.root) is None)
                fresh.release("job-new")
            survivor_alive = FAKE_PID in space_guard_module._process_table()
        evidence(finding="S1-admission", survivor_alive=survivor_alive, degraded_after_restart=guard.degraded(), admissions_accepted_of_3=sum(accepted))
        self.assertFalse(any(accepted), "a restarted worker must not admit a job while the old agent process still exists")

    def test_s1_restart_releases_pre_restart_kept_folder_after_pressure_release_seconds(self) -> None:
        job = KeptJob("job-kept", self.root, self.events)
        self.ledger.hold(job.job_id, GIB)
        self.usage[job.job_id] = (4 * GIB, True)
        self.jobs.append(job)
        folder = job.workcopy.work.parent
        self.ledger.statvfs = lambda path: SimpleNamespace(f_bavail=(GIB if folder.exists() else 8 * GIB), f_frsize=1, f_blocks=TOTAL)
        self.assertEqual(["job-kept"], self.guard(clock=self.clock).tick())
        self.assertTrue(folder.exists())
        fresh, guard = self.restarted()      # (the stopped job is no longer a running job, so the restarted guard lists nothing)
        ticks = 0
        while self.now[0] < 1000.0 + 2 * PRESSURE_RELEASE_SECONDS and folder.exists():
            self.now[0] += GUARD_INTERVAL_SECONDS
            ticks += 1
            guard.tick()
            job.job_thread_step()
        evidence(finding="S1-kept-folder", ticks=ticks, seconds_since_restart=ticks * GUARD_INTERVAL_SECONDS, folder_exists=folder.exists(), pressure=fresh.pressure(),
                 released_report=guard.released(), admission_refused=fresh.reserve("job-new", 1, self.root) is not None)
        self.assertFalse(folder.exists(), "the kept folder is released once the pressure has lasted PRESSURE_RELEASE_SECONDS")


class S2ReleaseWaitsTests(GuardWorld):
    def test_s2_release_does_not_wait_for_job_thread_or_stop_notice(self) -> None:
        gate = threading.Event()      # (never set: the job's thread is frozen in the stop notice POST, e.g. the controller is unreachable)
        job = PausedKeptJob("job-kept", self.root, self.events, gate)
        self.ledger.hold(job.job_id, GIB)
        self.usage[job.job_id] = (4 * GIB, True)
        self.jobs.append(job)
        folder = job.workcopy.work.parent
        self.ledger.statvfs = lambda path: SimpleNamespace(f_bavail=(GIB if folder.exists() else 8 * GIB), f_frsize=1, f_blocks=TOTAL)
        now = [0.0]
        guard = self.guard(clock=lambda: now[0], wall=lambda: 1_800_000_000.0)
        self.assertEqual(["job-kept"], guard.tick())
        stopped_at = now[0]
        deleted_at = None
        ticks = 0
        while now[0] - stopped_at < 2 * PRESSURE_RELEASE_SECONDS:
            now[0] += GUARD_INTERVAL_SECONDS
            ticks += 1
            guard.tick()
            job.job_thread_step()
            if deleted_at is None and not folder.exists():
                deleted_at = now[0] - stopped_at
        refused = self.ledger.reserve("job-new", 1, self.root) is not None
        evidence(finding="S2", release_calls=job.release_calls, guard_report_released=len(guard.released()), folder_exists=folder.exists(), deleted_after_seconds=deleted_at,
                 ticks=ticks, admission_refused_at_600s=refused, pressure=self.ledger.pressure())
        self.assertFalse(folder.exists(), "deleted on schedule (PRESSURE_RELEASE_SECONDS) whatever the job thread is doing")
        self.assertFalse(refused, "admissions resume on schedule")

    def test_s2_control_the_release_is_requested_and_done_on_schedule(self) -> None:
        """The guard asks the job's thread at exactly PRESSURE_RELEASE_SECONDS and (P4 S2) deletes the folder itself in the same tick, whatever that thread does."""
        gate = threading.Event()
        job = PausedKeptJob("job-kept", self.root, self.events, gate)
        self.ledger.hold(job.job_id, GIB)
        self.usage[job.job_id] = (4 * GIB, True)
        self.jobs.append(job)
        self.disk.free = GIB
        now = [0.0]
        guard = self.guard(clock=lambda: now[0])
        guard.tick()
        now[0] += PRESSURE_RELEASE_SECONDS
        guard.tick()
        self.assertEqual(1, job.release_calls)
        self.assertEqual(["job-kept"], [item["job_id"] for item in guard.released()])
        self.assertFalse(job.workcopy.work.parent.exists(), "P4 S2: deleted by the guard, not by the frozen job thread")


class S3ScanBudgetTests(GuardWorld):
    def test_s3_writer_crossing_after_its_scan_is_signalled_within_the_signal_bound(self) -> None:
        count = 64
        reserved = GIB // 16
        for index in range(count):
            self.job(f"job-{index:02d}", reserved, reserved // 2)
        writer = f"job-{count - 1:02d}"
        now = [0.0]
        guard = self.guard(clock=lambda: now[0])
        self.disk.free = FLOOR + 6 * GIB      # (clear: until a job is measured it counts as its whole reservation, 64 x 64 MiB = 4 GiB)
        while True:      # (round-robin until the writer has just been scanned: it is last in the first round, tick ceil(64/8) = 8)
            now[0] += GUARD_INTERVAL_SECONDS
            guard.tick()
            if guard._measured_at.get(writer) == guard._tick:
                break
        scanned_tick = guard._tick
        self.usage[writer] = (4 * reserved, True)      # (the writer crosses its estimate right after its own scan, and free space shows pressure from here)
        self.disk.free = FLOOR + GIB      # (all measured: projected growth is about 2 GiB, so free - projected is below the floor)
        pressure_at = now[0]
        stop_at = None
        for _ in range(4 * count):
            now[0] += GUARD_INTERVAL_SECONDS
            if writer in guard.tick():
                stop_at = now[0]
                break
        ticks = guard._tick - scanned_tick
        evidence(finding="S3", jobs=count, budget=GUARD_SCAN_BUDGET_JOBS, writer_scanned_at_tick=scanned_tick, ticks_to_signal=ticks,
                 seconds_to_signal=None if stop_at is None else stop_at - pressure_at, bound=GUARD_SIGNAL_BOUND_SECONDS, pressure_set=self.ledger.pressure() is not None)
        self.assertIsNotNone(stop_at)
        self.assertLessEqual(stop_at - pressure_at, GUARD_SIGNAL_BOUND_SECONDS, "pressure visible to stop signal within GUARD_SIGNAL_BOUND_SECONDS")



# ---- PX11-P4 (ECO-D-142) regressions beyond the three reproductions
def write_state(root: Path, **body: Any) -> Path:
    """PX11-R6: a record as a worker wrote it (the preallocated dual-slot record; ``kept`` entries take the P4 shape and get phase ``stopped``)."""
    path = root / space_guard_module.STATE_NAME
    full = dict(empty_body(), boot_id=space_guard_module.boot_id())
    full.update(body)
    full["kept"] = {job_id: {"phase": "stopped", "roots": {}, **entry} for job_id, entry in full["kept"].items()}
    StateStore(path).create(full)
    return path


def read_body(path: Path) -> dict[str, Any]:
    return StateStore(path).read() or {}


class P4RestartReconciliationTests(GuardWorld):
    """A restart takes over the persisted DEGRADED survivors, validated by pid, start ticks and boot id, before any reservation is granted."""

    def restart(self, **kwargs: Any) -> tuple[SpaceLedger, SpaceGuard]:
        fresh = SpaceLedger(self.root, statvfs=self.disk)
        return fresh, SpaceGuard(SimpleNamespace(space=fresh, config=self.runner.config, active_jobs=list), measure=lambda job: (0, True), **kwargs)

    def world(self, table: dict[int, str]) -> Any:
        kills: list[tuple[int, int]] = []
        return kills, (patch.object(space_guard_module, "_process_table", lambda: {pid: (1, 999999999, "D", start) for pid, start in table.items()}),
                       patch.object(space_guard_module, "_start_ticks", lambda pid: table.get(pid)),
                       patch.object(space_guard_module.os, "kill", lambda pid, number: kills.append((pid, number))))

    def test_survivor_alive_admission_refused_and_the_same_process_is_signalled(self) -> None:
        self.disk.free = 8 * GIB
        write_state(self.root, degraded={"job-stuck": {str(FAKE_PID): "777"}})
        kills, (table, ticks, kill) = self.world({FAKE_PID: "777"})
        with table, ticks, kill:
            fresh, guard = self.restart()
            refusal = fresh.reserve("job-new", 1, self.root)      # (the first reservation runs the reconciliation first)
        self.assertTrue((refusal or "").startswith("space guard: this worker is DEGRADED"), refusal)
        self.assertEqual(["job-stuck"], guard.degraded())
        self.assertEqual([(FAKE_PID, 9)], kills, "the validated survivor is sent SIGKILL again")
        self.assertEqual("degraded", (guard.report() or {}).get("state"))

    def test_survivor_gone_admission_resumes_and_the_state_is_rewritten_clear(self) -> None:
        self.disk.free = 8 * GIB
        path = write_state(self.root, degraded={"job-stuck": {str(FAKE_PID): "777"}})
        kills, (table, ticks, kill) = self.world({})
        with table, ticks, kill:
            fresh, guard = self.restart()
            self.assertIsNone(fresh.reserve("job-new", 1, self.root))
        self.assertEqual([], kills)
        self.assertEqual({}, read_body(path)["degraded"])

    def test_pid_recycled_is_never_signalled_and_does_not_hold_degraded(self) -> None:
        self.disk.free = 8 * GIB
        write_state(self.root, degraded={"job-stuck": {str(FAKE_PID): "777"}})
        kills, (table, ticks, kill) = self.world({FAKE_PID: "999"})      # (the same pid, another process: other start ticks)
        with table, ticks, kill:
            fresh, guard = self.restart()
            self.assertIsNone(fresh.reserve("job-new", 1, self.root))
        self.assertEqual([], kills, "a recycled pid is never signalled")
        self.assertEqual([], guard.degraded())

    def test_state_from_another_boot_drops_the_survivors_and_restarts_the_kept_clock(self) -> None:
        self.disk.free = GIB
        folder = self.root / "job-kept"
        (folder / "work").mkdir(parents=True)
        write_state(self.root, boot_id="another-boot", degraded={"job-stuck": {str(FAKE_PID): "777"}}, kept={"job-kept": {"stopped_at": 1.0}}, pressure_since=1.0)
        now = [5000.0]
        kills, (table, ticks, kill) = self.world({FAKE_PID: "777"})
        with table, ticks, kill:
            fresh, guard = self.restart(clock=lambda: now[0])
            guard.tick()
            self.assertEqual([], guard.degraded(), "another boot: every process of the old boot is gone (the pid is not trusted)")
            self.assertEqual([], kills)
            now[0] += PRESSURE_RELEASE_SECONDS - GUARD_INTERVAL_SECONDS
            guard.tick()
            self.assertTrue(folder.exists(), "the stop counts from the reconciliation, not from a clock value of another boot")
            now[0] += GUARD_INTERVAL_SECONDS
            guard.tick()
        self.assertFalse(folder.exists())


class P4CorruptStateTests(GuardWorld):
    def test_corrupt_recovery_state_fails_closed_no_deletion_no_admission_named_and_removing_it_never_recovers(self) -> None:
        """PX11-R6 S3: a record that cannot be trusted fails closed; removing the file does NOT recover (job folders exist); only the audited reset does."""
        folder = self.root / "job-kept"
        (folder / "work").mkdir(parents=True)
        path = self.root / space_guard_module.STATE_NAME
        path.write_text('{"version": 1, "kept": {"job-kept": ', encoding="utf-8")
        before = path.read_bytes()
        self.disk.free = GIB
        now = [0.0]
        guard = SpaceGuard(self.runner, measure=lambda job: (0, True), clock=lambda: now[0])
        refusal = self.ledger.reserve("job-new", 1, self.root)
        self.assertIn("recovery state", refusal or "")
        for _ in range(int(2 * PRESSURE_RELEASE_SECONDS / GUARD_INTERVAL_SECONDS)):
            now[0] += GUARD_INTERVAL_SECONDS
            guard.tick()
        self.assertTrue(folder.exists(), "nothing is deleted while the recovery state cannot be read")
        self.assertEqual(before, path.read_bytes(), "the file is left as found")
        report = guard.report() or {}
        self.assertEqual("degraded", report.get("state"))
        self.assertIn(space_guard_module.STATE_NAME, report.get("words", ""))
        self.disk.free = 8 * GIB
        self.assertIsNotNone(self.ledger.reserve("job-new", 1, self.root), "still refused: DEGRADED, not pressure")
        path.unlink()      # (the person removed the file)
        guard.tick()
        self.assertFalse(guard.reconciled(), "removing the record never recovers")
        self.assertIn("missing while", self.ledger.reserve("job-new", 1, self.root) or "")

    def test_unreadable_state_shapes_are_refused(self) -> None:
        bad_bodies = ([], {"version": 1}, dict(empty_body(), kept={"../x": {"stopped_at": 1, "phase": "stopped", "roots": {}}}), dict(empty_body(), degraded={"job-a": {"x": "1"}}),
                      dict(empty_body(), releasing={"job-a": {"folder": [1], "jobs": [1, 2]}}))
        for body in bad_bodies:
            path = self.root / space_guard_module.STATE_NAME
            store = StateStore(path)
            store.create(empty_body())
            store.generation = 1
            with patch("forgecommand.worker.guard_state.validate_body", lambda value, legacy=False: value):
                store.write(body)      # (a record of the wrong shape, written with valid checksums)
            with self.assertRaises(StateError, msg=str(body)):
                StateStore(path).read()


class P4FrozenJobThreadTests(ExecutorWorld):
    """A REAL job: its thread never runs (frozen in the stop notice POST) and the controller is unreachable; the guard deletes the kept folder on schedule all the same."""

    def test_release_on_schedule_with_frozen_job_thread_and_unreachable_controller(self) -> None:
        job = GuardStopTests.running_job(self)
        folder = job.directory
        self.runner.space.hold(job.job_id, GIB)
        self.runner.space.statvfs = lambda path: SimpleNamespace(f_bavail=(GIB if folder.exists() else 8 * GIB), f_frsize=1, f_blocks=TOTAL)

        def unreachable(*_args: Any, **_kwargs: Any) -> Any:
            raise ConnectionError("the controller is unreachable")
        self.runner.client = unreachable      # type: ignore[method-assign]
        now = [0.0]
        view = SimpleNamespace(space=self.runner.space, config=self.runner.config, active_jobs=lambda: [job])
        guard = SpaceGuard(view, measure=lambda _job: (4 * GIB, True), clock=lambda: now[0], wall=lambda: 1_800_000_000.0)
        self.assertEqual([job.job_id], guard.tick())
        self.assertTrue(folder.exists())
        deleted_at = None
        while now[0] < 2 * PRESSURE_RELEASE_SECONDS and deleted_at is None:
            now[0] += GUARD_INTERVAL_SECONDS
            guard.tick()
            if not folder.exists():
                deleted_at = now[0]
        self.assertEqual(PRESSURE_RELEASE_SECONDS, deleted_at, "deleted by the guard exactly when due")
        self.assertTrue(job.release_requested.is_set(), "the job's thread is told, never waited for")
        guard.tick()
        self.assertIsNone(self.runner.space.reserve("job-new", 1, self.runner.config.jobs_dir), "admissions recover on schedule")
        self.assertEqual([job.job_id], [item["job_id"] for item in (guard.report() or {}).get("released", [])], "the health report tells the controller when it can be reached")
        self.assertIn(job.job_id, guard.released_ids())
        job.stop_requested.set()
        job.note("STOPPED_UNDELIVERED", "the frozen thread never got further")      # (the ledger row as the frozen thread left it)
        self.runner.space_guard = SpaceGuard(self.runner)      # (a restart: the new guard reads the recovery state the old one wrote)
        self.runner.resume_jobs()
        row = self.runner.ledger.query("SELECT state FROM jobs WHERE job_id=?", (job.job_id,))[0]
        self.assertEqual("RELEASED", row["state"], "a restarted worker does not resume a job whose kept folder the guard released")
        self.assertNotIn(job.job_id, self.runner.jobs)


class P4PathValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.jobs = Path(self.tmp.name) / "jobs"
        self.jobs.mkdir()
        self.outside = Path(self.tmp.name) / "outside"
        (self.outside / "keep").mkdir(parents=True)
        (self.outside / "keep" / "file").write_text("x", encoding="utf-8")

    def test_symlink_job_folder_is_refused_and_its_target_survives(self) -> None:
        (self.jobs / "job-link").symlink_to(self.outside / "keep", target_is_directory=True)
        self.assertIn("symlink", space_guard_module.delete_job_folder(self.jobs, "job-link") or "")
        self.assertTrue((self.outside / "keep" / "file").exists())

    def test_outside_the_jobs_folder_is_refused(self) -> None:
        self.assertIsNotNone(space_guard_module.delete_job_folder(self.jobs, "../outside"))
        self.assertIsNotNone(space_guard_module.delete_job_folder(self.jobs, "."))
        self.assertTrue((self.outside / "keep" / "file").exists())

    def test_jobs_folder_reached_through_a_symlinked_parent_is_refused_when_the_folder_resolves_elsewhere(self) -> None:
        (self.jobs / "job-a").mkdir()
        other = Path(self.tmp.name) / "jobs-view"
        other.mkdir()
        (other / "job-a").symlink_to(self.jobs / "job-a", target_is_directory=True)
        self.assertIsNotNone(space_guard_module.delete_job_folder(other, "job-a"))
        self.assertTrue((self.jobs / "job-a").exists())

    def test_foreign_owner_is_refused(self) -> None:
        (self.jobs / "job-a" / "work").mkdir(parents=True)
        with patch.object(space_guard_module, "_worker_uid", lambda: os.geteuid() + 1):
            self.assertIn("owned by uid", space_guard_module.delete_job_folder(self.jobs, "job-a") or "")
        self.assertTrue((self.jobs / "job-a" / "work").exists())

    def test_a_validated_folder_is_deleted_and_a_second_delete_is_a_no_op(self) -> None:
        (self.jobs / "job-a" / "work").mkdir(parents=True)
        self.assertIsNone(space_guard_module.delete_job_folder(self.jobs, "job-a"))
        self.assertFalse((self.jobs / "job-a").exists())
        self.assertIsNone(space_guard_module.delete_job_folder(self.jobs, "job-a"), "idempotent")

    def test_the_guard_does_not_delete_a_refused_folder_and_names_it(self) -> None:
        root = Path(self.tmp.name)
        (self.jobs / "job-link").symlink_to(self.outside / "keep", target_is_directory=True)
        write_state(root, kept={"job-link": {"stopped_at": 0.0}}, pressure_since=0.0)
        ledger = SpaceLedger(root, statvfs=lambda _path: SimpleNamespace(f_bavail=GIB, f_frsize=1, f_blocks=TOTAL))
        now = [PRESSURE_RELEASE_SECONDS + 1]
        guard = SpaceGuard(SimpleNamespace(space=ledger, config=SimpleNamespace(jobs_dir=self.jobs, root=root), active_jobs=list), clock=lambda: now[0])
        guard.tick()
        self.assertTrue((self.outside / "keep" / "file").exists())
        self.assertIn("Not deleted for job job-link", (guard.report() or {}).get("words", ""))
        self.assertEqual([], guard.released())


if __name__ == "__main__":
    unittest.main()
