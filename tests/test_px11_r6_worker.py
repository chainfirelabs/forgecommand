"""FC-PX-11 PX11-R6 (ECO-D-143) worker side: S1 (preallocated dual-slot record, torn/stale detection, durable intent, write failure closes admission across a restart), S3 (no
file-deletion recovery; the audited reset), S4/S5 (durable RELEASING, quarantine by a no-follow rename from a pinned descriptor, crash convergence, swap races), S8 (every expired folder
on the first tick at or after the deadline; bounded cleanup helpers) and the ``signal_bound`` qualification field.

A fake ``statvfs``; real files, real child processes (``sleep``) as agent roots; crashes are simulated by an exception that abandons the guard, then a NEW guard reads the disk.
No network, no controller port.
"""

from __future__ import annotations

import errno
import json
import os
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand.worker import guard_state
from forgecommand.worker import space_guard as space_guard_module
from forgecommand.worker import space_guard_reset
from forgecommand.worker.job_group import UNQUALIFIED_NAME
from forgecommand.worker.guard_state import FILE_BYTES, HEADER_BYTES, SLOT_BYTES, STATE_NAME, StateError, StateStore, empty_body
from forgecommand.worker.space_guard import GUARD_INTERVAL_SECONDS, PRESSURE_RELEASE_SECONDS, QUARANTINE_NAME, SpaceGuard
from forgecommand.worker.space_ledger import SpaceLedger
from tests.test_px11_worker_space_guard import GIB, TOTAL, FakeJob, GuardWorld
from tests.px11_r9_schema import with_r9_fields

SCHEMA = Path(__file__).parent / "fixtures" / "px11" / "worker-protocol-v1.schema.2a4f3eed.json"
QUALIFIED = {"qualified": True, "reason": None, "cpus": 4.0, "memory_bytes": 8 * GIB}


LIVE: list[subprocess.Popen] = []


def tearDownModule() -> None:
    for process in LIVE:
        if process.poll() is None:
            process.kill()
            process.wait()


class Crash(BaseException):
    """The worker dies here (not an OSError: nothing in the guard catches it)."""


class RootedJob(FakeJob):
    """A guard-stoppable job whose agent root is a real process."""

    def __init__(self, job_id: str, root: Path, events: list[tuple[str, str, float]]) -> None:
        super().__init__(job_id, root, events)
        self.process = subprocess.Popen(["sleep", "300"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        LIVE.append(self.process)
        self.released_why: str | None = None

    def agent_roots(self) -> list[int]:
        return [self.process.pid] if self.process.poll() is None else []

    def stop_for_space(self, proof: str) -> bool:
        self.space_stop = proof
        return space_guard_module.kill_process_tree(self.agent_roots())

    def release_for_space(self, why: str) -> None:
        self.released_why = why


class R6World(GuardWorld):
    def setUp(self) -> None:
        super().setUp()
        self.disk.free = 8 * GIB
        self.now = [1000.0]
        self.addCleanup(self._reap)

    def _reap(self) -> None:
        for job in self.jobs:
            process = getattr(job, "process", None)
            if process is not None and process.poll() is None:
                process.kill()
                process.wait()

    def new_guard(self, **kwargs: Any) -> tuple[SpaceLedger, SpaceGuard]:
        """A (re)started worker: a fresh ledger and guard over the same disk."""
        ledger = SpaceLedger(self.root, statvfs=self.disk)
        for job in self.jobs:
            ledger.hold(job.job_id, ledger.held(job.job_id) or GIB)
        runner = SimpleNamespace(space=ledger, config=self.runner.config, active_jobs=lambda: [job for job in self.jobs if job.space_stop is None])
        options = {"measure": lambda job: self.usage.get(job.job_id, (0, True)), "clock": lambda: self.now[0], "limits": lambda: QUALIFIED, "cleanup_wait": 2.0}
        options.update(kwargs)
        return ledger, SpaceGuard(runner, **options)

    def kept_folder(self, job_id: str, size: int = 4096) -> Path:
        folder = self.root / job_id
        (folder / "work" / "deep").mkdir(parents=True, exist_ok=True)
        (folder / "work" / "deep" / "data.bin").write_bytes(b"x" * size)
        return folder

    def path(self) -> Path:
        return self.root / STATE_NAME


# ---- S1: the record
class RecordTests(R6World):
    def test_the_record_is_preallocated_and_a_write_never_changes_its_size(self) -> None:
        self.assertEqual(FILE_BYTES, self.path().stat().st_size)
        store = StateStore(self.path())
        store.read()
        for index in range(5):
            store.write(dict(empty_body(), released_ids=[f"job-{index}"]))
            self.assertEqual(FILE_BYTES, self.path().stat().st_size)
        self.assertEqual(["job-4"], StateStore(self.path()).read()["released_ids"])

    def test_a_torn_slot_is_detected_and_the_older_record_is_never_taken_as_current(self) -> None:
        store = StateStore(self.path())
        store.read()
        store.write(dict(empty_body(), released_ids=["job-old"]))      # (generation 2, slot 0)
        calls = []

        def torn(fd: int, data: bytes, offset: int) -> int:
            calls.append(offset)
            if offset >= HEADER_BYTES:
                os.pwrite(fd, data[:100], offset)      # (only the start of the new slot reaches the disk)
                raise Crash()
            return os.pwrite(fd, data, offset)
        store.pwrite = torn
        with self.assertRaises(Crash):
            store.write(dict(empty_body(), released_ids=["job-new"]))
        with self.assertRaises(StateError) as caught:
            StateStore(self.path()).read()
        self.assertIn("did not complete", str(caught.exception), "the header names generation 3; slot 1 (generation 1) and slot 0 (2) are older: never current")

    def test_a_torn_header_is_detected(self) -> None:
        with open(self.path(), "r+b") as handle:
            handle.seek(40)
            handle.write(b"\xff" * 8)
        with self.assertRaises(StateError) as caught:
            StateStore(self.path()).read()
        self.assertIn("header is torn", str(caught.exception))

    def test_a_flipped_byte_in_the_current_slot_is_detected(self) -> None:
        with open(self.path(), "r+b") as handle:
            handle.seek(HEADER_BYTES + SLOT_BYTES + 60)      # (generation 1 lives in slot 1)
            handle.write(b"Z")
        with self.assertRaises(StateError):
            StateStore(self.path()).read()

    def test_a_record_of_the_wrong_size_fails_closed(self) -> None:
        os.truncate(self.path(), FILE_BYTES - 1)
        with self.assertRaises(StateError) as caught:
            StateStore(self.path()).read()
        self.assertIn("wrong size", str(caught.exception))

    def assert_fault_closes_admission_across_a_restart(self, store_options: dict[str, Any]) -> None:
        ledger, guard = self.new_guard()
        self.assertIsNone(ledger.reserve("job-a", 1, self.root))
        for name, value in store_options.items():
            setattr(guard.store, name, value)
        self.disk.free = GIB      # (pressure: the guard records its state)
        guard.tick()
        self.assertIn("could not be recorded", ledger.reserve("job-b", 1, self.root) or "", "closed in this process")
        self.disk.free = 8 * GIB
        guard.tick()
        self.assertIn("could not be recorded", ledger.reserve("job-b", 1, self.root) or "", "a fault stays: admission never reopens in this process")
        fresh, restarted = self.new_guard()
        self.assertIn("a write failed earlier", fresh.reserve("job-b", 1, self.root) or "", "closed across the restart")
        self.assertEqual("degraded", (restarted.report() or {}).get("state"))

    def test_enospc_on_the_write_closes_admission_across_a_restart(self) -> None:
        state = {"n": 0}

        def full(fd: int, data: bytes, offset: int) -> int:
            state["n"] += 1
            if offset >= HEADER_BYTES:
                raise OSError(errno.ENOSPC, "No space left on device")
            return os.pwrite(fd, data, offset)
        self.assert_fault_closes_admission_across_a_restart({"pwrite": full})

    def test_a_short_write_closes_admission_across_a_restart(self) -> None:
        def short(fd: int, data: bytes, offset: int) -> int:
            return os.pwrite(fd, data[:len(data) // 2], offset) if offset >= HEADER_BYTES else os.pwrite(fd, data, offset)
        self.assert_fault_closes_admission_across_a_restart({"pwrite": short})

    def test_an_fsync_failure_closes_admission_across_a_restart(self) -> None:
        calls = {"n": 0}

        def failing(fd: int) -> None:
            calls["n"] += 1
            if calls["n"] == 2:      # (the header synced, the slot's sync fails)
                raise OSError(errno.EIO, "Input/output error")
            os.fdatasync(fd)
        self.assert_fault_closes_admission_across_a_restart({"sync": failing})

    def test_a_missing_record_with_job_folders_fails_closed_and_a_first_start_creates_it(self) -> None:
        self.kept_folder("job-x")
        self.path().unlink()
        ledger, guard = self.new_guard()
        self.assertIn("missing while 1 job folder", ledger.reserve("job-a", 1, self.root) or "")
        empty = self.root / "empty"
        (empty / "jobs").mkdir(parents=True)
        runner = SimpleNamespace(space=SpaceLedger(empty, statvfs=self.disk), config=SimpleNamespace(jobs_dir=empty / "jobs", root=empty), active_jobs=list)
        first = SpaceGuard(runner, limits=lambda: QUALIFIED)
        self.assertIsNone(runner.space.reserve("job-a", 1, empty / "jobs"), "a first start (no job folder) creates the record")
        self.assertEqual(FILE_BYTES, (empty / STATE_NAME).stat().st_size)
        self.assertTrue(first.reconciled())

    def test_the_p4_json_record_is_imported_once(self) -> None:
        self.path().unlink()
        self.kept_folder("job-k")
        legacy = self.root / guard_state.LEGACY_STATE_NAME
        legacy.write_text(json.dumps({"version": 1, "boot_id": "other", "pressure_since": None, "degraded": {}, "kept": {"job-k": {"stopped_at": 1.0}}, "released": [],
                                      "released_ids": ["job-r"]}), encoding="utf-8")
        ledger, guard = self.new_guard()
        self.assertIsNone(ledger.reserve("job-a", 1, self.root))
        self.assertEqual(["job-k"], guard.stopped_ids())
        self.assertIn("job-r", guard.released_ids())
        self.assertFalse(legacy.exists())
        self.assertEqual(FILE_BYTES, self.path().stat().st_size)


# ---- S1: crash at each stop transition
class StopCrashTests(R6World):
    def pressured(self) -> RootedJob:
        job = RootedJob("job-run", self.root, self.events)
        self.ledger.hold(job.job_id, GIB)
        self.usage[job.job_id] = (3 * GIB, True)
        self.jobs.append(job)
        self.disk.free = GIB
        return job

    def restart_and_check(self, job: RootedJob) -> SpaceGuard:
        self.jobs.remove(job)
        fresh, guard = self.new_guard()
        fresh.reserve("job-new", 1, self.root)
        guard.tick()
        self.assertIsNotNone(job.process.poll() if job.process.wait(5) is not None else None, "the agent root is gone after the restart")
        return guard

    def test_crash_inside_the_intent_write_fails_closed(self) -> None:
        job = self.pressured()
        _ledger, guard = self.new_guard()

        def torn(fd: int, data: bytes, offset: int) -> int:
            if offset >= HEADER_BYTES:
                os.pwrite(fd, data[:64], offset)
                raise Crash()
            return os.pwrite(fd, data, offset)
        guard.store.pwrite = torn
        with self.assertRaises(Crash):
            guard.tick()
        self.assertIsNone(job.process.poll(), "no durable intent: nothing was signalled")
        self.jobs.remove(job)
        fresh, _restarted = self.new_guard()
        self.assertIn("did not complete", fresh.reserve("job-new", 1, self.root) or "", "the interrupted write fails closed after the restart")

    def test_crash_after_the_durable_intent_before_the_signal_stops_the_same_root_on_restart(self) -> None:
        job = self.pressured()
        _ledger, guard = self.new_guard()
        with patch.object(RootedJob, "stop_for_space", side_effect=Crash()), self.assertRaises(Crash):
            guard.tick()
        self.assertIsNone(job.process.poll(), "the crash came before the signal")
        body = StateStore(self.path()).read()
        self.assertEqual("stopping", body["kept"]["job-run"]["phase"])
        self.assertIn(str(job.process.pid), body["kept"]["job-run"]["roots"])
        guard = self.restart_and_check(job)
        self.assertIn("job-run", guard.stopped_ids(), "held as stopped: its agent is never run again")

    def test_crash_after_the_signal_before_the_outcome_is_recorded(self) -> None:
        job = self.pressured()
        _ledger, guard = self.new_guard()
        real = guard.store.write

        def crash_after_the_signal(body: dict[str, Any]) -> None:
            if job.space_stop is not None:      # (the signal went out: this is the outcome's write)
                raise Crash()
            real(body)
        guard.store.write = crash_after_the_signal
        with self.assertRaises(Crash):
            guard.tick()
        guard = self.restart_and_check(job)
        self.assertIn("job-run", guard.stopped_ids())

    def test_a_failed_intent_write_still_signals_and_closes_admission(self) -> None:
        # ECO-D-145 amends ECO-D-143 S1 (this test said "signals nothing" under PX-R6): stopping always wins; the job is signalled and the record's absence is named.
        job = self.pressured()
        ledger, guard = self.new_guard()
        guard.store.sync = lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "Input/output error"))
        self.assertEqual(["job-run"], guard.tick())
        self.assertIsNotNone(job.process.wait(5), "signalled although the intent was not recorded")
        self.assertIn(space_guard_module.UNSAVED_WORDS, ledger.reserve("job-new", 1, self.root) or "")


# ---- S4/S5: crash at each release transition; restart converges to RELEASED and never resumes the job
class ReleaseCrashTests(R6World):
    def seed_kept(self, job_id: str = "job-kept") -> Path:
        folder = self.kept_folder(job_id)
        store = StateStore(self.path())
        store.read()
        store.write(dict(empty_body(), boot_id=space_guard_module.boot_id(), pressure_since=self.now[0], kept={job_id: {"stopped_at": self.now[0], "phase": "stopped", "roots": {}}}))
        self.disk.free = GIB
        self.now[0] += PRESSURE_RELEASE_SECONDS
        return folder

    def converge(self, folder: Path) -> SpaceGuard:
        ledger, guard = self.new_guard()
        self.assertIn("job-kept", guard.released_ids(), "never resumed: a RELEASING or RELEASED job")
        guard.tick()
        self.assertFalse(folder.exists())
        self.assertEqual([], os.listdir(self.root / QUARANTINE_NAME))
        self.assertEqual([], guard.releasing())
        self.assertIn("job-kept", [item["job_id"] for item in guard.released()])
        self.assertIn("job-kept", StateStore(self.path()).read()["released_ids"], "RELEASED is durable")
        self.disk.free = 8 * GIB
        guard.tick()
        self.assertIsNone(ledger.reserve("job-new", 1, self.root))
        return guard

    def test_crash_before_the_move(self) -> None:
        folder = self.seed_kept()
        _ledger, guard = self.new_guard()
        with patch.object(space_guard_module, "move_to_quarantine", side_effect=Crash()), self.assertRaises(Crash):
            guard.tick()
        self.assertTrue(folder.exists())
        self.assertIn("job-kept", StateStore(self.path()).read()["releasing"], "RELEASING was durable before the move")
        self.converge(folder)

    def test_crash_after_the_move_before_the_delete(self) -> None:
        folder = self.seed_kept()
        _ledger, guard = self.new_guard()
        with patch.object(space_guard_module, "delete_quarantined", side_effect=Crash()):
            guard.tick()      # (the helper thread dies; the worker is abandoned here)
        self.assertFalse(folder.exists())
        self.assertEqual(["job-kept"], os.listdir(self.root / QUARANTINE_NAME))
        self.converge(folder)

    def test_crash_after_the_delete_before_released_is_recorded(self) -> None:
        folder = self.seed_kept()
        _ledger, guard = self.new_guard()
        real = guard.store.write

        def crash_when_released(body: dict[str, Any]) -> None:
            if not body["releasing"] and "job-kept" in body["released_ids"]:
                raise Crash()
            real(body)
        guard.store.write = crash_when_released
        with self.assertRaises(Crash):
            guard.tick()
        self.assertFalse(folder.exists())
        self.assertIn("job-kept", StateStore(self.path()).read()["releasing"])
        self.converge(folder)

    def test_a_failed_releasing_write_moves_nothing(self) -> None:
        folder = self.seed_kept()
        ledger, guard = self.new_guard()
        guard.ensure_reconciled()
        guard.store.sync = lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "Input/output error"))
        guard.tick()
        self.assertTrue(folder.exists(), "strict: no move or delete without the durable RELEASING intent")
        self.assertIn("could not be recorded", ledger.reserve("job-new", 1, self.root) or "")


class SwapRaceTests(R6World):
    def victim(self) -> Path:
        outside = self.root.parent / f"{self.root.name}-victim"
        outside.mkdir()
        (outside / "precious.txt").write_text("keep", encoding="utf-8")
        self.addCleanup(lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        return outside

    def test_a_symlink_swapped_in_between_the_check_and_the_rename_is_never_followed_or_deleted(self) -> None:
        outside = self.victim()
        folder = ReleaseCrashTests.seed_kept(self)      # type: ignore[arg-type]
        _ledger, guard = self.new_guard()
        real = os.rename
        swapped = {"done": False}

        def swap_then_rename(src: Any, dst: Any, *, src_dir_fd: int | None = None, dst_dir_fd: int | None = None) -> None:
            if not swapped["done"]:
                swapped["done"] = True
                real(folder, self.root / "moved-away")
                os.symlink(outside, folder)      # (the adversary: the job path is now a link out of the jobs folder)
            real(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        with patch.object(space_guard_module.os, "rename", swap_then_rename):
            guard.tick()
        self.assertTrue((outside / "precious.txt").exists(), "the link target is never touched")
        self.assertTrue(os.path.islink(folder) or os.path.islink(self.root / QUARANTINE_NAME / "job-kept"), "the swapped-in link is moved back or kept, never deleted")
        self.assertIn("replaced", (guard.report() or {}).get("words", ""))
        self.assertIn("job-kept", guard.releasing(), "not RELEASED: admission stays closed")
        self.assertIsNotNone(guard.ledger.reserve("job-new", 1, self.root))

    def test_an_adversary_thread_swapping_in_a_loop_never_gets_its_target_deleted(self) -> None:
        outside = self.victim()
        losses = 0
        for round_number in range(40):
            job_id = f"job-{round_number}"
            folder = self.kept_folder(job_id)
            quarantine = space_guard_module.Quarantine(self.root)
            identity, refusal = space_guard_module.folder_identity(quarantine, job_id)
            self.assertIsNone(refusal)
            stop = threading.Event()

            def adversary(folder: Path = folder) -> None:
                while not stop.is_set():
                    try:
                        os.rename(folder, folder.with_name(folder.name + "-away"))
                        os.symlink(outside, folder)
                        os.unlink(folder)
                        os.rename(folder.with_name(folder.name + "-away"), folder)
                    except OSError:
                        pass
            thread = threading.Thread(target=adversary, daemon=True)
            thread.start()
            why = space_guard_module.move_to_quarantine(quarantine, job_id, identity)
            if why is None:
                space_guard_module.delete_quarantined(quarantine, job_id, identity)
            stop.set()
            thread.join(5)
            quarantine.close()
            losses += 0 if (outside / "precious.txt").exists() else 1
        self.assertEqual(0, losses, "the outside target survives every round")


# ---- S8: 300 s is a deadline; every expired folder on the first tick at or after it
class DeadlineTests(R6World):
    def seed(self, count: int) -> list[Path]:
        folders = [self.kept_folder(f"job-{index:02d}", size=65536) for index in range(count)]
        store = StateStore(self.path())
        store.read()
        store.write(dict(empty_body(), boot_id=space_guard_module.boot_id(), pressure_since=self.now[0],
                         kept={folder.name: {"stopped_at": self.now[0], "phase": "stopped", "roots": {}} for folder in folders}))
        self.disk.free = GIB
        return folders

    def test_64_simultaneous_expirations_are_all_released_on_the_first_tick_at_the_deadline(self) -> None:
        folders = self.seed(64)
        ledger, guard = self.new_guard()
        self.now[0] += PRESSURE_RELEASE_SECONDS - 0.001
        guard.tick()
        self.assertTrue(all(folder.exists() for folder in folders), "not before the deadline")
        self.now[0] += 0.001
        begun = time.monotonic()
        guard.tick()
        took = time.monotonic() - begun
        print(f"EVIDENCE finding=S8 folders=64 tick_seconds={took:.3f}")
        self.assertEqual([], [folder.name for folder in folders if folder.exists()], "every one, none waits behind another")
        self.assertEqual(64, len(StateStore(self.path()).read()["released_ids"]))
        self.assertLess(took, 5.0)

    def test_a_slow_cleanup_keeps_the_guard_responsive_and_admissions_closed_until_it_is_complete(self) -> None:
        folders = self.seed(64)
        ledger, guard = self.new_guard(cleanup_wait=0.2)
        gate = threading.Event()
        real = space_guard_module.delete_quarantined

        def slow(quarantine: Any, job_id: str, identity: list[int]) -> str | None:
            gate.wait(10)
            return real(quarantine, job_id, identity)
        self.now[0] += PRESSURE_RELEASE_SECONDS
        with patch.object(space_guard_module, "delete_quarantined", slow):
            begun = time.monotonic()
            guard.tick()
            took = time.monotonic() - begun
            self.assertLess(took, 2.0, "the tick waits at most cleanup_wait for its helpers")
            self.assertEqual([], [folder.name for folder in folders if folder.exists()], "all 64 left the jobs folder at once (renamed into the quarantine)")
            self.assertEqual(64, len(guard.releasing()))
            self.disk.free = 8 * GIB
            guard.tick()
            self.assertIn("still deleting", ledger.reserve("job-new", 1, self.root) or "", "admissions stay closed while the physical cleanup is incomplete")
            gate.set()
            deadline = time.monotonic() + 30
            while guard.releasing() and time.monotonic() < deadline:
                guard.tick()
        self.assertEqual([], guard.releasing())
        self.assertEqual([], os.listdir(self.root / QUARANTINE_NAME))
        self.assertIsNone(ledger.reserve("job-new", 1, self.root))


# ---- S3: the audited reset
class ResetTests(R6World):
    def corrupt(self) -> None:
        with open(self.path(), "r+b") as handle:
            handle.seek(40)
            handle.write(b"\xff" * 8)

    def test_a_live_survivor_refuses_the_reset_and_admission_stays_closed(self) -> None:
        survivor = subprocess.Popen(["sleep", "300"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (survivor.kill(), survivor.wait()))
        start = space_guard_module._start_ticks(survivor.pid)
        store = StateStore(self.path())
        store.read()
        store.write(dict(empty_body(), boot_id=space_guard_module.boot_id(), degraded={"job-stuck": {str(survivor.pid): start}}))
        lines: list[str] = []
        code = space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, ledger_path=self.root / "none.sqlite3", scan=lambda _root: [], out=lines.append)
        self.assertEqual(1, code, lines)
        self.assertIn("still alive", lines[-1])
        with patch.object(space_guard_module, "_signal", lambda *_args: None):      # (the survivor ignores SIGKILL: blocked in uninterruptible I/O)
            ledger, _guard = self.new_guard()
            self.assertIn("DEGRADED", ledger.reserve("job-new", 1, self.root) or "", "admission stays closed")
        self.assertFalse((self.root / space_guard_reset.AUDIT_NAME).exists(), "a refused reset writes no record")

    def test_a_process_under_the_worker_root_refuses_the_reset_of_a_corrupt_record(self) -> None:
        self.corrupt()
        (self.root / UNQUALIFIED_NAME).write_text("unqualified: no cgroup\n")      # (PX-R8 S4: the /proc scan runs only for an explicitly unqualified, non-cgroup worker)
        proc = self.root.parent / f"{self.root.name}-proc"      # (a process table with one process of this user whose working folder is under the root, one elsewhere)
        for pid, cwd in (("4242", self.root / "jobs"), ("4343", Path("/"))):
            (proc / pid).mkdir(parents=True)
            os.symlink(cwd, proc / pid / "cwd")
            os.symlink("/", proc / pid / "root")
        self.addCleanup(lambda: __import__("shutil").rmtree(proc, ignore_errors=True))
        self.assertEqual([4242], space_guard_reset.processes_under(self.root, proc=proc))
        lines: list[str] = []
        code = space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, ledger_path=self.root / "none.sqlite3",
                                       scan=lambda root: space_guard_reset.processes_under(root, proc=proc), out=lines.append)
        self.assertEqual(1, code, lines)
        self.assertIn("4242", lines[-1])

    def test_uncertainty_refuses(self) -> None:
        self.corrupt()
        (self.root / UNQUALIFIED_NAME).write_text("unqualified: no cgroup\n")      # (PX-R8 S4: the /proc scan runs only for an explicitly unqualified, non-cgroup worker)

        def unknown(_root: Path) -> list[int]:
            raise space_guard_reset.Uncertain("process 1234 of this user cannot be examined")
        lines: list[str] = []
        self.assertEqual(1, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, ledger_path=self.root / "none.sqlite3", scan=unknown, out=lines.append))
        self.assertIn("uncertain", lines[-1])

    def test_a_running_worker_refuses_the_reset(self) -> None:
        import fcntl
        self.corrupt()
        held = os.open(self.root / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, held)
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lines: list[str] = []
        self.assertEqual(1, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, ledger_path=self.root / "none.sqlite3", scan=lambda _root: [], out=lines.append))
        self.assertIn("the worker is running", lines[-1])

    def test_a_ledger_supervisor_that_is_alive_refuses_the_reset(self) -> None:
        import sqlite3
        self.corrupt()
        agent = subprocess.Popen(["sleep", "300"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (agent.kill(), agent.wait()))
        database = self.root / "ledger.sqlite3"
        with sqlite3.connect(database) as connection:
            connection.execute("CREATE TABLE runtime_runs (pid INTEGER, boot_id TEXT, process_start_ticks TEXT)")
            connection.execute("INSERT INTO runtime_runs VALUES (?,?,?)", (agent.pid, space_guard_module.boot_id(), space_guard_module._start_ticks(agent.pid)))
        lines: list[str] = []
        self.assertEqual(1, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, ledger_path=database, scan=lambda _root: [], out=lines.append))
        self.assertIn(str(agent.pid), lines[-1])

    def test_with_everything_proved_gone_the_reset_is_audited_and_admission_reopens(self) -> None:
        self.kept_folder("job-k")
        self.corrupt()
        ledger, _guard = self.new_guard()
        self.assertIn("header is torn", ledger.reserve("job-new", 1, self.root) or "")
        lines: list[str] = []
        self.assertEqual(0, space_guard_reset.reset(self.root, confirm=False, jobs_dir=self.root, ledger_path=self.root / "none.sqlite3", scan=lambda _root: [], out=lines.append))
        self.assertIn("Would reset", lines[-1])
        self.assertIsNotNone(ledger.reserve("job-new", 1, self.root), "the plan changes nothing")
        self.assertEqual(0, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, ledger_path=self.root / "none.sqlite3", scan=lambda _root: [], out=lines.append))
        audit = [json.loads(line) for line in (self.root / space_guard_reset.AUDIT_NAME).read_text(encoding="utf-8").splitlines()]
        self.assertEqual(1, len(audit))
        self.assertIn("header is torn", audit[0]["cleared"])
        fresh, _restarted = self.new_guard()
        self.assertIsNone(fresh.reserve("job-new", 1, self.root))
        self.assertTrue((self.root / "job-k").exists(), "the reset deletes no job folder")

    def test_the_cli_names_the_command(self) -> None:
        from forgecommand.worker.main import build_parser
        args = build_parser().parse_args(["--root", str(self.root), "space-guard-reset", "--confirm"])
        self.assertTrue(args.confirm)


# ---- signal_bound (ECO-D-143 qualification; the field contract shared with the controller)
class SignalBoundTests(R6World):
    def cgroup(self, cpu_max: str | None, memory_max: str | None, cpuset: str | None = None) -> dict[str, Any]:
        base = self.root / "cg"
        leaf = base / "worker.slice" / "w.service"
        leaf.mkdir(parents=True)
        (base / "cgroup.controllers").write_text("cpu memory cpuset\n", encoding="ascii")
        if cpu_max is not None:
            (leaf / "cpu.max").write_text(cpu_max + "\n", encoding="ascii")
        if memory_max is not None:
            (leaf / "memory.max").write_text(memory_max + "\n", encoding="ascii")
        if cpuset is not None:
            (leaf / "cpuset.cpus.effective").write_text(cpuset + "\n", encoding="ascii")
        proc = self.root / "proc-cgroup"
        proc.write_text("0::/worker.slice/w.service\n", encoding="ascii")
        meminfo = self.root / "meminfo"
        meminfo.write_text(f"MemTotal:       {64 * 1024 * 1024} kB\n", encoding="ascii")
        return guard_state.signal_bound(proc_cgroup=proc, root=base, affinity=lambda: 32, meminfo=meminfo)

    def validate(self, field: dict[str, Any]) -> None:
        from jsonschema import Draft202012Validator
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        Draft202012Validator({"$ref": "#/$defs/spaceGuardReport", "$defs": with_r9_fields(schema["$defs"])}).validate(field)      # (PX-R9: the additive fields Lane D adds)

    def test_two_cpus_and_four_gib_qualify(self) -> None:
        self.assertEqual({"qualified": True, "reason": None, "cpus": 2.0, "memory_bytes": 4 << 30}, self.cgroup("200000 100000", str(4 << 30)))

    def test_below_the_cpu_minimum(self) -> None:
        self.assertEqual("cpu_below_minimum", self.cgroup("150000 100000", "max")["reason"])

    def test_a_one_cpu_cpuset_is_below_the_minimum(self) -> None:
        self.assertEqual(1.0, self.cgroup("max 100000", "max", cpuset="3")["cpus"])

    def test_below_the_memory_minimum(self) -> None:
        self.assertEqual("memory_below_minimum", self.cgroup("max 100000", str(3 << 30))["reason"])

    def test_unreadable_limits_are_unqualified(self) -> None:
        field = guard_state.signal_bound(proc_cgroup=self.root / "absent", root=self.root)
        self.assertEqual({"qualified": False, "reason": "limits_unknown", "cpus": None, "memory_bytes": None}, field)

    def test_an_unqualified_allocation_sends_the_field_with_nothing_else_and_the_schema_takes_it(self) -> None:
        _ledger, guard = self.new_guard(limits=lambda: {"qualified": False, "reason": "cpu_below_minimum", "cpus": 1.0, "memory_bytes": 8 * GIB})
        guard.ensure_reconciled()
        field = guard.report()
        self.assertIsNotNone(field, "sent whenever qualified is false")
        self.assertEqual("ok", field["state"])
        self.assertIn("UNQUALIFIED", field["words"])
        self.validate(field)
        _ledger, qualified = self.new_guard()
        qualified.ensure_reconciled()
        self.assertIsNone(qualified.report(), "qualified and nothing else to say: no field")
        self.validate(dict(field, signal_bound={"qualified": False, "reason": "limits_unknown", "cpus": None, "memory_bytes": None}))
        self.validate(dict(field, signal_bound=self.cgroup("200000 100000", str(4 << 30))))

    def test_the_hidden_quarantine_is_no_job_folder_for_the_project_cache(self) -> None:
        from forgecommand.worker.project_cache import ProjectCache
        (self.root / "jobs" / QUARANTINE_NAME).mkdir(parents=True)
        (self.root / "jobs" / "job-a").mkdir()
        self.assertEqual(["job-a"], [item.name for item in ProjectCache(self.root, self.root / "jobs")._job_directories()])


_ = (GUARD_INTERVAL_SECONDS, TOTAL)
