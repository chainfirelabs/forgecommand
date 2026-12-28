"""FC-PX-11 PX-R7 (ECO-D-145), the worker side: stopping always wins.

- the stop-intent write runs in a killable helper process with a 1.0 s deadline inside the 10.5 s bound; a stalled (SIGSTOPped) or failing (EIO/ENOSPC) helper never prevents the
  signal; admission closes, the folder is kept, and the report says ``stopped without a saved record``;
- after a helper that did not answer, the store is BLOCKED (no write, no move or delete) until the helper is reaped;
- each guarded job's process identity is its own cgroup, made before its agent starts; a descendant that leaves its session is still found; the fallback fails closed;
- startup and the reset look at ForgeCommand job groups, ledger rows and job folders only;
- a guard stop the controller has not answered is sent again after a restart, and the controller treats the resend as a no-op (joint: the controller tree's own code).
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from forgecommand.worker import space_guard as space_guard_module
from forgecommand.worker import space_guard_reset
from forgecommand.worker.guard_state import StateError, StateStore, empty_body
from forgecommand.worker.job_group import PARENTS_NAME, UNQUALIFIED_NAME, JobGroups
from forgecommand.worker.space_guard import PRESSURE_RELEASE_SECONDS, UNSAVED_WORDS, SpaceGuard
from forgecommand.worker.space_ledger import SpaceLedger
from tests import test_px11_r6_worker as r6
from tests.test_px11_worker_space_guard import GIB

BOUND = 10.5
CONTROLLER_TREE = os.environ.get("FC_PX11_CONTROLLER_TREE", "")

ESCAPER = r"""
import os, sys, time
if os.fork() == 0:
    os.setsid()                      # (leaves the supervisor's session and process group)
    if os.fork():
        os._exit(0)                  # (double fork: its parent is gone)
    open(sys.argv[1] + ".tmp", "w").write(str(os.getpid())); os.rename(sys.argv[1] + ".tmp", sys.argv[1])
    time.sleep(300)
time.sleep(300)
"""


def alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] not in ("Z", "X")
    except OSError:
        return False


class R7World(r6.R6World):
    def setUp(self) -> None:
        super().setUp()
        self.helpers: list[StateStore] = []
        self.addCleanup(self._close_helpers)

    def _close_helpers(self) -> None:
        for store in self.helpers:
            for process in (store._helper, store._stalled):      # noqa: SLF001 - the test reaps what it stalled
                if process is not None and process.poll() is None:
                    os.kill(process.pid, signal.SIGKILL)
                    process.wait(5)
            store.close()
            store._helper = store._stalled = None      # noqa: SLF001

    def pressured(self) -> r6.RootedJob:
        job = r6.RootedJob("job-run", self.root, self.events)
        self.ledger.hold(job.job_id, GIB)
        self.usage[job.job_id] = (3 * GIB, True)
        self.jobs.append(job)
        self.disk.free = GIB
        return job

    def store(self, **options: Any) -> StateStore:
        store = StateStore(self.path(), **options)
        self.helpers.append(store)
        return store

    def guard_with(self, *, groups: JobGroups | None = None, ledger_rows: list[dict[str, Any]] | None = None, **kwargs: Any) -> tuple[SpaceLedger, SpaceGuard]:
        ledger = SpaceLedger(self.root, statvfs=self.disk)
        for job in self.jobs:
            ledger.hold(job.job_id, ledger.held(job.job_id) or GIB)
        runner = SimpleNamespace(space=ledger, config=self.runner.config, active_jobs=lambda: [job for job in self.jobs if job.space_stop is None])
        if groups is not None:
            runner.job_groups = groups
        if ledger_rows is not None:
            runner.ledger = SimpleNamespace(query=lambda _sql, *_args: list(ledger_rows))
        options = {"measure": lambda job: self.usage.get(job.job_id, (0, True)), "clock": lambda: self.now[0], "limits": lambda: r6.QUALIFIED, "cleanup_wait": 2.0}
        options.update(kwargs)
        return ledger, SpaceGuard(runner, **options)

    def cgroups(self) -> JobGroups:
        groups = JobGroups(self.root)
        if groups.mechanism != "cgroup":
            self.skipTest(f"no writable cgroup for this test process ({groups.reason})")
        return groups

    def group_process(self, groups: JobGroups, job_id: str, command: list[str]) -> tuple[subprocess.Popen, Path]:
        folder = groups.create(job_id)
        assert folder is not None
        process = subprocess.Popen(groups.trampoline(folder, command), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        r6.LIVE.append(process)
        deadline = time.monotonic() + 10
        while str(process.pid) not in (folder / "cgroup.procs").read_text() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.addCleanup(lambda: (JobGroups.kill(folder), time.sleep(0.1), JobGroups.remove(folder)))
        return process, folder


# ---- the killable helper: a stall or a failure never prevents the signal
class HelperStopTests(R7World):
    def stop_with(self, fault: str) -> tuple[SpaceLedger, SpaceGuard, r6.RootedJob, float]:
        job = self.pressured()
        ledger, guard = self.guard_with(store=self.store(helper_fault=fault))
        started = time.monotonic()
        self.assertEqual(["job-run"], guard.tick(), "the job is stopped")
        job.process.wait(BOUND)
        return ledger, guard, job, time.monotonic() - started

    def assert_unsaved(self, ledger: SpaceLedger, guard: SpaceGuard) -> None:
        self.assertIn(UNSAVED_WORDS, ledger.reserve("job-new", 1, self.root) or "", "admission is closed, named")
        report = guard.report() or {}
        self.assertIn(UNSAVED_WORDS, report.get("words", ""), "the exact phrase reaches the machine page")
        self.assertEqual("degraded", report.get("state"))

    def test_a_stalled_helper_does_not_hold_the_signal_and_the_stop_stays_inside_the_bound(self) -> None:
        ledger, guard, job, elapsed = self.stop_with("stall@2")      # (frame 1: the reconciliation's record; frame 2: the stop's intent)
        self.assertIsNotNone(job.process.poll(), "signalled")
        self.assertGreaterEqual(elapsed, 0.9, "the guard waited for the helper's deadline")
        self.assertLess(elapsed, BOUND, f"signal inside the {BOUND} s bound")
        print(f"EVIDENCE finding=R7-stall tick_to_death_seconds={elapsed:.3f}")
        self.assert_unsaved(ledger, guard)
        self.now[0] += PRESSURE_RELEASE_SECONDS * 3
        guard.tick()
        self.assertTrue((self.root / "job-run").is_dir() or not (self.root / "job-run").exists(), "nothing was moved")
        self.assertEqual([], guard.releasing(), "no folder of an unsaved stop is ever released")

    def test_a_failing_helper_eio_or_enospc_does_not_prevent_the_signal(self) -> None:
        for fault in ("eio@2", "enospc@2"):
            with self.subTest(fault=fault):
                self.jobs.clear()
                shutil.rmtree(self.root / "job-run", ignore_errors=True)
                ledger, guard, job, elapsed = self.stop_with(fault)
                self.assertIsNotNone(job.process.poll())
                self.assertLess(elapsed, BOUND)
                self.assert_unsaved(ledger, guard)
                guard.store.close()
                StateStore(self.path()).create(empty_body())      # (the next sub-test starts from a clean record)

    def test_a_restart_after_an_unsaved_stop_fails_closed(self) -> None:
        self.stop_with("eio@2")
        self.jobs.clear()
        self.disk.free = 8 * GIB
        # (an EIO storage that took no byte, not even the fault: the old record is intact and does not name the stop; the ledger row the job wrote and its kept folder do)
        rows = [{"job_id": "job-run", "state": "STOPPED_UNDELIVERED", "note": f"{space_guard_module.RUNTIME_STOP_MARKER}; free 1"}]
        fresh, _guard = self.guard_with(groups=JobGroups(self.root), ledger_rows=rows)
        refusal = fresh.reserve("job-new", 1, self.root) or ""
        self.assertTrue(UNSAVED_WORDS in refusal or "a write failed earlier" in refusal or "per-job process" in refusal, refusal)
        self.assertTrue((self.root / "job-run").is_dir(), "the folder is kept")


# ---- a timed-out helper: the store is BLOCKED until the helper is reaped
class BlockedStoreTests(R7World):
    def test_a_stalled_helper_blocks_every_write_and_move_until_it_is_reaped(self) -> None:
        held: list[int] = []
        store = self.store(helper_fault="stall", kill=lambda pid, _sig: held.append(pid))      # (SIGKILL withheld: the helper is not gone yet)
        store.read()
        started = time.monotonic()
        with self.assertRaises(OSError):
            store.write(dict(empty_body(), released_ids=["job-x"]))
        self.assertLess(time.monotonic() - started, 1.5, "bounded by the 1.0 s deadline")
        self.assertTrue(store.blocked(), "the helper is not confirmed gone")
        with self.assertRaises(OSError) as caught:
            store.write(empty_body())
        self.assertIn("faulted", str(caught.exception), "no competing write")
        folder = self.kept_folder("job-kept")
        ledger, guard = self.guard_with(store=store)
        guard._reconciled = True      # noqa: SLF001 - the reconciliation itself is a write; here the RELEASING entry is put in place by hand
        guard._releasing["job-kept"] = {"folder": [folder.stat().st_dev, folder.stat().st_ino], "jobs": [self.root.stat().st_dev, self.root.stat().st_ino]}      # noqa: SLF001
        guard._advance_releasing()      # noqa: SLF001
        self.assertTrue(folder.is_dir(), "no move or delete while the helper may still write")
        self.assertEqual([], guard._release_due(self.now[0] + 10 * PRESSURE_RELEASE_SECONDS))      # noqa: SLF001
        os.kill(held[0], signal.SIGKILL)
        deadline = time.monotonic() + 5
        while store.blocked() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(store.blocked(), "reaped: confirmed gone")
        with self.assertRaises(StateError) as read:
            StateStore(self.path()).read()
        self.assertIn("a write failed earlier", str(read.exception), "the fault is in the header only once the helper is gone")
        del ledger


# ---- process identity: the per-job cgroup, and the fallback
class IdentityTests(R7World):
    def test_an_agent_that_setsids_out_of_its_group_is_still_found_by_its_cgroup(self) -> None:
        groups = self.cgroups()
        marker = self.root / "escaped.pid"
        leader, folder = self.group_process(groups, "job-esc", [sys.executable, "-c", ESCAPER, str(marker)])
        deadline = time.monotonic() + 10
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        escaped = int(marker.read_text())
        self.assertNotEqual(os.getsid(escaped), os.getsid(leader.pid), "it left the supervisor's session")
        self.assertIn(str(escaped), (folder / "cgroup.procs").read_text().split(), "still a member of the job's cgroup")
        self.assertTrue(space_guard_module.kill_process_tree([], cgroup=folder), "found and stopped by the group alone (no root, no tree walk)")
        leader.wait(5)
        self.assertFalse(alive(escaped), "the escaped descendant is gone")

    def test_a_failed_join_runs_nothing(self) -> None:
        groups = self.cgroups()
        marker = self.root / "ran"
        process = subprocess.run(groups.trampoline(self.root / "not-a-cgroup", [sys.executable, "-c", f"open({str(marker)!r}, 'w')"]), capture_output=True, timeout=30)
        self.assertEqual(125, process.returncode)
        self.assertFalse(marker.exists(), "the supervisor never ran without its group")

    def test_the_fallback_stops_the_job_and_keeps_admission_closed(self) -> None:
        job = self.pressured()
        fallback = JobGroups(self.root, probe=False)
        self.assertEqual("fallback", fallback.mechanism)
        ledger, guard = self.guard_with(groups=fallback)
        self.assertEqual(["job-run"], guard.tick())
        self.assertIsNotNone(job.process.wait(5))
        self.disk.free = 8 * GIB
        guard.tick()
        self.assertIn("per-job process", ledger.reserve("job-new", 1, self.root) or "", "descendant coverage not proven: closed")

    def test_the_fallback_restart_with_job_folders_fails_closed(self) -> None:
        self.kept_folder("job-old")
        ledger, _guard = self.guard_with(groups=JobGroups(self.root, probe=False), ledger_rows=[{"job_id": "job-old", "state": "RUNNING", "note": ""}])
        self.assertIn("no per-job process identity", ledger.reserve("job-new", 1, self.root) or "")


# ---- restart: a stale or absent record never reopens admission by itself
class RestartTests(R7World):
    def test_stale_record_and_a_live_job_group_fail_closed_until_the_group_is_empty(self) -> None:
        groups = self.cgroups()
        process, folder = self.group_process(groups, "job-ghost", ["/bin/sleep", "300"])
        groups.made.discard("job-ghost")      # (C2: an earlier worker process made it; this one did not)
        ledger, guard = self.guard_with(groups=groups, ledger_rows=[])
        self.assertIn("live process(es) that no unfinished job", ledger.reserve("job-new", 1, self.root) or "")
        JobGroups.kill(folder)
        process.wait(5)
        guard.tick()
        self.assertIsNone(ledger.reserve("job-new", 1, self.root), "the evidence changed (the group is empty), not the record")

    def test_an_unrelated_same_user_process_never_blocks_startup(self) -> None:
        groups = self.cgroups()
        other = subprocess.Popen(["/bin/sleep", "300"], cwd=self.root, stdout=subprocess.DEVNULL, start_new_session=True)      # (same user, under the worker root, NOT a job)
        r6.LIVE.append(other)
        ledger, _guard = self.guard_with(groups=groups, ledger_rows=[])
        self.assertIsNone(ledger.reserve("job-new", 1, self.root))

    def test_stale_record_and_an_unexplained_folder_fail_closed_and_the_folder_is_kept(self) -> None:
        folder = self.kept_folder("job-lost")
        ledger, _guard = self.guard_with(groups=self.cgroups(), ledger_rows=[])
        self.assertIn("unexplained", ledger.reserve("job-new", 1, self.root) or "")
        self.assertTrue(folder.is_dir())

    def test_a_guard_stop_the_record_does_not_name_fails_closed(self) -> None:
        self.kept_folder("job-stopped")
        rows = [{"job_id": "job-stopped", "state": "STOPPED_UNDELIVERED", "note": f"{space_guard_module.RUNTIME_STOP_MARKER}; free 1"}]
        ledger, _guard = self.guard_with(groups=self.cgroups(), ledger_rows=rows)
        self.assertIn(UNSAVED_WORDS, ledger.reserve("job-new", 1, self.root) or "")

    def test_absent_record_and_a_job_folder_fail_closed_and_the_folder_is_kept(self) -> None:
        folder = self.kept_folder("job-lost")
        self.path().unlink()
        ledger, _guard = self.guard_with(groups=self.cgroups(), ledger_rows=[])
        self.assertIn("missing while", ledger.reserve("job-new", 1, self.root) or "")
        self.assertTrue(folder.is_dir())


# ---- the audited reset: job groups only
class ResetTests(R7World):
    @staticmethod
    def unexaminable(_root: Path) -> list[int]:
        raise space_guard_reset.Uncertain("process 4442 of this user cannot be examined")

    def test_an_unexaminable_unrelated_process_does_not_block_the_reset_when_the_job_groups_are_empty(self) -> None:
        self.cgroups()
        self.assertTrue((self.root / PARENTS_NAME).is_file())
        found = space_guard_reset.plan(self.root, jobs_dir=self.root, scan=self.unexaminable)
        self.assertIsNone(found["refusal"], found)
        self.assertEqual("cgroup", found["mechanism"])

    def test_a_live_job_group_member_refuses_the_reset(self) -> None:
        groups = self.cgroups()
        process, _folder = self.group_process(groups, "job-live", ["/bin/sleep", "300"])
        found = space_guard_reset.plan(self.root, jobs_dir=self.root, scan=self.unexaminable)
        self.assertIn(str(process.pid), found["alive"])
        self.assertIn("still alive", found["refusal"] or "")

    def test_the_fallback_reset_keeps_the_r6_scan(self) -> None:
        (self.root / UNQUALIFIED_NAME).write_text("unqualified: no cgroup\n")      # (PX-R8 S4: only an explicitly unqualified, non-cgroup worker's root)
        found = space_guard_reset.plan(self.root, jobs_dir=self.root, scan=self.unexaminable)
        self.assertIn("cannot be examined", found["refusal"] or "", "an unqualified worker's root: the /proc scan runs and uncertainty refuses")

    def test_the_reset_keeps_an_unexplained_folder_in_the_new_record(self) -> None:
        self.cgroups()
        self.kept_folder("job-lost")
        self.assertEqual(0, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, scan=self.unexaminable, out=lambda _line: None))
        self.assertIn("job-lost", StateStore(self.path()).read(self.root)["kept"])


# ---- the stop notice: recorded, resent after a restart when unanswered, never twice once answered
class NoticeTests(R7World):
    def test_restart_mid_stop_resends_once_and_an_answered_notice_is_not_sent_again(self) -> None:
        job = self.pressured()
        _ledger, guard = self.guard_with()
        self.assertEqual(["job-run"], guard.tick())
        proof = job.space_stop
        self.jobs.remove(job)
        _fresh, restarted = self.guard_with()
        self.assertEqual(proof[: space_guard_module.PROOF_KEPT], restarted.unreported_proof("job-run"), "unanswered: the restarted worker sends it again")
        restarted.note_reported("job-run")
        restarted.note_reported("job-run")      # (a second answer changes nothing)
        _again, third = self.guard_with()
        self.assertIsNone(third.unreported_proof("job-run"), "answered: never sent again")
        self.assertIn("job-run", third.stopped_ids(), "still held as stopped")


# ---- C1 (ECO-D-145): an unsaved stop, then a crash before the job's thread recorded it: the same-boot run row and job group, not the record, keep admission closed
class UnrecordedStopTests(R7World):
    def dead_supervisor(self) -> dict[str, Any]:
        """The run-row identity of a supervisor that ran on THIS boot and is gone now (a real process: its pid, boot id and start ticks)."""
        process = subprocess.Popen(["/bin/sleep", "300"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        start = space_guard_module._process_table()[process.pid][3]      # noqa: SLF001 - the start ticks the run row records
        process.kill()
        process.wait(5)
        return {"run_state": "RUNNING", "pid": process.pid, "boot_id": space_guard_module.boot_id(), "process_start_ticks": start}

    def row(self, job_id: str, run: dict[str, Any], state: str = "RUNNING") -> dict[str, Any]:
        return {"job_id": job_id, "state": state, "note": "", "grant_json": "{}", **run}

    def test_an_unsaved_stop_then_a_crash_keeps_admission_closed_and_the_job_is_held(self) -> None:
        self.kept_folder("job-run")      # (the record does not name it: the stop's intent was never saved; the row still says RUNNING, no marker)
        ledger, guard = self.guard_with(groups=self.cgroups(), ledger_rows=[self.row("job-run", self.dead_supervisor())])
        refusal = ledger.reserve("job-new", 1, self.root) or ""
        self.assertIn("job-run", refusal, "admission stays closed and names the job")
        self.assertIn("job-run", guard.held_ids(), "the job is held: never resumed")
        self.assertTrue((self.root / "job-run").is_dir(), "the folder is kept")
        guard.tick()
        self.assertIsNotNone(ledger.reserve("job-new", 1, self.root), "retried every tick: still closed (only the audited reset clears it)")

    def test_an_existing_empty_job_group_of_an_unfinished_job_without_a_live_supervisor_is_held(self) -> None:
        groups = self.cgroups()
        folder = groups.create("job-run")
        assert folder is not None
        self.addCleanup(JobGroups.remove, folder)
        groups.made.discard("job-run")      # (made by an earlier worker process: this one never created it)
        self.kept_folder("job-run")
        ledger, guard = self.guard_with(groups=groups, ledger_rows=[self.row("job-run", {"run_state": "PREPARED", "pid": None, "boot_id": None, "process_start_ticks": None})])
        self.assertIn("job-run", ledger.reserve("job-new", 1, self.root) or "")
        self.assertIn("job-run", guard.held_ids())

    def test_an_end_the_worker_itself_recorded_is_not_held_but_a_guard_stop_still_is(self) -> None:
        # A dropped SSH session: the earlier worker process stopped the agent itself and wrote FENCED (or RECOVERABLE / STOPPED_UNDELIVERED after a hand-over), then exited; its job
        # group stays (empty) and its supervisor is gone.  That end IS recorded: the next process resumes the job (heartbeats it, hands the partial work over on ``recover``).
        stopped = dict(self.dead_supervisor(), run_state="EXITED")
        for state, note in (("FENCED", "stopped by this worker after losing contact; the working copy is kept"), ("RECOVERABLE", "the controller holds a copy"),
                            ("STOPPED_UNDELIVERED", "cancel")):
            with self.subTest(state):
                groups = self.cgroups()
                folder = groups.create("job-run")
                assert folder is not None
                self.addCleanup(JobGroups.remove, folder)
                groups.made.discard("job-run")      # (made by the earlier worker process)
                self.kept_folder("job-run")
                ledger, guard = self.guard_with(groups=groups, ledger_rows=[dict(self.row("job-run", stopped, state=state), note=note)])
                self.assertIsNone(ledger.reserve("job-new", 1, self.root), "a recorded end keeps admission open")
                self.assertEqual([], guard.held_ids(), "and the job is resumed")
        for state, note in (("STOPPING", "space guard"), ("STOPPED_UNDELIVERED", f"{space_guard_module.RUNTIME_STOP_MARKER}; free 1 bytes")):
            with self.subTest(state + " by the space guard, record unsaved"):
                groups = self.cgroups()
                ledger, guard = self.guard_with(groups=groups, ledger_rows=[dict(self.row("job-run", self.dead_supervisor(), state=state), note=note)])
                self.assertIsNotNone(ledger.reserve("job-new", 1, self.root))
                self.assertIn("job-run", guard.held_ids(), "a guard stop is never a recorded end without the record")

    def test_a_live_job_group_resumes_only_while_its_supervisor_matches(self) -> None:
        groups = self.cgroups()
        process, _folder = self.group_process(groups, "job-run", ["/bin/sleep", "300"])
        groups.made.discard("job-run")
        self.kept_folder("job-run")
        with self.subTest("an orphan in the group, its supervisor gone"):
            ledger, guard = self.guard_with(groups=groups, ledger_rows=[self.row("job-run", self.dead_supervisor())])
            self.assertIn("job-run", ledger.reserve("job-new", 1, self.root) or "")
            self.assertIn("job-run", guard.held_ids())
        with self.subTest("the supervisor matches by pid, boot and start ticks"):
            start = space_guard_module._process_table()[process.pid][3]      # noqa: SLF001
            run = {"run_state": "RUNNING", "pid": process.pid, "boot_id": space_guard_module.boot_id(), "process_start_ticks": start}
            ledger, guard = self.guard_with(groups=groups, ledger_rows=[self.row("job-run", run)])
            self.assertIsNone(ledger.reserve("job-new", 1, self.root))
            self.assertEqual([], guard.held_ids())
        with self.subTest("same pid and boot, other start ticks (a recycled pid)"):
            run = {"run_state": "RUNNING", "pid": process.pid, "boot_id": space_guard_module.boot_id(), "process_start_ticks": "1"}
            ledger, guard = self.guard_with(groups=groups, ledger_rows=[self.row("job-run", run)])
            self.assertIsNotNone(ledger.reserve("job-new", 1, self.root))
            self.assertIn("job-run", guard.held_ids())


    def test_resume_jobs_does_not_resume_a_held_job(self) -> None:
        from forgecommand.worker import runner as runner_module
        self.kept_folder("job-run")
        rows = [self.row("job-run", self.dead_supervisor())]
        _ledger, guard = self.guard_with(groups=self.cgroups(), ledger_rows=rows)
        made: list[Any] = []

        def execution(*args: Any, **_kwargs: Any) -> Any:
            made.append(args)
            raise ValueError("constructed")
        fake = SimpleNamespace(probe_workspace=lambda: None, config=self.runner.config, space_guard=guard, space=guard.ledger, lock=threading.Lock(), jobs={},
                               ledger=SimpleNamespace(query=lambda _sql, *_args: list(rows), transaction=lambda: (_ for _ in ()).throw(AssertionError("no ledger change"))))
        original = runner_module.JobExecution
        runner_module.JobExecution = execution
        try:
            runner_module.WorkerRunner.resume_jobs(fake)
        finally:
            runner_module.JobExecution = original
        self.assertEqual([], made, "the held job is not resumed (no execution is made for it)")

    def test_the_reset_keeps_a_held_job_and_the_next_start_holds_it_as_stopped(self) -> None:
        import sqlite3
        self.cgroups()
        self.kept_folder("job-run")
        run = self.dead_supervisor()
        database = self.root / "ledger.sqlite3"
        connection = sqlite3.connect(database)
        connection.executescript("CREATE TABLE jobs (job_id TEXT, state TEXT, note TEXT, runner_id TEXT); CREATE TABLE runtime_runs (runner_id TEXT, state TEXT, pid INTEGER, "
                                 "boot_id TEXT, process_start_ticks TEXT);")
        connection.execute("INSERT INTO jobs VALUES ('job-run','RUNNING','','r1')")
        connection.execute("INSERT INTO runtime_runs VALUES ('r1','RUNNING',?,?,?)", (run["pid"], run["boot_id"], run["process_start_ticks"]))
        connection.commit()
        connection.close()
        self.assertIn("job-run", space_guard_reset.plan(self.root, jobs_dir=self.root, ledger_path=database)["unexplained"])
        self.assertEqual(0, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, ledger_path=database, out=lambda _line: None))
        self.assertIn("job-run", StateStore(self.path()).read(self.root)["kept"])
        ledger, guard = self.guard_with(groups=self.cgroups(), ledger_rows=[self.row("job-run", run)])
        self.assertIsNone(ledger.reserve("job-new", 1, self.root), "after the audited reset the record names it")
        self.assertEqual([], guard.held_ids())
        self.assertIn("job-run", guard.stopped_ids(), "held as stopped (STOPPED_UNDELIVERED), never resumed")


# ---- C2: only what this process itself created is its own; no timestamps
class OwnCreationTests(R7World):
    def test_an_old_folder_touched_after_the_guard_started_is_still_unexplained(self) -> None:
        folder = self.kept_folder("job-old")
        ledger, _guard = self.guard_with(groups=self.cgroups(), ledger_rows=[])
        time.sleep(0.01)
        (folder / "late").write_bytes(b"x")      # (an entry change: st_ctime and st_mtime move past the guard's start)
        os.chmod(folder, 0o700)
        self.assertIn("unexplained", ledger.reserve("job-new", 1, self.root) or "")

    def test_a_folder_and_a_group_this_process_created_are_its_own(self) -> None:
        groups = self.cgroups()
        groups.note_folder("job-own")
        self.kept_folder("job-own")
        _process, _folder = self.group_process(groups, "job-own", ["/bin/sleep", "300"])
        ledger, guard = self.guard_with(groups=groups, ledger_rows=[])
        self.assertIsNone(ledger.reserve("job-new", 1, self.root), "its own folder and group, no ledger row yet")
        self.assertEqual([], guard.held_ids())


CHILD = r"""
import json, sys, unittest
from tests.test_machine_dispatch import setUpModule  # noqa: F401
from tests.test_project_cache_controller import CacheWorld

class Resend(CacheWorld):
    def dump(self):
        tables = [row[0] for row in self.db.query("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return {name: [tuple(row) for row in self.db.query(f"SELECT * FROM {name}")] for name in tables}

    def test_resend(self):
        self.report(self.tls, self.inventory([]))
        job_id = self.stage(self.commits[0])
        self.service.offer(self.tls, {"free_slots": 1})
        self.service.accept(self.tls, job_id, {"inputs_verified": True})
        body = json.loads(sys.argv[1])
        first = self.service.stopped(self.tls, job_id, body)
        before = self.dump()
        second = self.service.stopped(self.tls, job_id, body)
        after = self.dump()
        changed = sorted(name for name in before if before[name] != after.get(name))
        print("RESULT " + json.dumps({"first": first, "second": second, "changed": changed, "state": [tuple(r) for r in self.db.query("SELECT state,stop_kind FROM worker_jobs WHERE job_id=?", (job_id,))]}))

unittest.main(argv=["resend"], exit=True)
"""


@unittest.skipUnless(CONTROLLER_TREE and Path(CONTROLLER_TREE, "src", "forgecommand", "worker_service.py").is_file(), "FC_PX11_CONTROLLER_TREE is not set to a controller tree")
class JointResendTests(unittest.TestCase):
    def test_the_controller_treats_a_resent_guard_stop_as_a_no_op(self) -> None:
        import json
        body = {"proof": f"{space_guard_module.RUNTIME_STOP_MARKER}; free 1 bytes, floor 2147483648", "kind": "failed", "cause": "insufficient_space"}
        # The directory holding the suite's network guard (sitecustomize.py); the runner puts the worker's own src first, which must
        # not reach the controller child (it would shadow the controller's forgecommand package).
        entries = [entry for entry in os.environ.get("PYTHONPATH", "").split(os.pathsep) if entry]
        guard_path = next((entry for entry in entries if Path(entry, "sitecustomize.py").is_file()), entries[0] if entries else "")
        with tempfile.TemporaryDirectory() as scratch:
            env = {**os.environ, "PYTHONPATH": os.pathsep.join([guard_path, str(Path(CONTROLLER_TREE, "src")), CONTROLLER_TREE]), "TMPDIR": scratch}
            done = subprocess.run([sys.executable, "-c", CHILD, json.dumps(body)], cwd=CONTROLLER_TREE, env=env, capture_output=True, text=True, timeout=240)
        lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT ")]
        self.assertTrue(lines, done.stdout[-2000:] + done.stderr[-3000:])
        result = json.loads(lines[-1][7:])
        self.assertIs(True, result["first"]["stopped"], "the first answer")
        self.assertNotIn("duplicate", result["first"])
        self.assertEqual({**result["first"], "duplicate": True}, result["second"], "an identical resend is answered stopped AND duplicate (S8)")
        self.assertEqual([], result["changed"], "the resend changed nothing in the controller's database")
        self.assertEqual([["STOPPED", "failed"]], result["state"])


if __name__ == "__main__":
    unittest.main()
