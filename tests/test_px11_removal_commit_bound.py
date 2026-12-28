"""PX11-R3 S8 (evidence, no product change): an access removal that HAS taken the exclusive fence either commits durably or rolls back cleanly within a stated bound while the database is
under write-lock pressure (and, for the commit, fsync pressure).  The fence-acquisition bound stays where it is (``LockedDatabaseTlsTests`` in ``test_project_cache_fence``); this is the separate bound after it.

The bound after the fence is the one the code keeps: the removal's transaction (``Database.transaction``, ``BEGIN IMMEDIATE``) waits for the write lock at most
``database.LOCK_WAIT_SECONDS`` (the 30 s ``busy_timeout``; ``AccessAuthority.remove`` sets no ``lock_wait_until``), and once it holds the write lock a WAL commit waits for no other
connection, so what is left is its own statements and its fsync.  ``COMMIT_SLACK`` is the allowance this test gives that fsync on a loaded disk (measured up to 1.47 s, results/px-r3-s2s5.md).

What the caller observes when the bound expires: ``AccessAuthority.remove`` raises ``sqlite3.OperationalError`` ("database is locked", ``database.is_lock_timeout`` is true); the
transaction is rolled back (no revocation, no audit row, no epoch raised, no job released), the exclusive fence and the machine gate are let go, no listener is told, and the same removal run
again once the lock is gone commits.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import threading
import time
from unittest.mock import patch

from forgecommand import database
from forgecommand.access_fence import AccessCause
from forgecommand.database import Database
from tests.test_project_cache_controller import MACHINE, REPO
from tests.test_project_cache_fence import LockedDatabaseWorld

#: the allowance for the removal's own statements and its durable (FULL) commit once it holds the write lock, on a loaded disk
COMMIT_SLACK = 5.0
#: the whole bound after the fence: the lock wait the code keeps plus the commit
BOUND = database.LOCK_WAIT_SECONDS + COMMIT_SLACK


class FsyncPressure:
    """A writer next to the database that writes and fsyncs 1 MiB every 20 ms until stopped (bounded: at most ``limit`` seconds), so the removal's commit fsync meets a busy disk.  It is
    throttled and runs only while the commit test's removal does (a few seconds): the modules that run beside this one keep their own chunk deadlines."""

    def __init__(self, directory: str, limit: float = 15.0) -> None:
        self.path = os.path.join(directory, "fsync-pressure.bin")
        self.stop = threading.Event()
        self.limit = limit
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self) -> None:
        block, ends = os.urandom(1 << 20), time.monotonic() + self.limit
        with open(self.path, "wb") as handle:
            while not self.stop.is_set() and time.monotonic() < ends:
                handle.seek(0)
                handle.write(block)
                handle.flush()
                os.fsync(handle.fileno())
                self.stop.wait(0.02)

    def __enter__(self) -> FsyncPressure:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop.set()
        self.thread.join(10)
        with contextlib.suppress(OSError):
            os.unlink(self.path)


class RemovalAfterTheFenceTests(LockedDatabaseWorld):
    def setUp(self) -> None:
        super().setUp()
        durable = patch.object(Database, "synchronous", "FULL")      # (the scratch fixture lowers it; the commit measured here is the production one)
        durable.start()
        self.addCleanup(durable.stop)
        self.job = self.big_job("job-s8", mib=1, state="GRANTED")      # (a granted job the removal must release, so the rollback has a row change to undo)

    def write_locked_once_fenced(self, hold: float | None) -> tuple[list[float], list[sqlite3.Connection]]:
        """From the moment the removal holds every pair exclusive, another connection holds the database's write lock (``BEGIN IMMEDIATE`` and a data write), and commits it with a FULL
        fsync after ``hold`` seconds (None: kept until the test closes it).  Returns when the fence was held and the holder."""
        fences = self.access.fences
        exclusive, held_at, holders = fences.exclusive, [], []

        @contextlib.contextmanager
        def fenced_then_locked(*args, **kwargs):
            with exclusive(*args, **kwargs) as held:
                held_at.append(time.monotonic())
                holder = sqlite3.connect(self.db.path, timeout=5, isolation_level=None, check_same_thread=False)
                self.addCleanup(holder.close)
                holder.execute("PRAGMA synchronous=FULL")
                holder.execute("BEGIN IMMEDIATE")
                holder.execute("UPDATE machine_identities SET last_contact_at=last_contact_at")      # (a real data write: the write lock is the database's, not a temp table's)
                holders.append(holder)
                if hold is not None:
                    def release() -> None:
                        holder.execute("COMMIT")
                        holder.close()
                    timer = threading.Timer(hold, release)
                    timer.daemon = True
                    timer.start()
                    self.addCleanup(timer.cancel)
                yield held
        fences.exclusive = fenced_then_locked
        self.addCleanup(vars(fences).pop, "exclusive", None)
        return held_at, holders

    def fence_is_free(self) -> bool:
        fence = self.access.fences.pair(MACHINE, REPO)
        taken = threading.Event()

        def take() -> None:
            fence.acquire_exclusive()
            fence.release_exclusive()
            taken.set()
        threading.Thread(target=take, daemon=True).start()
        return taken.wait(2) and self.access.fences.gate(MACHINE).acquire(timeout=2) and (self.access.fences.gate(MACHINE).release() is None)

    def revocation(self) -> tuple:
        fresh = sqlite3.connect(self.db.path)      # (a new connection reads only what is durable in the database file and its WAL)
        try:
            state, epoch = fresh.execute("SELECT state,authority_epoch FROM machine_identities WHERE machine_id=?", (MACHINE,)).fetchone()
            audits = fresh.execute("SELECT COUNT(*) FROM audit_events WHERE event_type='MACHINE_ACCESS_REMOVED' AND machine_id=?", (MACHINE,)).fetchone()[0]
            job = fresh.execute("SELECT state FROM worker_jobs WHERE job_id=?", (self.job,)).fetchone()[0]
        finally:
            fresh.close()
        return state, epoch, audits, job

    def test_s8_a_fenced_removal_under_write_lock_and_fsync_pressure_commits_durably_within_the_bound(self) -> None:
        self.access.fences.pair(MACHINE, REPO)      # (the pair is known, so the removal fences it)
        before = self.revocation()
        epoch_before = self.access.fences.pair(MACHINE, REPO).epoch
        held_at, _holders = self.write_locked_once_fenced(hold=3.0)      # (a competing writer whose commit takes 3 s: well inside the lock wait)
        with FsyncPressure(str(self.db.path.parent)):
            remover, outcome = self.remove_in_thread(AccessCause.LEFT_APPROVED, MACHINE, None, actor="admin", reason="s8 commit")
            remover.join(BOUND + 5)
        self.assertFalse(remover.is_alive(), f"the fenced removal neither committed nor rolled back within {BOUND:.0f} s")
        self.assertNotIn("error", outcome, outcome)
        self.assertEqual(1, len(held_at), "the premise: the removal held the exclusive fence before it met the write lock")
        self.assertEqual(1, len(self.commit_times))
        after_fence = self.commit_times[0] - held_at[0]
        self.assertGreaterEqual(after_fence, 2.5, "the premise: the removal really waited on the competing writer")
        self.assertLess(after_fence, BOUND, "fence held -> durable commit within the lock wait plus the commit allowance")
        self.assertEqual(("APPROVED", before[1], 0, "GRANTED"), before)
        self.assertEqual(("REVOKED", before[1] + 1, 1, "STOPPED"), self.revocation(), "the revocation is durable: a new connection reads it")
        self.assertEqual(epoch_before + 1, self.access.fences.pair(MACHINE, REPO).epoch)
        self.assertTrue(self.fence_is_free(), "the fence and the gate are let go after the commit")
        print(f"EVIDENCE S8 commit: fence held -> durable commit {after_fence:.3f}s (bound {BOUND:.0f}s), removal {outcome['seconds']:.3f}s")

    def test_s8_a_fenced_removal_whose_write_lock_never_comes_rolls_back_cleanly_at_the_bound(self) -> None:
        self.access.fences.pair(MACHINE, REPO)
        before = self.revocation()
        epoch_before = self.access.fences.pair(MACHINE, REPO).epoch
        held_at, holders = self.write_locked_once_fenced(hold=None)      # (the write lock is never given up while the removal waits: the pressure that makes the bound expire)
        remover, outcome = self.remove_in_thread(AccessCause.LEFT_APPROVED, MACHINE, None, actor="admin", reason="s8 rollback")
        remover.join(BOUND + 5)
        self.assertFalse(remover.is_alive(), f"the fenced removal hung past {BOUND:.0f} s: neither committed nor rolled back")
        self.assertEqual(1, len(held_at), "the premise: the removal held the exclusive fence before it met the write lock")
        error = outcome.get("error")
        self.assertIsInstance(error, sqlite3.OperationalError, outcome)
        self.assertTrue(database.is_lock_timeout(error), str(error))
        self.assertGreaterEqual(outcome["seconds"], database.LOCK_WAIT_SECONDS - 1.0, "it waited the usual lock wait, not less")
        self.assertLess(outcome["seconds"], BOUND)
        self.assertEqual([], self.commit_times, "no listener is told of a removal that did not commit")
        self.assertEqual(epoch_before, self.access.fences.pair(MACHINE, REPO).epoch, "no pair epoch is raised by a rolled-back removal")
        self.assertTrue(self.fence_is_free(), "the exclusive fence and the machine gate are let go when the bound expires")
        holders[0].execute("ROLLBACK")
        holders[0].close()
        self.assertEqual(before, self.revocation(), "rolled back cleanly: no revocation, no audit row, no epoch raised, the job not released")
        self.assertEqual(("APPROVED", 0, "GRANTED"), (before[0], before[2], before[3]))
        vars(self.access.fences).pop("exclusive")      # (the retry meets no competing writer)
        again = self.access.remove(AccessCause.LEFT_APPROVED, MACHINE, None, actor="admin", reason="s8 again")      # (the caller's retry, once the lock is gone)
        self.assertEqual([self.job], again["released"])
        self.assertEqual(("REVOKED", before[1] + 1, 1, "STOPPED"), self.revocation())
        print(f"EVIDENCE S8 rollback: {type(error).__name__}({error}) after {outcome['seconds']:.3f}s (bound {BOUND:.0f}s); fence free, nothing recorded, retry committed")
